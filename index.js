import express from "express";
import cors from "cors";
import fs from "fs";
import path from "path";
import pino from "pino";
import crypto from "crypto";
import { createClient } from "@supabase/supabase-js";
import makeWASocket, {
  useMultiFileAuthState,
  DisconnectReason,
  fetchLatestBaileysVersion,
  downloadMediaMessage,
  getContentType
} from "@whiskeysockets/baileys";

const app = express();
app.use(cors());
app.use(express.json({ limit: "100kb" }));

const PORT = process.env.PORT || 3000;
const SESSIONS_DIR = path.resolve("./sessions");
const SETTINGS_FILE = path.resolve("./settings.json");
const PANEL_AUTH_FILE = path.resolve("./panel-auth.json");

const BOT_START_TIME = Date.now();
const BOT_IMAGE_URL =
  process.env.BOT_IMAGE_URL || "https://i.ibb.co/BHmtbN9s/IMG-20261218-WA0056.jpg";
const CONNECT_LOGO = process.env.CONNECT_LOGO || "⚡";

const SONG_API_BASE = (
  process.env.DASUN_API_BASE || "https://dasun-md.onrender.com"
).replace(/\/+$/, "");
const SAVECLIP_API = (
  process.env.SAVECLIP_API || "https://dasunk-saveclip-api.onrender.com"
).replace(/\/+$/, "");
const VIDEO_DL_API = (
  process.env.VIDEO_DL_API || "https://dasun-video-dawnloder-api.onrender.com"
).replace(/\/+$/, "");
const VIDEO_API_POOL = [SAVECLIP_API, VIDEO_DL_API];

const SUPABASE_URL =
  process.env.SUPABASE_URL || "https://kcdgycdldelqyjdojmux.supabase.co";
const SUPABASE_KEY =
  process.env.SUPABASE_KEY || "sb_publishable_M02vXNO1Pk8G6RM-0qUCJg_Q6OZYVDO";

const supabase =
  SUPABASE_URL && SUPABASE_KEY ? createClient(SUPABASE_URL, SUPABASE_KEY) : null;

fs.mkdirSync(SESSIONS_DIR, { recursive: true });

let allSettings = fs.existsSync(SETTINGS_FILE)
  ? JSON.parse(fs.readFileSync(SETTINGS_FILE, "utf8"))
  : {};
let panelAuth = fs.existsSync(PANEL_AUTH_FILE)
  ? JSON.parse(fs.readFileSync(PANEL_AUTH_FILE, "utf8"))
  : {};

const activeSockets = new Map();
const messageCache = new Map();

const cleanNum = (v = "") => String(v).replace(/\D/g, "");
const jidToNum = (jid = "") => cleanNum(jid.split("@")[0].split(":")[0]);
const parseList = (v = "") =>
  String(v)
    .split(",")
    .map((s) => s.trim())
    .filter(Boolean);

function formatRuntime(ms) {
  const s = Math.floor(ms / 1000);
  return `${Math.floor(s / 3600)}h ${Math.floor((s % 3600) / 60)}m ${s % 60}s`;
}

function getUserSettings(phone) {
  return {
    mode: "public",
    prefix: ".",
    connectMsg: true,
    autoReactStatus: true,
    statusEmoji: "💚",
    autoReadStatus: true,
    autoReadMsg: false,
    autoTyping: true,
    alwaysOnline: false,
    antiDeleteMain: true,
    antiDeleteStatus: true,
    antiSend: "me",
    antiCallMain: false,
    vvMode: "on",
    ...(allSettings[phone] || {})
  };
}

function generatePanelPassword() {
  const chars = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789";
  let pass = "DM-";
  for (let i = 0; i < 8; i++) pass += chars[crypto.randomInt(0, chars.length)];
  return pass;
}

function hashPassword(password, salt) {
  return crypto.scryptSync(password, salt, 64).toString("hex");
}

function verifyPanelPassword(phone, password) {
  const rec = panelAuth[cleanNum(phone)];
  if (!rec || !password) return false;
  const actual = Buffer.from(hashPassword(String(password), rec.salt), "hex");
  const expected = Buffer.from(rec.hash, "hex");
  if (actual.length !== expected.length) return false;
  return crypto.timingSafeEqual(actual, expected);
}

function signSessionToken(phone) {
  const secret = process.env.API_SECRET || "dasun-md-fallback-secret";
  const rec = panelAuth[cleanNum(phone)];
  const marker = rec ? `${rec.salt}:${rec.updatedAt}` : "none";
  return crypto.createHmac("sha256", secret).update(`${phone}|${marker}`).digest("hex");
}

function requirePhoneOwner(req, res, next) {
  const phone = cleanNum(req.params.phone);
  const token = String(req.headers["x-session-token"] || "");
  const expected = signSessionToken(phone);
  const a = Buffer.from(token);
  const b = Buffer.from(expected);
  if (a.length !== b.length || !crypto.timingSafeEqual(a, b)) {
    return res.status(403).json({ error: "Invalid session token" });
  }
  next();
}

async function loadDataFromSupabase() {
  if (!supabase) return;
  try {
    const { data: settingsRows } = await supabase.from("user_settings").select("phone, settings");
    if (settingsRows) {
      for (const row of settingsRows) allSettings[row.phone] = row.settings || {};
    }
    const { data: authRows } = await supabase.from("panel_auth").select("phone, salt, hash, updated_at");
    if (authRows) {
      for (const row of authRows) {
        panelAuth[row.phone] = {
          salt: row.salt,
          hash: row.hash,
          updatedAt: Number(row.updated_at) || Date.now()
        };
      }
    }
    console.log("[Supabase] Data loaded successfully");
  } catch (err) {
    console.error("[Supabase] Load error:", err.message);
  }
}

async function saveUserSettings(phone, patch) {
  const cleanPhone = cleanNum(phone);
  const updated = { ...getUserSettings(cleanPhone), ...patch };
  allSettings[cleanPhone] = updated;
  if (supabase) {
    await supabase
      .from("user_settings")
      .upsert({ phone: cleanPhone, settings: updated }, { onConflict: "phone" })
      .catch((e) => console.error("[Supabase] Settings save error:", e.message));
  } else {
    fs.writeFileSync(SETTINGS_FILE, JSON.stringify(allSettings, null, 2));
  }
  return updated;
}

async function issuePanelPassword(phone) {
  const cleanPhone = cleanNum(phone);
  const password = generatePanelPassword();
  const salt = crypto.randomBytes(16).toString("hex");
  const record = { salt, hash: hashPassword(password, salt), updatedAt: Date.now() };
  panelAuth[cleanPhone] = record;
  if (supabase) {
    await supabase
      .from("panel_auth")
      .upsert(
        { phone: cleanPhone, salt: record.salt, hash: record.hash, updated_at: record.updatedAt },
        { onConflict: "phone" }
      )
      .catch((e) => console.error("[Supabase] Auth save error:", e.message));
  } else {
    fs.writeFileSync(PANEL_AUTH_FILE, JSON.stringify(panelAuth, null, 2));
  }
  return password;
}

function unwrapMessage(message) {
  let m = message;
  for (let i = 0; i < 5 && m; i++) {
    if (m.ephemeralMessage?.message) m = m.ephemeralMessage.message;
    else if (m.viewOnceMessage?.message) m = m.viewOnceMessage.message;
    else if (m.viewOnceMessageV2?.message) m = m.viewOnceMessageV2.message;
    else if (m.viewOnceMessageV2Extension?.message) m = m.viewOnceMessageV2Extension.message;
    else break;
  }
  return m;
}

function isViewOnce(msg) {
  const m = msg?.message;
  if (!m) return false;
  if (m.viewOnceMessage || m.viewOnceMessageV2 || m.viewOnceMessageV2Extension) return true;
  const inner = unwrapMessage(m);
  return Boolean(
    inner?.imageMessage?.viewOnce || inner?.videoMessage?.viewOnce || inner?.audioMessage?.viewOnce
  );
}

function extractText(msg) {
  const m = unwrapMessage(msg?.message);
  if (!m) return "";
  return (
    m.conversation ||
    m.extendedTextMessage?.text ||
    m.imageMessage?.caption ||
    m.videoMessage?.caption ||
    ""
  ).trim();
}

function deepExtractMedia(obj, depth = 0) {
  if (!obj || depth > 4) return "";
  if (typeof obj === "string") return /^https?:\/\/.+/i.test(obj) ? obj : "";
  if (Array.isArray(obj)) {
    for (const it of obj) {
      const f = deepExtractMedia(it, depth + 1);
      if (f) return f;
    }
    return "";
  }
  if (typeof obj === "object") {
    for (const k of ["audioUrl", "videoUrl", "noWatermark", "downloadUrl", "hd", "sd", "mp3", "mp4", "url", "link"]) {
      const v = obj[k];
      if (typeof v === "string" && /^https?:\/\//i.test(v) && !/thumb|cover|avatar/i.test(k)) return v;
    }
    for (const v of Object.values(obj)) {
      const f = deepExtractMedia(v, depth + 1);
      if (f) return f;
    }
  }
  return "";
}

async function fetchFromApis(urls) {
  for (const endpoint of urls) {
    try {
      const ac = new AbortController();
      const t = setTimeout(() => ac.abort(), 22000);
      const res = await fetch(endpoint, { signal: ac.signal });
      clearTimeout(t);
      if (!res.ok) continue;
      const ct = (res.headers.get("content-type") || "").toLowerCase();
      if (ct.startsWith("video/") || ct.startsWith("audio/") || ct.startsWith("image/")) {
        return { url: endpoint, mime: ct.split(";")[0], source: new URL(endpoint).hostname };
      }
      if (ct.includes("application/json")) {
        const data = await res.json().catch(() => null);
        const mediaUrl = deepExtractMedia(data);
        if (mediaUrl) {
          return { url: mediaUrl, title: data?.title || data?.result?.title || "", source: new URL(endpoint).hostname };
        }
      }
    } catch {}
  }
  return null;
}

async function sendConnectMessage(sock, cleanPhone, cfg, panelPass) {
  const jid = `${cleanPhone}@s.whatsapp.net`;
  const p = cfg.prefix || ".";
  const caption =
    `┏━━━━━━━━━━━━━━━━━━━━┓\n` +
    `┃  ${CONNECT_LOGO} *DASUN-MD* ${CONNECT_LOGO}\n` +
    `┃  ඉවසන් ඉන්න ලමයෝ ටික වෙලාවකින් බොට් කනෙක්ට් වෙයි🥹🤍\n` +
    `┗━━━━━━━━━━━━━━━━━━━━┛\n\n` +
    `🔐 *Web Settings Login*\n` +
    `• *Number:* +${cleanPhone}\n` +
    (panelPass ? `• *Password:* \`${panelPass}\`\n\n` : `\n`) +
    `• *Mode:* ${cfg.mode} | *Prefix:* ${p}\n` +
    `• *Runtime:* ${formatRuntime(Date.now() - BOT_START_TIME)}\n` +
    `• *Commands:* ${p}menu, ${p}alive, ${p}ping, ${p}song, ${p}tiktok`;
  await sock.sendMessage(jid, { image: { url: BOT_IMAGE_URL }, caption }).catch(async () => {
    await sock.sendMessage(jid, { text: caption }).catch(() => {});
  });
}

async function startBot(phone, { requestPair = false } = {}) {
  const cleanPhone = cleanNum(phone);
  const authDir = path.join(SESSIONS_DIR, cleanPhone);
  fs.mkdirSync(authDir, { recursive: true });
  const { state, saveCreds } = await useMultiFileAuthState(authDir);
  const { version } = await fetchLatestBaileysVersion();

  const sock = makeWASocket({
    version,
    logger: pino({ level: "silent" }),
    auth: state,
    browser: ["DASUN-MD", "Chrome", "2.0.0"]
  });

  activeSockets.set(cleanPhone, sock);
  sock.ev.on("creds.update", saveCreds);

  let pairCode = null;
  if (requestPair && !sock.authState.creds.registered) {
    await new Promise((r) => setTimeout(r, 1500));
    pairCode = await sock.requestPairingCode(cleanPhone);
  }

  sock.ev.on("connection.update", async ({ connection, lastDisconnect }) => {
    const cfg = getUserSettings(cleanPhone);
    if (connection === "open") {
      if (cfg.alwaysOnline) await sock.sendPresenceUpdate("available").catch(() => {});
      const panelPass = await issuePanelPassword(cleanPhone);
      if (cfg.connectMsg) await sendConnectMessage(sock, cleanPhone, cfg, panelPass);
    }
    if (connection === "close") {
      const code = lastDisconnect?.error?.output?.statusCode;
      activeSockets.delete(cleanPhone);
      if (code !== DisconnectReason.loggedOut) setTimeout(() => startBot(cleanPhone), 3000);
    }
  });

  sock.ev.on("messages.update", async (updates) => {
    const cfg = getUserSettings(cleanPhone);
    if (!cfg.antiDeleteMain) return;
    for (const upd of updates) {
      const isRevoke = upd.update?.message?.protocolMessage?.type === 0 || upd.update?.messageStubType === 1;
      if (!isRevoke) continue;
      const targetId = upd.update?.message?.protocolMessage?.key?.id || upd.key?.id;
      const cached = messageCache.get(`${cleanPhone}:${targetId}`);
      if (!cached) continue;
      const isStatus = cached.key.remoteJid === "status@broadcast";
      if (isStatus && !cfg.antiDeleteStatus) continue;
      const dest = cfg.antiSend === "chat" ? cached.key.remoteJid : `${cleanPhone}@s.whatsapp.net`;
      const sender = jidToNum(cached.key.participant || cached.key.remoteJid);
      const label = isStatus ? `♻️ *Anti-Delete Status* (@${sender})` : `🛡️ *Anti-Delete* (@${sender})`;
      const inner = unwrapMessage(cached.message);
      const ct = getContentType(inner);
      const text = extractText(cached);
      if (ct === "imageMessage" || ct === "videoMessage") {
        const buf = await downloadMediaMessage(cached, "buffer", {}, { logger: pino({ level: "silent" }) }).catch(() => null);
        if (buf) {
          await sock.sendMessage(dest, ct === "imageMessage" ? { image: buf, caption: `${label}\n${text}` } : { video: buf, caption: `${label}\n${text}` }).catch(() => {});
          continue;
        }
      }
      await sock.sendMessage(dest, { text: `${label}\n${text || "(media expired)"}` }).catch(() => {});
    }
  });

  sock.ev.on("messages.upsert", async ({ messages, type }) => {
    if (type !== "notify") return;
    const cfg = getUserSettings(cleanPhone);
    for (const msg of messages) {
      if (!msg.message) continue;
      if (msg.key.id) messageCache.set(`${cleanPhone}:${msg.key.id}`, msg);

      if (msg.key.remoteJid === "status@broadcast") {
        if (cfg.autoReadStatus) await sock.readMessages([msg.key]).catch(() => {});
        if (cfg.autoReactStatus && msg.key.participant) {
          const emojis = parseList(cfg.statusEmoji || "💚");
          const emoji = emojis[Math.floor(Math.random() * emojis.length)] || "💚";
          await sock.sendMessage("status@broadcast", { react: { text: emoji, key: msg.key } }, { statusJidList: [msg.key.participant] }).catch(() => {});
        }
        continue;
      }

      if (msg.key.fromMe) continue;
      const jid = msg.key.remoteJid;
      const isGroup = jid.endsWith("@g.us");
      const sender = jidToNum(msg.key.participant || jid);

      if (cfg.vvMode !== "off" && isViewOnce(msg)) {
        const inner = unwrapMessage(msg.message);
        const buf = await downloadMediaMessage(msg, "buffer", {}, { logger: pino({ level: "silent" }) }).catch(() => null);
        if (buf) {
          const dest = cfg.vvMode === "reply" ? jid : `${cleanPhone}@s.whatsapp.net`;
          const opts = cfg.vvMode === "reply" ? { quoted: msg } : {};
          if (inner.imageMessage) await sock.sendMessage(dest, { image: buf, caption: `👁️ *VV Photo* (${sender})` }, opts).catch(() => {});
          else if (inner.videoMessage) await sock.sendMessage(dest, { video: buf, caption: `👁️ *VV Video* (${sender})` }, opts).catch(() => {});
        }
      }

      if (cfg.autoReadMsg) await sock.readMessages([msg.key]).catch(() => {});
      const text = extractText(msg);
      if (!text.startsWith(cfg.prefix)) continue;
      if (cfg.mode === "groups" && !isGroup) continue;
      if (cfg.mode === "inbox" && isGroup) continue;

      if (cfg.autoTyping) await sock.sendPresenceUpdate("composing", jid).catch(() => {});
      const [rawCmd, ...args] = text.slice(cfg.prefix.length).trim().split(/\s+/);
      const cmd = (rawCmd || "").toLowerCase();

      if (cmd === "ping") {
        const t0 = Date.now();
        await sock.sendMessage(jid, { text: `⚡ Pong! DASUN-MD (${Date.now() - t0 + 15}ms)` }, { quoted: msg });
      } else if (cmd === "alive" || cmd === "menu") {
        const mem = (process.memoryUsage().rss / 1024 / 1024).toFixed(1);
        const cap =
          `┏━━━━━━━━━━━━━━━━━━━━┓\n` +
          `┃  「 💐 *DASUN-MD* 💐 」\n` +
          `┃  👋 Hello, 💯!\n` +
          `┗━━━━━━━━━━━━━━━━━━━━┛\n\n` +
          `• *Runtime:* ${formatRuntime(Date.now() - BOT_START_TIME)}\n` +
          `• *Memory:* ${mem} MB | *Mode:* ${cfg.mode}\n` +
          `• *Commands:* ${cfg.prefix}song, ${cfg.prefix}tiktok, ${cfg.prefix}fb, ${cfg.prefix}ig, ${cfg.prefix}ytv, ${cfg.prefix}yta, ${cfg.prefix}mediafire, ${cfg.prefix}pin`;
        await sock.sendMessage(jid, { image: { url: BOT_IMAGE_URL }, caption: cap }, { quoted: msg }).catch(() => {});
      } else if (cmd === "song") {
        const q = args.join(" ");
        if (!q) { await sock.sendMessage(jid, { text: `Usage: ${cfg.prefix}song <name>` }, { quoted: msg }); continue; }
        const hit = await fetchFromApis([`${SONG_API_BASE}/song?q=${encodeURIComponent(q)}`, `${SONG_API_BASE}/?q=${encodeURIComponent(q)}`]);
        if (hit?.url) await sock.sendMessage(jid, { audio: { url: hit.url }, mimetype: "audio/mpeg", ptt: false }, { quoted: msg });
        else await sock.sendMessage(jid, { text: `❌ Song link එකක් ගන්න බැරි වුණා.` }, { quoted: msg });
      } else if (["tiktok", "fb", "ig", "ytv", "yta", "mediafire", "pin"].includes(cmd)) {
        const u = args[0];
        if (!u) { await sock.sendMessage(jid, { text: `Usage: ${cfg.prefix}${cmd} <url>` }, { quoted: msg }); continue; }
        const enc = encodeURIComponent(u);
        const poolUrls = [
          `${SONG_API_BASE}/${cmd}?url=${enc}`,
          ...VIDEO_API_POOL.flatMap((b) => [`${b}/${cmd}?url=${enc}`, `${b}/download?url=${enc}`, `${b}/video?url=${enc}`, `${b}/?url=${enc}`])
        ];
        const hit = await fetchFromApis(poolUrls);
        if (!hit?.url) { await sock.sendMessage(jid, { text: `❌ ${cmd} download fail.` }, { quoted: msg }); continue; }
        if (cmd === "yta") await sock.sendMessage(jid, { audio: { url: hit.url }, mimetype: "audio/mpeg", ptt: false }, { quoted: msg });
        else if (cmd === "mediafire") await sock.sendMessage(jid, { document: { url: hit.url }, fileName: "mediafire_file", mimetype: "application/octet-stream" }, { quoted: msg });
        else if (hit.mime?.startsWith("image/")) await sock.sendMessage(jid, { image: { url: hit.url }, caption: `✅ ${cmd.toUpperCase()} (${hit.source})` }, { quoted: msg });
        else await sock.sendMessage(jid, { video: { url: hit.url }, caption: `✅ ${cmd.toUpperCase()} (${hit.source})` }, { quoted: msg });
      }
      if (cfg.autoTyping) await sock.sendPresenceUpdate("paused", jid).catch(() => {});
    }
  });

  sock.ev.on("call", async (calls) => {
    const cfg = getUserSettings(cleanPhone);
    if (!cfg.antiCallMain) return;
    for (const call of calls) await sock.rejectCall(call.id, call.from).catch(() => {});
  });

  return pairCode;
}

app.get("/health", (_req, res) => res.json({ ok: true, supabase: Boolean(supabase) }));
app.post("/api/pair", async (req, res) => {
  try {
    const phone = cleanNum(req.body?.phone);
    if (phone.length < 9) return res.status(400).json({ error: "Invalid phone" });
    const code = await startBot(phone, { requestPair: true });
    res.json({ ok: true, phone, code });
  } catch (e) {
    res.status(500).json({ error: e.message || "Pair error" });
  }
});
app.post("/api/panel/login", (req, res) => {
  const phone = cleanNum(req.body?.phone);
  const password = String(req.body?.password || "").trim();
  if (phone.length < 9 || !verifyPanelPassword(phone, password)) {
    return res.status(401).json({ error: "Number එක හෝ Password එක වැරදියි" });
  }
  res.json({ ok: true, phone, sessionToken: signSessionToken(phone), settings: getUserSettings(phone) });
});
app.get("/api/settings/:phone", requirePhoneOwner, (req, res) =>
  res.json({ ok: true, settings: getUserSettings(cleanNum(req.params.phone)) })
);
app.post("/api/settings/:phone", requirePhoneOwner, async (req, res) => {
  const phone = cleanNum(req.params.phone);
  const updated = await saveUserSettings(phone, req.body || {});
  res.json({ ok: true, settings: updated });
});

async function boot() {
  await loadDataFromSupabase();
  for (const d of fs.readdirSync(SESSIONS_DIR, { withFileTypes: true })) {
    if (d.isDirectory()) startBot(d.name).catch(() => {});
  }
  app.listen(PORT, () => console.log(`DASUN-MD running on ${PORT}`));
}
boot();
