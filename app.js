// ==========================================
// Buffer — E2E Encrypted HTTPS Room Sync (ntfy.sh)
// ==========================================

const NTFY_SERVERS = [
  "https://ntfy.adminforge.de",
  "https://ntfy.hostux.net",
  "https://ntfy.sh",
];
let activeNtfyIndex = 0;
function getNtfyBase() {
  return NTFY_SERVERS[activeNtfyIndex] || NTFY_SERVERS[0];
}
function getNtfyHost() {
  try {
    return new URL(getNtfyBase()).host;
  } catch {
    return getNtfyBase();
  }
}
const MAX_INLINE_B64 = 2400; // bytes of encrypted payload sent inline via POST
const SINGLE_PUT_LIMIT = 14 * 1024 * 1024; // 14 MB (ntfy.sh max attachment is 15 MB)
const CHUNK_SIZE = 10 * 1024 * 1024; // 10 MB per chunk for files > 14 MB
const MAX_FILE_SIZE = 50 * 1024 * 1024; // 50 MB max file size
const INITIAL_SINCE = "all";

const senderId = Math.random().toString(36).slice(2, 10);

let currentRoom = "";
let currentTopic = "";
let eventSource = null;
let pollTimer = null;
let isPollingMode = false;
let lastEventId = null;
let roomWipedAt = 0;
let pollInFlight = false;
let consecutivePollErrors = 0;
const seenIds = new Set();
const inFlightIds = new Set();
const seenMsgIds = new Set();
const chunkBuffers = new Map(); // fileId -> { meta, parts: Map<idx, Uint8Array>, total }

function makeMsgId() {
  return `${senderId}-${Date.now()}-${Math.random().toString(36).slice(2, 6)}`;
}

function getRoomShareUrl() {
  const srvParam = activeNtfyIndex > 0 ? `&srv=${activeNtfyIndex}` : "";
  return window.location.origin + window.location.pathname + "?room=" + encodeURIComponent(currentRoom) + srvParam;
}

// ---------- UI Helpers ----------
const $ = (id) => document.getElementById(id);

function showToast(msg) {
  const toast = $("toast");
  toast.textContent = msg;
  toast.classList.remove("hidden");
  clearTimeout(showToast._t);
  showToast._t = setTimeout(() => toast.classList.add("hidden"), 2600);
}

function setStatus(state, text) {
  const dot = $("connStatus").querySelector(".dot");
  dot.className = "dot " + state;
  $("connStatusText").textContent = text;
}

function setProgress(show, label = "", pct = 0) {
  const wrap = $("progressWrap");
  if (!show) {
    wrap.classList.add("hidden");
    return;
  }
  wrap.classList.remove("hidden");
  $("progressText").textContent = label;
  $("progressPct").textContent = pct + "%";
  $("progressFill").style.width = pct + "%";
}

function formatBytes(bytes) {
  if (bytes < 1024) return bytes + " Б";
  if (bytes < 1024 * 1024) return (bytes / 1024).toFixed(1) + " КБ";
  return (bytes / (1024 * 1024)).toFixed(2) + " МБ";
}

function escapeHtml(str) {
  return str.replace(/[&<>"']/g, (c) => ({
    "&": "&amp;",
    "<": "&lt;",
    ">": "&gt;",
    '"': "&quot;",
    "'": "&#39;",
  }[c]));
}

function isSingleHttpUrl(str) {
  const trimmed = str.trim();
  if (!/^https?:\/\/\S+$/i.test(trimmed)) return false;
  try {
    const u = new URL(trimmed);
    return u.protocol === "http:" || u.protocol === "https:";
  } catch {
    return false;
  }
}

// Theme toggle
if (localStorage.getItem("buffer_theme") === "light") {
  document.body.classList.add("light");
}
$("themeToggle").addEventListener("click", () => {
  document.body.classList.toggle("light");
  localStorage.setItem("buffer_theme", document.body.classList.contains("light") ? "light" : "dark");
});

// ---------- Base64 & Crypto (Web Crypto API) ----------
function bytesToBase64(bytes) {
  let bin = "";
  const step = 0x8000;
  for (let i = 0; i < bytes.length; i += step) {
    bin += String.fromCharCode(...bytes.subarray(i, i + step));
  }
  return btoa(bin);
}

function base64ToBytes(b64) {
  const bin = atob(b64.replace(/\s/g, ""));
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}

async function deriveTopic(roomCode) {
  const data = new TextEncoder().encode("proaltgen222-buffer-v2:" + roomCode.toLowerCase());
  const hash = new Uint8Array(await crypto.subtle.digest("SHA-256", data));
  let hex = "";
  for (let i = 0; i < 12; i++) {
    hex += hash[i].toString(16).padStart(2, "0");
  }
  return "buf-" + hex;
}

async function deriveKey(roomCode, salt) {
  const raw = new TextEncoder().encode("buf-key-v2:" + roomCode.toLowerCase());
  const keyMat = await crypto.subtle.importKey("raw", raw, "PBKDF2", false, ["deriveKey"]);
  return crypto.subtle.deriveKey(
    { name: "PBKDF2", salt, iterations: 100000, hash: "SHA-256" },
    keyMat,
    { name: "AES-GCM", length: 256 },
    false,
    ["encrypt", "decrypt"]
  );
}

async function packAndEncrypt(metaObj, bodyBytes, roomCode) {
  const metaBytes = new TextEncoder().encode(JSON.stringify(metaObj));
  const plain = new Uint8Array(4 + metaBytes.length + bodyBytes.length);
  new DataView(plain.buffer).setUint32(0, metaBytes.length, false);
  plain.set(metaBytes, 4);
  plain.set(bodyBytes, 4 + metaBytes.length);

  const salt = crypto.getRandomValues(new Uint8Array(16));
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const key = await deriveKey(roomCode, salt);
  const cipher = new Uint8Array(await crypto.subtle.encrypt({ name: "AES-GCM", iv }, key, plain));

  const out = new Uint8Array(16 + 12 + cipher.length);
  out.set(salt, 0);
  out.set(iv, 16);
  out.set(cipher, 28);
  return out;
}

async function decryptAndUnpack(packedBytes, roomCode) {
  const salt = packedBytes.slice(0, 16);
  const iv = packedBytes.slice(16, 28);
  const cipher = packedBytes.slice(28);
  const key = await deriveKey(roomCode, salt);
  const plain = new Uint8Array(await crypto.subtle.decrypt({ name: "AES-GCM", iv }, key, cipher));
  const metaLen = new DataView(plain.buffer).getUint32(0, false);
  const meta = JSON.parse(new TextDecoder().decode(plain.slice(4, 4 + metaLen)));
  const body = plain.slice(4 + metaLen);
  return { meta, body };
}

// ---------- QR Rendering ----------
function renderQR(url) {
  const container = $("qrContainer");
  container.innerHTML = "";
  if (typeof qrcode === "function") {
    const qr = qrcode(0, "M");
    qr.addData(url);
    qr.make();
    container.innerHTML = qr.createImgTag(4, 4);
  }
}

// ---------- Feed Rendering ----------
function clearFeedUI() {
  $("feed").innerHTML = `<p class="empty-hint">Пока пусто. Отправьте текст или файл с телефона или ПК.</p>`;
}

function addFeedItem(item) {
  const feed = $("feed");
  const empty = feed.querySelector(".empty-hint");
  if (empty) empty.remove();

  const el = document.createElement("div");
  el.className = "feed-item";
  const time = new Date(item.ts || Date.now()).toLocaleTimeString([], { hour: "2-digit", minute: "2-digit" });
  const dirLabel = item.isMine ? "Отправлено" : "Получено";

  if (item.kind === "text") {
    el.innerHTML = `
      <div class="feed-meta"><span>💬 ${dirLabel}</span><span>${time}</span></div>
      <div class="feed-text">${escapeHtml(item.text)}</div>
      <div class="feed-actions">
        <button class="btn-secondary copy-btn">📋 Копировать</button>
      </div>
    `;
    el.querySelector(".copy-btn").onclick = () => {
      navigator.clipboard.writeText(item.text);
      showToast("Скопировано!");
    };
    if (isSingleHttpUrl(item.text)) {
      const link = document.createElement("a");
      link.className = "btn-primary";
      link.href = item.text.trim();
      link.target = "_blank";
      link.rel = "noopener noreferrer";
      link.style.textDecoration = "none";
      link.textContent = "🔗 Открыть ссылку";
      el.querySelector(".feed-actions").appendChild(link);
    }
  } else {
    const url = URL.createObjectURL(item.blob);
    const isImage = item.mime && item.mime.startsWith("image/");
    const isPdf = item.mime === "application/pdf" || /\.pdf$/i.test(item.name || "");
    el.innerHTML = `
      <div class="feed-meta"><span>📎 ${dirLabel}</span><span>${time}</span></div>
      <div class="feed-text"><b>${escapeHtml(item.name)}</b> (${formatBytes(item.size)})</div>
      ${isImage ? `<img class="feed-img-preview" src="${url}" alt="${escapeHtml(item.name)}" />` : ""}
      <div class="feed-actions">
        <a class="btn-primary" href="${url}" download="${escapeHtml(item.name)}" style="text-decoration:none;display:inline-block;">⬇️ Скачать</a>
      </div>
    `;
    if (isImage || isPdf) {
      const toGemBtn = document.createElement("button");
      toGemBtn.type = "button";
      toGemBtn.className = "btn-secondary to-gemini-btn";
      toGemBtn.textContent = "✨ В Gemini";
      toGemBtn.onclick = async () => {
        const mime = item.mime || (isPdf ? "application/pdf" : "image/jpeg");
        const file = new File([item.blob], item.name || "attachment", { type: mime });
        await addGeminiFiles([file]);
        switchView("gemini");
        $("geminiInput").focus();
      };
      el.querySelector(".feed-actions").appendChild(toGemBtn);
    }
  }
  feed.prepend(el);
}

// ---------- Receiving & Sync (SSE + Polling Fallback) ----------
async function fetchAttachmentWithRetry(url, retries = 2) {
  let targetUrl = url;
  if (window.location.protocol === "https:" && targetUrl.startsWith("http://")) {
    targetUrl = "https://" + targetUrl.slice(7);
  }
  let lastErr = null;
  for (let attempt = 0; attempt <= retries; attempt++) {
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), 60000);
    try {
      const res = await fetch(targetUrl, { cache: "no-store", signal: controller.signal });
      if (!res.ok) {
        const err = new Error("HTTP " + res.status);
        if (res.status === 429 || res.status >= 500) {
          lastErr = err;
        } else {
          throw err;
        }
      } else {
        return new Uint8Array(await res.arrayBuffer());
      }
    } catch (err) {
      lastErr = err;
      if (err && err.message && /^HTTP 4\d\d$/.test(err.message) && err.message !== "HTTP 429") {
        throw err;
      }
    } finally {
      clearTimeout(timer);
    }
    if (attempt < retries) {
      await new Promise((r) => setTimeout(r, 1500 * (attempt + 1)));
    }
  }
  throw lastErr || new Error("Ошибка загрузки вложения");
}

async function handleNtfyMessage(msg) {
  if (!msg || !msg.id) return true;
  if (seenIds.has(msg.id) || inFlightIds.has(msg.id)) return true;

  inFlightIds.add(msg.id);
  const room = currentRoom;
  const topic = currentTopic;
  let packed = null;
  let showedSingleProgress = false;

  try {
    if (msg.attachment && msg.attachment.url) {
      if (chunkBuffers.size === 0) {
        setProgress(true, "Загрузка файла...", 50);
        showedSingleProgress = true;
      }
      try {
        packed = await fetchAttachmentWithRetry(msg.attachment.url, 2);
      } catch (err) {
        if (showedSingleProgress) setProgress(false);
        console.error("Attachment download failed:", err);
        showToast("Ошибка загрузки файла: " + (err && err.message ? err.message : "сеть"));
        return false;
      }
      if (showedSingleProgress) setProgress(false);
    } else if (typeof msg.message === "string" && msg.message.startsWith("enc:")) {
      packed = base64ToBytes(msg.message.slice(4));
    } else {
      seenIds.add(msg.id);
      return true;
    }

    if (currentTopic !== topic) return true;
    seenIds.add(msg.id);

    const { meta, body } = await decryptAndUnpack(packed, room);
    const isMine = meta.senderId === senderId;

    if (meta.msgId && seenMsgIds.has(meta.msgId)) {
      return true;
    }

    if (meta.kind === "wipe") {
      if (meta.msgId) seenMsgIds.add(meta.msgId);
      roomWipedAt = Math.max(roomWipedAt, meta.ts || (msg.time ? msg.time * 1000 : Date.now()));
      chunkBuffers.clear();
      setProgress(false);
      clearFeedUI();
      if (!isMine) showToast("История комнаты очищена");
      return true;
    }

    const itemTs = meta.ts || (msg.time ? msg.time * 1000 : Date.now());
    if (roomWipedAt && itemTs <= roomWipedAt) {
      return true;
    }

    if (meta.kind === "text") {
      if (meta.msgId) seenMsgIds.add(meta.msgId);
      const text = new TextDecoder().decode(body);
      addFeedItem({ kind: "text", text, isMine, ts: meta.ts });
      if (!isMine) showToast("Получен текст!");
    } else if (meta.kind === "file") {
      if (meta.msgId) seenMsgIds.add(meta.msgId);
      const blob = new Blob([body], { type: meta.mime || "application/octet-stream" });
      addFeedItem({ kind: "file", name: meta.name, size: meta.size, mime: meta.mime, blob, isMine, ts: meta.ts });
      if (!isMine) showToast("Получен файл: " + meta.name);
    } else if (meta.kind === "file-chunk") {
      let buf = chunkBuffers.get(meta.fileId);
      if (!buf) {
        buf = { meta, parts: new Map(), total: meta.total };
        chunkBuffers.set(meta.fileId, buf);
      }
      buf.parts.set(meta.idx, body);
      const pct = Math.min(100, Math.round((buf.parts.size / buf.total) * 100));
      setProgress(true, `Получение: ${meta.name} (${buf.parts.size}/${buf.total})`, pct);

      if (buf.parts.size === buf.total) {
        if (meta.msgId) seenMsgIds.add(meta.msgId);
        const ordered = [];
        for (let i = 0; i < buf.total; i++) {
          ordered.push(buf.parts.get(i));
        }
        const blob = new Blob(ordered, { type: meta.mime || "application/octet-stream" });
        chunkBuffers.delete(meta.fileId);
        setProgress(false);
        addFeedItem({ kind: "file", name: meta.name, size: meta.size, mime: meta.mime, blob, isMine, ts: meta.ts });
        if (!isMine) showToast("Файл получен: " + meta.name);
      }
    }
    return true;
  } catch {
    // Ignore undecryptable or malformed messages
    return true;
  } finally {
    inFlightIds.delete(msg.id);
  }
}

async function pollOnce(initial = false, forceAll = false) {
  if (!currentTopic) return false;
  if (pollInFlight && !initial) return true;
  pollInFlight = true;
  const topic = currentTopic;
  const since = initial || forceAll || !lastEventId ? INITIAL_SINCE : lastEventId;
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), 8000);
  try {
    let res = await fetch(`${getNtfyBase()}/${topic}/json?poll=1&since=${encodeURIComponent(since)}`, {
      cache: "no-store",
      signal: controller.signal,
    });
    if (!res.ok && lastEventId && (res.status === 400 || res.status === 404)) {
      res = await fetch(`${getNtfyBase()}/${topic}/json?poll=1&since=${INITIAL_SINCE}`, {
        cache: "no-store",
        signal: controller.signal,
      });
    }
    if (!res.ok) throw new Error("HTTP " + res.status);

    const text = await res.text();
    if (currentTopic !== topic) return false;
    const lines = text.split("\n");
    const msgs = [];
    for (const line of lines) {
      const trimmed = line.trim();
      if (!trimmed) continue;
      try {
        const obj = JSON.parse(trimmed);
        if (obj.event === "message") {
          msgs.push(obj);
        }
      } catch {
        // Ignore malformed line
      }
    }

    if (initial && msgs.length > 0) {
      for (const obj of msgs) {
        if (typeof obj.message === "string" && obj.message.startsWith("enc:")) {
          try {
            const packed = base64ToBytes(obj.message.slice(4));
            const { meta } = await decryptAndUnpack(packed, currentRoom);
            if (meta && meta.kind === "wipe") {
              roomWipedAt = Math.max(roomWipedAt, meta.ts || (obj.time ? obj.time * 1000 : 0));
            }
          } catch {
            // Ignore undecryptable message
          }
        }
      }
    }

    let anyDownloadFailed = false;
    for (const obj of msgs) {
      const msgMs = obj.time ? obj.time * 1000 : Date.now();
      if (roomWipedAt && msgMs <= roomWipedAt - 2000) {
        if (obj.id) {
          seenIds.add(obj.id);
          if (!anyDownloadFailed) lastEventId = obj.id;
        }
        continue;
      }
      const ok = await handleNtfyMessage(obj);
      if (!ok) {
        anyDownloadFailed = true;
      } else if (!anyDownloadFailed && obj.id) {
        lastEventId = obj.id;
      }
    }

    consecutivePollErrors = 0;
    if (isPollingMode) {
      setStatus("online", `Подключено (HTTPS опрос · ${getNtfyHost()})`);
    }
    return true;
  } catch {
    consecutivePollErrors++;
    if (initial || consecutivePollErrors >= 2) {
      setStatus("offline", "Нет связи с сервером");
    }
    return false;
  } finally {
    clearTimeout(timer);
    pollInFlight = false;
  }
}

function startPolling(intervalMs = 6000) {
  if (pollTimer) clearTimeout(pollTimer);
  isPollingMode = true;
  const loop = async () => {
    if (!isPollingMode) return;
    await pollOnce(false);
    if (isPollingMode) {
      const delay = consecutivePollErrors > 0
        ? Math.min(30000, intervalMs * Math.pow(2, Math.min(consecutivePollErrors, 3)))
        : intervalMs;
      pollTimer = setTimeout(loop, delay);
    }
  };
  pollTimer = setTimeout(loop, intervalMs);
}

function openSSE() {
  if (eventSource) {
    eventSource.close();
    eventSource = null;
  }
  const since = lastEventId || INITIAL_SINCE;
  eventSource = new EventSource(`${getNtfyBase()}/${currentTopic}/sse?since=${encodeURIComponent(since)}`);

  eventSource.onopen = () => {
    isPollingMode = false;
    consecutivePollErrors = 0;
    if (pollTimer) {
      clearTimeout(pollTimer);
      pollTimer = null;
    }
    setStatus("online", `Подключено (HTTPS поток · ${getNtfyHost()})`);
  };

  eventSource.onmessage = (e) => {
    try {
      const obj = JSON.parse(e.data);
      if (obj.event === "message") {
        handleNtfyMessage(obj).then((ok) => {
          if (ok && obj.id) lastEventId = obj.id;
        });
      }
    } catch {
      // Ignore parse error
    }
  };

  eventSource.onerror = () => {
    if (eventSource) {
      eventSource.close();
      eventSource = null;
    }
    setStatus("connecting", "Переход на HTTPS опрос...");
    startPolling(6000);
    pollOnce(false);
  };
}

async function enterRoom(rawCode) {
  const code = (rawCode || "").trim() || String(Math.floor(1000 + Math.random() * 9000));
  currentRoom = code;

  if (eventSource) {
    eventSource.close();
    eventSource = null;
  }
  if (pollTimer) {
    clearTimeout(pollTimer);
    pollTimer = null;
  }
  isPollingMode = false;
  pollInFlight = false;
  consecutivePollErrors = 0;
  roomWipedAt = 0;
  seenIds.clear();
  inFlightIds.clear();
  seenMsgIds.clear();
  lastEventId = null;
  chunkBuffers.clear();
  clearFeedUI();

  $("roomCode").textContent = code;
  $("joinRoomInput").value = "";
  renderQR(getRoomShareUrl());

  setStatus("connecting", "Подключение по HTTPS...");
  currentTopic = await deriveTopic(code);

  const startIdx = activeNtfyIndex;
  let ok = await pollOnce(true);
  if (!ok) {
    for (let i = 0; i < NTFY_SERVERS.length; i++) {
      if (i === startIdx) continue;
      activeNtfyIndex = i;
      ok = await pollOnce(true);
      if (ok) {
        renderQR(getRoomShareUrl());
        break;
      }
    }
  }
  if (ok) {
    setStatus("online", `Подключено (HTTPS · ${getNtfyHost()})`);
    openSSE();
  } else {
    activeNtfyIndex = startIdx;
    setStatus("offline", "Нет связи с сервером");
    startPolling(8000);
  }
}

// ---------- Sending ----------
function uploadBinaryToNtfy(bytes, label, onProgress) {
  return new Promise((resolve, reject) => {
    const xhr = new XMLHttpRequest();
    xhr.open("POST", `${getNtfyBase()}/${currentTopic}`, true);
    xhr.timeout = 60000;
    xhr.setRequestHeader("Filename", "item.bin");
    xhr.setRequestHeader("Content-Type", "application/octet-stream");

    xhr.upload.onprogress = (e) => {
      if (e.lengthComputable && onProgress) {
        onProgress(e.loaded, e.total);
      }
    };
    xhr.onload = () => {
      if (xhr.status >= 200 && xhr.status < 300) {
        try {
          resolve(JSON.parse(xhr.responseText));
        } catch {
          resolve({});
        }
      } else if (xhr.status === 429) {
        reject(new Error("HTTP 429 (лимит сервера, попробуйте позже)"));
      } else {
        reject(new Error("HTTP " + xhr.status));
      }
    };
    xhr.onerror = () => reject(new Error("Network error"));
    xhr.ontimeout = () => reject(new Error("Таймаут загрузки"));
    xhr.send(bytes);
  });
}

async function sendText() {
  const text = $("textInput").value;
  if (!text.trim() || !currentTopic) return;

  const btn = $("sendTextBtn");
  btn.disabled = true;
  const controller = new AbortController();
  const postTimer = setTimeout(() => controller.abort(), 15000);
  try {
    const bodyBytes = new TextEncoder().encode(text);
    const msgId = makeMsgId();
    const meta = { kind: "text", msgId, senderId, ts: Date.now() };
    const encrypted = await packAndEncrypt(meta, bodyBytes, currentRoom);

    let respData = null;
    if (encrypted.length <= MAX_INLINE_B64) {
      const res = await fetch(`${getNtfyBase()}/${currentTopic}`, {
        method: "POST",
        headers: { "Content-Type": "text/plain; charset=utf-8" },
        body: "enc:" + bytesToBase64(encrypted),
        signal: controller.signal,
      });
      if (!res.ok) {
        throw new Error(res.status === 429 ? "HTTP 429 (лимит сервера, попробуйте позже)" : "HTTP " + res.status);
      }
      respData = await res.json();
    } else {
      setProgress(true, "Отправка текста...", 50);
      respData = await uploadBinaryToNtfy(encrypted, "Текст", (loaded, total) => {
        setProgress(true, "Отправка текста...", Math.round((loaded / total) * 100));
      });
      setProgress(false);
    }

    if (respData && respData.id) {
      seenIds.add(respData.id);
    }
    if (!seenMsgIds.has(msgId)) {
      seenMsgIds.add(msgId);
      addFeedItem({ kind: "text", text, isMine: true, ts: meta.ts });
    }
    $("textInput").value = "";
    showToast("Отправлено!");
  } catch (err) {
    setProgress(false);
    const msg = err && err.name === "AbortError" ? "Таймаут отправки (15с)" : err.message;
    showToast("Ошибка отправки: " + msg);
  } finally {
    clearTimeout(postTimer);
    btn.disabled = false;
  }
}

async function sendFiles(fileList) {
  if (!currentTopic) return;
  for (const file of fileList) {
    if (file.size > MAX_FILE_SIZE) {
      showToast(`Файл ${file.name} больше 50 МБ`);
      continue;
    }

    try {
      const ts = Date.now();
      const msgId = makeMsgId();
      if (file.size <= SINGLE_PUT_LIMIT) {
        setProgress(true, "Шифрование: " + file.name, 0);
        const bytes = new Uint8Array(await file.arrayBuffer());
        const meta = { kind: "file", msgId, name: file.name, mime: file.type, size: file.size, senderId, ts };
        const encrypted = await packAndEncrypt(meta, bytes, currentRoom);

        let resp = null;
        if (encrypted.length <= MAX_INLINE_B64) {
          setProgress(true, "Отправка: " + file.name, 50);
          const res = await fetch(`${getNtfyBase()}/${currentTopic}`, {
            method: "POST",
            headers: { "Content-Type": "text/plain; charset=utf-8" },
            body: "enc:" + bytesToBase64(encrypted),
          });
          if (!res.ok) {
            throw new Error(res.status === 429 ? "HTTP 429 (лимит сервера, попробуйте позже)" : "HTTP " + res.status);
          }
          resp = await res.json();
        } else {
          resp = await uploadBinaryToNtfy(encrypted, file.name, (loaded, total) => {
            setProgress(true, "Отправка: " + file.name, Math.round((loaded / total) * 100));
          });
        }
        if (resp && resp.id) {
          seenIds.add(resp.id);
        }
      } else {
        const totalChunks = Math.ceil(file.size / CHUNK_SIZE);
        const fileId = Math.random().toString(36).slice(2, 10);

        for (let idx = 0; idx < totalChunks; idx++) {
          const start = idx * CHUNK_SIZE;
          const end = Math.min(file.size, start + CHUNK_SIZE);
          const sliceBytes = new Uint8Array(await file.slice(start, end).arrayBuffer());
          const meta = {
            kind: "file-chunk",
            msgId,
            fileId,
            idx,
            total: totalChunks,
            name: file.name,
            mime: file.type,
            size: file.size,
            senderId,
            ts,
          };
          const encrypted = await packAndEncrypt(meta, sliceBytes, currentRoom);
          const resp = await uploadBinaryToNtfy(encrypted, file.name, (loaded, total) => {
            const overall = ((idx + loaded / total) / totalChunks) * 100;
            setProgress(true, `Отправка: ${file.name} (${idx + 1}/${totalChunks})`, Math.round(overall));
          });
          if (resp && resp.id) {
            seenIds.add(resp.id);
          }
        }
      }

      setProgress(false);
      if (!seenMsgIds.has(msgId)) {
        seenMsgIds.add(msgId);
        addFeedItem({ kind: "file", name: file.name, size: file.size, mime: file.type, blob: file, isMine: true, ts });
      }
      showToast("Файл отправлен: " + file.name);
    } catch (err) {
      setProgress(false);
      showToast("Ошибка отправки файла: " + err.message);
    }
  }
}

// ---------- Event Listeners ----------
$("copyLinkBtn").addEventListener("click", () => {
  navigator.clipboard.writeText(getRoomShareUrl());
  showToast("Ссылка скопирована!");
});

async function wipeRoom() {
  if (!currentTopic) return;
  const ts = Date.now();
  try {
    const encrypted = await packAndEncrypt({ kind: "wipe", msgId: makeMsgId(), senderId, ts }, new Uint8Array(0), currentRoom);
    await fetch(`${getNtfyBase()}/${currentTopic}`, {
      method: "POST",
      headers: { "Content-Type": "text/plain; charset=utf-8" },
      body: "enc:" + bytesToBase64(encrypted),
    });
  } catch {
    // Even if wipe broadcast fails, still rotate local room
  }
  await enterRoom("");
  showToast("Комната стёрта, создан новый код");
}

$("joinRoomInput").addEventListener("input", (e) => {
  const val = e.target.value.trim();
  if (/^\d{4}$/.test(val) && val !== currentRoom) {
    enterRoom(val);
    showToast("Подключение к комнате " + val);
  }
});

$("joinRoomBtn").addEventListener("click", () => {
  const val = $("joinRoomInput").value.trim();
  if (val) enterRoom(val);
});

$("joinRoomInput").addEventListener("keydown", (e) => {
  if (e.key === "Enter") {
    const val = $("joinRoomInput").value.trim();
    if (val) enterRoom(val);
  }
});

$("sendTextBtn").addEventListener("click", sendText);
$("textInput").addEventListener("keydown", (e) => {
  if (e.key === "Enter" && (e.ctrlKey || e.metaKey)) sendText();
});

$("pasteBtn").addEventListener("click", async () => {
  try {
    $("textInput").value = await navigator.clipboard.readText();
  } catch {
    showToast("Разрешите доступ к буферу обмена");
  }
});

$("refreshBtn").addEventListener("click", async () => {
  const ok = await pollOnce(false, true);
  if (ok) showToast("Список обновлён");
});

$("clearFeedBtn").addEventListener("click", wipeRoom);

$("cameraBtn").addEventListener("click", () => $("cameraInput").click());
$("cameraInput").addEventListener("change", (e) => {
  if (e.target.files.length) {
    const files = Array.from(e.target.files).map((f) => {
      const ext = (f.type && f.type.split("/")[1]) || "jpg";
      return new File([f], `photo_${Date.now()}.${ext}`, { type: f.type || "image/jpeg" });
    });
    sendFiles(files);
  }
  e.target.value = "";
});

$("pickFileBtn").addEventListener("click", () => $("fileInput").click());
$("fileInput").addEventListener("change", (e) => {
  if (e.target.files.length) sendFiles(e.target.files);
  e.target.value = "";
});

const dropZone = $("dropZone");
let dragCounter = 0;
document.addEventListener("dragenter", (e) => {
  if ($("view-buffer").classList.contains("hidden")) return;
  if (e.dataTransfer && Array.from(e.dataTransfer.types).includes("Files")) {
    dragCounter++;
    dropZone.classList.add("dragover");
  }
});
document.addEventListener("dragleave", () => {
  if ($("view-buffer").classList.contains("hidden")) return;
  dragCounter = Math.max(0, dragCounter - 1);
  if (dragCounter === 0) dropZone.classList.remove("dragover");
});
document.addEventListener("dragover", (e) => {
  if ($("view-buffer").classList.contains("hidden")) return;
  if (e.dataTransfer && Array.from(e.dataTransfer.types).includes("Files")) {
    e.preventDefault();
  }
});
document.addEventListener("drop", (e) => {
  if ($("view-buffer").classList.contains("hidden")) return;
  if (e.dataTransfer && e.dataTransfer.files && e.dataTransfer.files.length) {
    e.preventDefault();
    dragCounter = 0;
    dropZone.classList.remove("dragover");
    sendFiles(e.dataTransfer.files);
  }
});

document.addEventListener("paste", (e) => {
  const items = e.clipboardData && e.clipboardData.items ? Array.from(e.clipboardData.items) : [];
  const fileItems = items.filter((it) => it.kind === "file");

  if (!$("view-gemini").classList.contains("hidden")) {
    if (fileItems.length > 0) {
      e.preventDefault();
      const files = fileItems
        .map((it) => it.getAsFile())
        .filter(Boolean)
        .map((f) => {
          if (!f.name || f.name === "image.png") {
            const ext = (f.type && f.type.split("/")[1]) || "png";
            return new File([f], `screenshot_${Date.now()}.${ext}`, { type: f.type || "image/png" });
          }
          return f;
        });
      if (files.length) addGeminiFiles(files);
    }
    return;
  }

  if (fileItems.length > 0) {
    e.preventDefault();
    const files = fileItems
      .map((it) => it.getAsFile())
      .filter(Boolean)
      .map((f) => {
        if (!f.name || f.name === "image.png") {
          const ext = (f.type && f.type.split("/")[1]) || "png";
          return new File([f], `screenshot_${Date.now()}.${ext}`, { type: f.type });
        }
        return f;
      });
    if (files.length) sendFiles(files);
    return;
  }

  const active = document.activeElement;
  const isEditable =
    active &&
    (active.tagName === "INPUT" ||
      active.tagName === "TEXTAREA" ||
      active.tagName === "SELECT" ||
      active.isContentEditable);
  if (!isEditable) {
    const txt = e.clipboardData && e.clipboardData.getData("text/plain");
    if (txt) {
      e.preventDefault();
      $("textInput").value = txt;
      $("textInput").focus();
      showToast("Текст вставлен — нажмите Ctrl+Enter для отправки");
    }
  }
});

document.addEventListener("visibilitychange", () => {
  if (document.visibilityState === "visible") {
    pollOnce(false);
  }
});

// Start initial room from ?room= or random 4-digit code, stripping ?room= from URL bar
const urlParams = new URLSearchParams(window.location.search);
const initialRoom = urlParams.get("room") || "";
const srvParam = parseInt(urlParams.get("srv") || "", 10);
if (!Number.isNaN(srvParam) && srvParam >= 0 && srvParam < NTFY_SERVERS.length) {
  activeNtfyIndex = srvParam;
}
if (window.location.search) {
  history.replaceState(null, "", window.location.pathname);
}
enterRoom(initialRoom).catch((err) => {
  setStatus("offline", "Ошибка: " + (err && err.message ? err.message : "неизвестная"));
});

// ==========================================
// Gemini Proxy Chat (via Netlify Function)
// ==========================================
const GEMINI_MAX_PDF_BYTES = 4 * 1024 * 1024;
const GEMINI_MAX_TOTAL_B64 = 5.4 * 1024 * 1024;
const GEMINI_IMG_MAX_DIM = 1600;

let geminiPendingAttachments = [];

function switchView(view) {
  document.querySelectorAll(".mode-btn").forEach((b) => {
    b.classList.toggle("active", b.dataset.view === view);
  });
  $("view-buffer").classList.toggle("hidden", view !== "buffer");
  $("view-gemini").classList.toggle("hidden", view !== "gemini");
}

document.querySelectorAll(".mode-btn").forEach((btn) => {
  btn.addEventListener("click", () => switchView(btn.dataset.view));
});

const savedProxy = localStorage.getItem("buffer_gemini_proxy");
const OLD_EDGE_PROXY = "https://buffer-site.netlify.app/api/gemini";
const WORKING_PROXY = "https://buffer-site.netlify.app/.netlify/functions/gemini";
const defaultProxy = window.location.hostname.endsWith(".netlify.app")
  ? "/.netlify/functions/gemini"
  : !savedProxy || savedProxy === OLD_EDGE_PROXY
  ? WORKING_PROXY
  : savedProxy;
$("geminiProxyUrl").value = defaultProxy;
if (savedProxy === OLD_EDGE_PROXY) {
  localStorage.setItem("buffer_gemini_proxy", WORKING_PROXY);
}
$("geminiProxyUrl").addEventListener("change", () => {
  localStorage.setItem("buffer_gemini_proxy", $("geminiProxyUrl").value.trim());
});

$("geminiPin").value = sessionStorage.getItem("buffer_gemini_pin") || "";
$("geminiPin").addEventListener("input", () => {
  sessionStorage.setItem("buffer_gemini_pin", $("geminiPin").value.trim());
});

$("geminiSettingsToggle").addEventListener("click", () => {
  $("geminiProxyRow").classList.toggle("hidden");
});

const geminiHistory = [];

async function compressImageIfNeeded(file) {
  let bitmap = null;
  let width = 0;
  let height = 0;
  let objectUrl = null;
  try {
    if (typeof createImageBitmap === "function") {
      bitmap = await createImageBitmap(file);
      width = bitmap.width;
      height = bitmap.height;
    } else {
      objectUrl = URL.createObjectURL(file);
      const img = await new Promise((resolve, reject) => {
        const i = new Image();
        i.onload = () => resolve(i);
        i.onerror = reject;
        i.src = objectUrl;
      });
      bitmap = img;
      width = img.naturalWidth;
      height = img.naturalHeight;
    }

    if (file.size <= 400 * 1024 && width <= GEMINI_IMG_MAX_DIM && height <= GEMINI_IMG_MAX_DIM) {
      const raw = new Uint8Array(await file.arrayBuffer());
      return { mimeType: file.type || "image/png", base64: bytesToBase64(raw), previewUrl: URL.createObjectURL(file) };
    }

    const scale = Math.min(1, GEMINI_IMG_MAX_DIM / Math.max(width, height));
    const targetW = Math.max(1, Math.round(width * scale));
    const targetH = Math.max(1, Math.round(height * scale));
    const canvas = document.createElement("canvas");
    canvas.width = targetW;
    canvas.height = targetH;
    const ctx = canvas.getContext("2d");
    ctx.fillStyle = "#ffffff";
    ctx.fillRect(0, 0, targetW, targetH);
    ctx.drawImage(bitmap, 0, 0, targetW, targetH);

    const blob = await new Promise((resolve) => canvas.toBlob(resolve, "image/jpeg", 0.85));
    const bytes = new Uint8Array(await blob.arrayBuffer());
    return { mimeType: "image/jpeg", base64: bytesToBase64(bytes), previewUrl: URL.createObjectURL(blob) };
  } finally {
    if (bitmap && typeof bitmap.close === "function") bitmap.close();
    if (objectUrl) URL.revokeObjectURL(objectUrl);
  }
}

function renderGeminiAttachments() {
  const box = $("geminiAttachments");
  box.innerHTML = "";
  if (geminiPendingAttachments.length === 0) {
    box.classList.add("hidden");
    return;
  }
  box.classList.remove("hidden");

  geminiPendingAttachments.forEach((att, idx) => {
    const chip = document.createElement("div");
    chip.className = "gemini-att-chip";
    if (att.mimeType.startsWith("image/")) {
      const img = document.createElement("img");
      img.src = att.previewUrl;
      img.alt = att.name;
      chip.appendChild(img);
    } else {
      const pill = document.createElement("div");
      pill.className = "gemini-att-pdf";
      pill.textContent = "📄 " + att.name;
      chip.appendChild(pill);
    }

    const rm = document.createElement("button");
    rm.type = "button";
    rm.className = "gemini-att-remove";
    rm.textContent = "×";
    rm.title = "Удалить";
    rm.onclick = () => {
      if (att.previewUrl) URL.revokeObjectURL(att.previewUrl);
      geminiPendingAttachments.splice(idx, 1);
      renderGeminiAttachments();
    };
    chip.appendChild(rm);
    box.appendChild(chip);
  });
}

async function addGeminiFiles(fileList) {
  for (const file of fileList) {
    const isImage = file.type && file.type.startsWith("image/");
    const isPdf = file.type === "application/pdf" || /\.pdf$/i.test(file.name || "");
    if (!isImage && !isPdf) {
      showToast("Поддерживаются только картинки и PDF");
      continue;
    }

    let prepared;
    try {
      if (isPdf) {
        if (file.size > GEMINI_MAX_PDF_BYTES) {
          showToast("PDF больше 4 МБ (лимит прокси)");
          continue;
        }
        const bytes = new Uint8Array(await file.arrayBuffer());
        prepared = { mimeType: "application/pdf", base64: bytesToBase64(bytes), previewUrl: "" };
      } else {
        prepared = await compressImageIfNeeded(file);
      }
    } catch {
      showToast("Не удалось обработать файл: " + (file.name || ""));
      continue;
    }

    const currentB64 = geminiPendingAttachments.reduce((acc, a) => acc + a.base64.length, 0);
    if (currentB64 + prepared.base64.length > GEMINI_MAX_TOTAL_B64) {
      if (prepared.previewUrl) URL.revokeObjectURL(prepared.previewUrl);
      showToast("Суммарный размер вложений превышает лимит (~4 МБ)");
      break;
    }

    geminiPendingAttachments.push({
      id: Math.random().toString(36).slice(2, 9),
      name: file.name || (isPdf ? "document.pdf" : "image.png"),
      mimeType: prepared.mimeType,
      base64: prepared.base64,
      previewUrl: prepared.previewUrl,
    });
  }
  renderGeminiAttachments();
}

function renderMarkdownSafe(src) {
  let escaped = escapeHtml(src || "");
  const fenceCount = (escaped.match(/```/g) || []).length;
  if (fenceCount % 2 === 1) {
    escaped += "\n```";
  }
  const codeBlocks = [];

  escaped = escaped.replace(/```([a-zA-Z0-9_-]*)\r?\n([\s\S]*?)```/g, (_, lang, code) => {
    const idx = codeBlocks.length;
    const label = lang || "code";
    codeBlocks.push(
      `<div class="md-code-wrap"><div class="md-code-header"><span>${label}</span><button type="button" class="btn-secondary btn-small md-copy-code">Копировать</button></div><pre><code>${code.replace(/\n$/, "")}</code></pre></div>`
    );
    return `@@CODEBLOCK_${idx}@@`;
  });

  escaped = escaped.replace(/`([^`\n]+)`/g, '<code class="md-inline-code">$1</code>');
  escaped = escaped.replace(/\*\*([^*\n]+)\*\*/g, "<strong>$1</strong>");
  escaped = escaped.replace(/\*([^*\n]+)\*/g, "<em>$1</em>");

  const lines = escaped.split(/\r?\n/);
  const out = [];
  let listType = null;

  const closeList = () => {
    if (listType) {
      out.push(`</${listType}>`);
      listType = null;
    }
  };

  for (const line of lines) {
    if (/^@@CODEBLOCK_\d+@@$/.test(line.trim())) {
      closeList();
      out.push(line.trim());
      continue;
    }
    const hMatch = line.match(/^(#{1,4})\s+(.+)$/);
    if (hMatch) {
      closeList();
      const lvl = hMatch[1].length;
      out.push(`<h${lvl}>${hMatch[2]}</h${lvl}>`);
      continue;
    }
    const ulMatch = line.match(/^[-*]\s+(.+)$/);
    if (ulMatch) {
      if (listType !== "ul") {
        closeList();
        listType = "ul";
        out.push("<ul>");
      }
      out.push(`<li>${ulMatch[1]}</li>`);
      continue;
    }
    const olMatch = line.match(/^\d+\.\s+(.+)$/);
    if (olMatch) {
      if (listType !== "ol") {
        closeList();
        listType = "ol";
        out.push("<ol>");
      }
      out.push(`<li>${olMatch[1]}</li>`);
      continue;
    }
    closeList();
    if (line.trim() === "") {
      out.push("");
    } else {
      out.push(`<p>${line}</p>`);
    }
  }
  closeList();

  let html = out.join("\n");
  html = html.replace(/@@CODEBLOCK_(\d+)@@/g, (_, idx) => codeBlocks[Number(idx)] || "");
  return html;
}

$("geminiMessages").addEventListener("click", (e) => {
  const btn = e.target.closest(".md-copy-code");
  if (!btn) return;
  const codeEl = btn.closest(".md-code-wrap")?.querySelector("pre code");
  if (codeEl) {
    navigator.clipboard.writeText(codeEl.textContent || "");
    showToast("Код скопирован!");
  }
});

function createGeminiMsgEl(role, text, attachments = []) {
  const box = $("geminiMessages");
  const empty = box.querySelector(".empty-hint");
  if (empty) empty.remove();

  const el = document.createElement("div");
  el.className = "gemini-msg " + role;
  const label = role === "user" ? "Вы" : "Gemini";
  el.innerHTML = `<div class="gemini-msg-role"><span>${label}</span></div>`;

  if (attachments.length > 0) {
    const attWrap = document.createElement("div");
    attWrap.className = "gemini-msg-attachments";
    for (const att of attachments) {
      if (att.mimeType.startsWith("image/")) {
        const img = document.createElement("img");
        img.src = `data:${att.mimeType};base64,${att.base64}`;
        img.alt = att.name;
        attWrap.appendChild(img);
      } else {
        const pill = document.createElement("div");
        pill.className = "gemini-msg-pdf-pill";
        pill.textContent = "📄 " + att.name;
        attWrap.appendChild(pill);
      }
    }
    el.appendChild(attWrap);
  }

  const textEl = document.createElement("div");
  textEl.className = "gemini-msg-text";
  if (role === "model") {
    textEl.innerHTML = renderMarkdownSafe(text);
  } else {
    textEl.textContent = text;
  }
  el.appendChild(textEl);

  box.appendChild(el);
  box.scrollTop = box.scrollHeight;
  return el;
}

function attachGeminiActions(el, getText) {
  const actions = document.createElement("div");
  actions.className = "feed-actions";
  actions.style.marginTop = "8px";

  const copyBtn = document.createElement("button");
  copyBtn.className = "btn-secondary btn-small";
  copyBtn.textContent = "📋 Копировать";
  copyBtn.onclick = () => {
    navigator.clipboard.writeText(getText());
    showToast("Скопировано!");
  };

  const toBufBtn = document.createElement("button");
  toBufBtn.className = "btn-secondary btn-small";
  toBufBtn.textContent = "⚡ В буфер комнаты";
  toBufBtn.onclick = () => {
    $("textInput").value = getText();
    sendText();
  };

  actions.appendChild(copyBtn);
  actions.appendChild(toBufBtn);
  el.appendChild(actions);
}

function renderGeminiMsg(role, text, attachments = []) {
  const el = createGeminiMsgEl(role, text, attachments);
  if (role === "model") {
    attachGeminiActions(el, () => text);
  }
}

function pruneOldHistoryAttachments() {
  const maxBytes = 4.8 * 1024 * 1024;
  if (JSON.stringify(geminiHistory).length <= maxBytes) return;
  for (let i = 0; i < geminiHistory.length - 1; i++) {
    const turn = geminiHistory[i];
    if (!turn || !Array.isArray(turn.parts)) continue;
    let changed = false;
    turn.parts = turn.parts.map((p) => {
      if (p.inlineData) {
        changed = true;
        return { text: "[Предыдущее вложение]" };
      }
      return p;
    });
    if (changed && JSON.stringify(geminiHistory).length <= maxBytes) break;
  }
}

async function sendGemini() {
  const rawPrompt = $("geminiInput").value.trim();
  const proxyUrl = $("geminiProxyUrl").value.trim();
  const attachments = geminiPendingAttachments.slice();

  if (!rawPrompt && attachments.length === 0) return;
  if (!proxyUrl) {
    showToast("Укажите URL Netlify-прокси в ⚙️!");
    return;
  }

  const prompt = rawPrompt || "Разбери и помоги решить/объяснить то, что на изображении/в файле.";
  const btn = $("geminiSendBtn");
  btn.disabled = true;
  $("geminiInput").value = "";

  const userParts = attachments.map((att) => ({
    inlineData: { mimeType: att.mimeType, data: att.base64 },
  }));
  userParts.push({ text: prompt });

  geminiHistory.push({ role: "user", parts: userParts });
  renderGeminiMsg("user", rawPrompt || "(Вложение без текста)", attachments);

  attachments.forEach((a) => { if (a.previewUrl) URL.revokeObjectURL(a.previewUrl); });
  geminiPendingAttachments = [];
  renderGeminiAttachments();

  pruneOldHistoryAttachments();

  const modelEl = createGeminiMsgEl("model", "⏳ Gemini думает...");
  const textEl = modelEl.querySelector(".gemini-msg-text");
  const box = $("geminiMessages");

  try {
    const headers = { "Content-Type": "application/json" };
    const pin = $("geminiPin").value.trim();
    if (pin) headers["X-Proxy-Pin"] = pin;

    const modelName = $("geminiModel").value;
    const reqBody = {
      model: modelName,
      contents: geminiHistory,
      stream: true,
    };
    if (
      modelName === "gemini-3.8-flash" ||
      modelName === "gemini-3.5-flash" ||
      modelName === "gemini-3-flash-preview"
    ) {
      reqBody.generationConfig = {
        thinkingConfig: { thinkingLevel: "LOW" },
      };
    }

    const res = await fetch(proxyUrl, {
      method: "POST",
      headers,
      body: JSON.stringify(reqBody),
    });

    const contentType = res.headers.get("content-type") || "";
    if (res.ok && contentType.includes("text/event-stream") && res.body) {
      const reader = res.body.getReader();
      const decoder = new TextDecoder();
      let buffer = "";
      let fullReply = "";
      let lastRender = 0;

      while (true) {
        const { done, value } = await reader.read();
        if (done) break;
        buffer += decoder.decode(value, { stream: true });
        const lines = buffer.split("\n");
        buffer = lines.pop() || "";

        for (const line of lines) {
          const trimmed = line.trim();
          if (!trimmed.startsWith("data:")) continue;
          const jsonStr = trimmed.slice(5).trim();
          if (!jsonStr || jsonStr === "[DONE]") continue;
          try {
            const chunk = JSON.parse(jsonStr);
            if (chunk.proxyError) {
              let msg = `HTTP ${chunk.proxyError.status}`;
              try {
                const parsed = JSON.parse(chunk.proxyError.body);
                if (parsed.error && parsed.error.message) msg = parsed.error.message;
              } catch {
                if (chunk.proxyError.body) msg = chunk.proxyError.body;
              }
              throw new Error(msg);
            }
            const parts =
              chunk.candidates &&
              chunk.candidates[0] &&
              chunk.candidates[0].content &&
              chunk.candidates[0].content.parts
                ? chunk.candidates[0].content.parts
                : [];
            for (const p of parts) {
              if (p.text && !p.thought) {
                fullReply += p.text;
              }
            }
            const now = Date.now();
            if (fullReply && now - lastRender >= 80) {
              lastRender = now;
              textEl.innerHTML = renderMarkdownSafe(fullReply);
              box.scrollTop = box.scrollHeight;
            }
          } catch (err) {
            if (err && err.message && !/JSON/i.test(err.message)) {
              throw err;
            }
          }
        }
      }

      if (!fullReply) fullReply = "(Пустой ответ)";
      textEl.innerHTML = renderMarkdownSafe(fullReply);
      box.scrollTop = box.scrollHeight;
      geminiHistory.push({ role: "model", parts: [{ text: fullReply }] });
      attachGeminiActions(modelEl, () => fullReply);
    } else {
      const data = await res.json().catch(() => ({}));
      if (!res.ok) {
        const errMsg = (data.error && (data.error.message || data.error)) || "HTTP " + res.status;
        if (res.status === 502 || res.status === 504) {
          throw new Error("Таймаут прокси (>30с на бесплатном Netlify). Попробуйте попросить ответ короче или разбить задачу на шаги.");
        }
        if (res.status === 503 || res.status === 429) {
          throw new Error(`${errMsg} — попробуйте повторить запрос через пару секунд.`);
        }
        throw new Error(errMsg);
      }

      const reply =
        data.candidates &&
        data.candidates[0] &&
        data.candidates[0].content &&
        data.candidates[0].content.parts
          ? data.candidates[0].content.parts.map((p) => p.text || "").join("")
          : "(Пустой ответ)";

      textEl.innerHTML = renderMarkdownSafe(reply);
      geminiHistory.push({ role: "model", parts: [{ text: reply }] });
      attachGeminiActions(modelEl, () => reply);
    }
  } catch (err) {
    geminiHistory.pop();
    textEl.textContent = "Ошибка: " + (err.message || err);
  } finally {
    btn.disabled = false;
  }
}

$("geminiAttachBtn").addEventListener("click", () => $("geminiFileInput").click());
$("geminiFileInput").addEventListener("change", (e) => {
  if (e.target.files.length) addGeminiFiles(e.target.files);
  e.target.value = "";
});

$("geminiCameraBtn").addEventListener("click", () => $("geminiCameraInput").click());
$("geminiCameraInput").addEventListener("change", (e) => {
  if (e.target.files.length) {
    const files = Array.from(e.target.files).map((f) => {
      const ext = (f.type && f.type.split("/")[1]) || "jpg";
      return new File([f], `photo_${Date.now()}.${ext}`, { type: f.type || "image/jpeg" });
    });
    addGeminiFiles(files);
  }
  e.target.value = "";
});

const geminiChatCard = $("geminiChatCard");
let gemDragCounter = 0;
document.addEventListener("dragenter", (e) => {
  if ($("view-gemini").classList.contains("hidden")) return;
  if (e.dataTransfer && Array.from(e.dataTransfer.types).includes("Files")) {
    gemDragCounter++;
    geminiChatCard.classList.add("dragover");
  }
});
document.addEventListener("dragleave", () => {
  if ($("view-gemini").classList.contains("hidden")) return;
  gemDragCounter = Math.max(0, gemDragCounter - 1);
  if (gemDragCounter === 0) geminiChatCard.classList.remove("dragover");
});
document.addEventListener("dragover", (e) => {
  if ($("view-gemini").classList.contains("hidden")) return;
  if (e.dataTransfer && Array.from(e.dataTransfer.types).includes("Files")) {
    e.preventDefault();
  }
});
document.addEventListener("drop", (e) => {
  if ($("view-gemini").classList.contains("hidden")) return;
  if (e.dataTransfer && e.dataTransfer.files && e.dataTransfer.files.length) {
    e.preventDefault();
    gemDragCounter = 0;
    geminiChatCard.classList.remove("dragover");
    addGeminiFiles(e.dataTransfer.files);
  }
});

$("geminiSendBtn").addEventListener("click", sendGemini);
$("geminiInput").addEventListener("keydown", (e) => {
  if (e.key === "Enter" && (e.ctrlKey || e.metaKey)) sendGemini();
});
$("geminiClearBtn").addEventListener("click", () => {
  geminiHistory.length = 0;
  geminiPendingAttachments.forEach((a) => { if (a.previewUrl) URL.revokeObjectURL(a.previewUrl); });
  geminiPendingAttachments = [];
  renderGeminiAttachments();
  $("geminiMessages").innerHTML = `<p class="empty-hint">Чат очищен.</p>`;
});
