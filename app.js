// ==========================================
// Buffer — P2P WebRTC + Encrypted GitHub Cloud
// ==========================================

const PEER_PREFIX = "buf-study-";
const CHUNK_SIZE = 64 * 1024; // 64 KB chunks for reliable WebRTC file transfer

// ---------- UI Helpers ----------
const $ = (id) => document.getElementById(id);

function showToast(msg) {
  const toast = $("toast");
  toast.textContent = msg;
  toast.classList.remove("hidden");
  clearTimeout(showToast._t);
  showToast._t = setTimeout(() => toast.classList.add("hidden"), 2600);
}

function formatBytes(bytes) {
  if (bytes < 1024) return bytes + " Б";
  if (bytes < 1024 * 1024) return (bytes / 1024).toFixed(1) + " КБ";
  return (bytes / (1024 * 1024)).toFixed(2) + " МБ";
}

function escapeHtml(str) {
  return str.replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));
}

// Theme toggle
if (localStorage.getItem("buffer_theme") === "light") {
  document.body.classList.add("light");
}
$("themeToggle").addEventListener("click", () => {
  document.body.classList.toggle("light");
  localStorage.setItem("buffer_theme", document.body.classList.contains("light") ? "light" : "dark");
});

// Clear session (important for shared study PCs)
$("clearSessionBtn").addEventListener("click", () => {
  localStorage.removeItem("buffer_gh_token");
  sessionStorage.removeItem("buffer_gh_token");
  $("cloudToken").value = "";
  $("cloudPin").value = "";
  $("rememberToken").checked = false;
  showToast("Токен и ключи удалены из браузера");
});

// Tabs
document.querySelectorAll(".tab").forEach((btn) => {
  btn.addEventListener("click", () => {
    document.querySelectorAll(".tab").forEach((b) => b.classList.remove("active"));
    document.querySelectorAll(".panel").forEach((p) => p.classList.remove("active"));
    btn.classList.add("active");
    $("tab-" + btn.dataset.tab).classList.add("active");
  });
});

// ==========================================
// 1. P2P MODE (WebRTC via PeerJS)
// ==========================================
let peer = null;
let myCode = String(Math.floor(1000 + Math.random() * 9000));
const connections = new Map(); // peerId -> DataConnection
const incomingFiles = new Map(); // fileId -> { meta, chunks, received }

function setP2PStatus(state, text) {
  const dot = $("p2pStatus").querySelector(".dot");
  dot.className = "dot " + state;
  $("p2pStatusText").textContent = text;
}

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

function getShareUrl() {
  const url = new URL(window.location.href);
  url.search = "?room=" + myCode;
  return url.toString();
}

function updatePeersUI() {
  const list = $("connectedPeersList");
  list.innerHTML = "";
  const hasPeers = connections.size > 0;
  $("p2pSendTextBtn").disabled = !hasPeers;

  connections.forEach((conn, id) => {
    const shortId = id.replace(PEER_PREFIX, "");
    const chip = document.createElement("div");
    chip.className = "peer-chip";
    chip.innerHTML = `<span>🟢 Устройство <b>${escapeHtml(shortId)}</b></span>`;
    const discBtn = document.createElement("button");
    discBtn.className = "link-btn";
    discBtn.textContent = "Откл.";
    discBtn.onclick = () => conn.close();
    chip.appendChild(discBtn);
    list.appendChild(chip);
  });

  if (hasPeers) {
    setP2PStatus("online", `Подключено устройств: ${connections.size}`);
  } else if (peer && peer.open) {
    setP2PStatus("online", "Готов к подключению");
  }
}

function initPeer() {
  setP2PStatus("connecting", "Подключение к серверу сигналов...");
  peer = new Peer(PEER_PREFIX + myCode);

  peer.on("open", () => {
    $("myPeerCode").textContent = myCode;
    renderQR(getShareUrl());
    setP2PStatus("online", "Готов к подключению");

    const params = new URLSearchParams(window.location.search);
    const targetRoom = params.get("room");
    if (targetRoom && targetRoom !== myCode) {
      $("remotePeerInput").value = targetRoom;
      connectToCode(targetRoom);
    }
  });

  peer.on("connection", (conn) => setupConnection(conn));

  peer.on("error", (err) => {
    if (err.type === "unavailable-id") {
      myCode = String(Math.floor(1000 + Math.random() * 9000));
      peer.destroy();
      initPeer();
      return;
    }
    setP2PStatus("offline", "Ошибка: " + err.type);
    showToast("Ошибка P2P: " + err.type);
  });
}

function connectToCode(rawCode) {
  const code = rawCode.trim();
  if (!code) return;
  const targetId = code.startsWith(PEER_PREFIX) ? code : PEER_PREFIX + code;
  if (connections.has(targetId)) {
    showToast("Уже подключено к " + code);
    return;
  }
  setP2PStatus("connecting", "Подключение к " + code + "...");
  const conn = peer.connect(targetId, { reliable: true });
  setupConnection(conn);
}

function setupConnection(conn) {
  conn.on("open", () => {
    connections.set(conn.peer, conn);
    updatePeersUI();
    showToast("Устройство подключено!");
  });

  conn.on("data", (data) => handleP2PData(conn.peer, data));

  conn.on("close", () => {
    connections.delete(conn.peer);
    updatePeersUI();
    showToast("Устройство отключилось");
  });

  conn.on("error", () => {
    connections.delete(conn.peer);
    updatePeersUI();
  });
}

function handleP2PData(fromPeer, data) {
  const shortFrom = fromPeer.replace(PEER_PREFIX, "");
  if (data.type === "text") {
    addP2PFeedItem({ kind: "text", direction: "in", from: shortFrom, text: data.text });
    showToast("Получен текст!");
  } else if (data.type === "file-meta") {
    incomingFiles.set(data.fileId, {
      name: data.name,
      size: data.size,
      mime: data.mime,
      chunks: [],
      received: 0,
    });
    $("p2pProgressWrap").classList.remove("hidden");
    $("p2pProgressText").textContent = "Получение: " + data.name;
    $("p2pProgressPct").textContent = "0%";
    $("p2pProgressFill").style.width = "0%";
  } else if (data.type === "file-chunk") {
    const f = incomingFiles.get(data.fileId);
    if (!f) return;
    f.chunks.push(data.chunk);
    f.received += data.chunk.byteLength;
    const pct = Math.min(100, Math.round((f.received / f.size) * 100));
    $("p2pProgressPct").textContent = pct + "%";
    $("p2pProgressFill").style.width = pct + "%";

    if (f.received >= f.size) {
      const blob = new Blob(f.chunks, { type: f.mime || "application/octet-stream" });
      incomingFiles.delete(data.fileId);
      $("p2pProgressWrap").classList.add("hidden");
      addP2PFeedItem({ kind: "file", direction: "in", from: shortFrom, name: f.name, size: f.size, blob });
      showToast("Файл получен: " + f.name);
    }
  }
}

function addP2PFeedItem(item) {
  const feed = $("p2pFeed");
  const empty = feed.querySelector(".empty-hint");
  if (empty) empty.remove();

  const el = document.createElement("div");
  el.className = "feed-item";
  const time = new Date().toLocaleTimeString([], { hour: "2-digit", minute: "2-digit" });
  const dirLabel = item.direction === "out" ? "Отправлено" : `От ${item.from}`;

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
  } else {
    const url = URL.createObjectURL(item.blob);
    el.innerHTML = `
      <div class="feed-meta"><span>📎 ${dirLabel}</span><span>${time}</span></div>
      <div class="feed-text"><b>${escapeHtml(item.name)}</b> (${formatBytes(item.size)})</div>
      <div class="feed-actions">
        <a class="btn-primary" href="${url}" download="${escapeHtml(item.name)}" style="text-decoration:none;display:inline-block;">⬇️ Скачать</a>
      </div>
    `;
  }
  feed.prepend(el);
}

function sendP2PText() {
  const text = $("p2pTextInput").value;
  if (!text.trim() || connections.size === 0) return;
  connections.forEach((conn) => conn.send({ type: "text", text }));
  addP2PFeedItem({ kind: "text", direction: "out", text });
  $("p2pTextInput").value = "";
}

async function sendP2PFiles(files) {
  if (connections.size === 0) {
    showToast("Сначала подключите второе устройство!");
    return;
  }
  for (const file of files) {
    const fileId = Math.random().toString(36).slice(2);
    const meta = { type: "file-meta", fileId, name: file.name, size: file.size, mime: file.type };
    connections.forEach((conn) => conn.send(meta));

    $("p2pProgressWrap").classList.remove("hidden");
    $("p2pProgressText").textContent = "Отправка: " + file.name;

    let offset = 0;
    while (offset < file.size) {
      const slice = file.slice(offset, offset + CHUNK_SIZE);
      const buf = await slice.arrayBuffer();
      connections.forEach((conn) => conn.send({ type: "file-chunk", fileId, chunk: buf }));
      offset += buf.byteLength;
      const pct = Math.min(100, Math.round((offset / file.size) * 100));
      $("p2pProgressPct").textContent = pct + "%";
      $("p2pProgressFill").style.width = pct + "%";
      await new Promise((r) => setTimeout(r, 5));
    }

    $("p2pProgressWrap").classList.add("hidden");
    addP2PFeedItem({ kind: "file", direction: "out", name: file.name, size: file.size, blob: file });
    showToast("Файл отправлен!");
  }
}

$("copyMyCodeBtn").addEventListener("click", () => {
  navigator.clipboard.writeText(getShareUrl());
  showToast("Ссылка скопирована! Откройте её на телефоне");
});
$("connectPeerBtn").addEventListener("click", () => connectToCode($("remotePeerInput").value));
$("remotePeerInput").addEventListener("keydown", (e) => {
  if (e.key === "Enter") connectToCode($("remotePeerInput").value);
});
$("p2pSendTextBtn").addEventListener("click", sendP2PText);
$("p2pTextInput").addEventListener("keydown", (e) => {
  if (e.key === "Enter" && (e.ctrlKey || e.metaKey)) sendP2PText();
});
$("p2pPasteBtn").addEventListener("click", async () => {
  try {
    $("p2pTextInput").value = await navigator.clipboard.readText();
  } catch {
    showToast("Разрешите доступ к буферу обмена");
  }
});

$("p2pPickFileBtn").addEventListener("click", () => $("p2pFileInput").click());
$("p2pFileInput").addEventListener("change", (e) => {
  if (e.target.files.length) sendP2PFiles(e.target.files);
  e.target.value = "";
});

const p2pDropZone = $("p2pDropZone");
p2pDropZone.addEventListener("dragover", (e) => { e.preventDefault(); p2pDropZone.classList.add("dragover"); });
p2pDropZone.addEventListener("dragleave", () => p2pDropZone.classList.remove("dragover"));
p2pDropZone.addEventListener("drop", (e) => {
  e.preventDefault();
  p2pDropZone.classList.remove("dragover");
  if (e.dataTransfer.files.length) sendP2PFiles(e.dataTransfer.files);
});

initPeer();

// ==========================================
// 2. CLOUD MODE (GitHub Repo + AES-GCM)
// ==========================================
const CLOUD_BRANCH = "drop-data";

function detectDefaultRepo() {
  const host = window.location.hostname;
  const pathParts = window.location.pathname.split("/").filter(Boolean);
  if (host.endsWith(".github.io")) {
    const owner = host.replace(".github.io", "");
    const repo = pathParts[0] || "buffer-site";
    return `${owner}/${repo}`;
  }
  return "proaltgen222/buffer-site";
}

$("cloudRepo").value = localStorage.getItem("buffer_repo") || detectDefaultRepo();
const savedToken = localStorage.getItem("buffer_gh_token") || sessionStorage.getItem("buffer_gh_token");
if (savedToken) {
  $("cloudToken").value = savedToken;
  $("rememberToken").checked = Boolean(localStorage.getItem("buffer_gh_token"));
}

$("cloudRepo").addEventListener("change", () => localStorage.setItem("buffer_repo", $("cloudRepo").value.trim()));
$("cloudToken").addEventListener("input", saveTokenPref);
$("rememberToken").addEventListener("change", saveTokenPref);

function saveTokenPref() {
  const tok = $("cloudToken").value.trim();
  if ($("rememberToken").checked && tok) {
    localStorage.setItem("buffer_gh_token", tok);
    sessionStorage.removeItem("buffer_gh_token");
  } else if (tok) {
    sessionStorage.setItem("buffer_gh_token", tok);
    localStorage.removeItem("buffer_gh_token");
  }
}

// Crypto helpers (AES-GCM with PBKDF2)
async function deriveKey(pin, salt) {
  const enc = new TextEncoder();
  const keyMat = await crypto.subtle.importKey("raw", enc.encode(pin), "PBKDF2", false, ["deriveKey"]);
  return crypto.subtle.deriveKey(
    { name: "PBKDF2", salt, iterations: 100000, hash: "SHA-256" },
    keyMat,
    { name: "AES-GCM", length: 256 },
    false,
    ["encrypt", "decrypt"]
  );
}

async function encryptPayload(plainBytes, pin) {
  const salt = crypto.getRandomValues(new Uint8Array(16));
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const key = await deriveKey(pin, salt);
  const cipher = new Uint8Array(await crypto.subtle.encrypt({ name: "AES-GCM", iv }, key, plainBytes));
  const out = new Uint8Array(16 + 12 + cipher.length);
  out.set(salt, 0);
  out.set(iv, 16);
  out.set(cipher, 28);
  return out;
}

async function decryptPayload(packedBytes, pin) {
  const salt = packedBytes.slice(0, 16);
  const iv = packedBytes.slice(16, 28);
  const cipher = packedBytes.slice(28);
  const key = await deriveKey(pin, salt);
  return new Uint8Array(await crypto.subtle.decrypt({ name: "AES-GCM", iv }, key, cipher));
}

function bytesToBase64(bytes) {
  let bin = "";
  const chunk = 0x8000;
  for (let i = 0; i < bytes.length; i += chunk) {
    bin += String.fromCharCode(...bytes.subarray(i, i + chunk));
  }
  return btoa(bin);
}

function base64ToBytes(b64) {
  const bin = atob(b64.replace(/\s/g, ""));
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}

async function ghFetch(path, options = {}) {
  const repo = $("cloudRepo").value.trim();
  const token = $("cloudToken").value.trim();
  const headers = { Accept: "application/vnd.github+json", ...(options.headers || {}) };
  if (token) headers.Authorization = `Bearer ${token}`;
  return fetch(`https://api.github.com/repos/${repo}${path}`, { ...options, headers });
}

async function ensureCloudBranch() {
  const refRes = await ghFetch(`/git/ref/heads/${CLOUD_BRANCH}`);
  if (refRes.ok) return true;
  const mainRes = await ghFetch(`/git/ref/heads/main`);
  if (!mainRes.ok) return false;
  const mainData = await mainRes.json();
  const createRes = await ghFetch(`/git/refs`, {
    method: "POST",
    body: JSON.stringify({ ref: `refs/heads/${CLOUD_BRANCH}`, sha: mainData.object.sha }),
  });
  return createRes.ok;
}

async function uploadToCloud(filename, metaObj, rawBytes) {
  const pin = $("cloudPin").value;
  const token = $("cloudToken").value.trim();
  if (!pin) return showToast("Введите PIN-код для шифрования!");
  if (!token) return showToast("Для загрузки нужен GitHub Token!");

  $("cloudStatus").textContent = "Шифрование и загрузка...";
  await ensureCloudBranch();

  const headerBytes = new TextEncoder().encode(JSON.stringify(metaObj) + "\n");
  const combined = new Uint8Array(headerBytes.length + rawBytes.length);
  combined.set(headerBytes, 0);
  combined.set(rawBytes, headerBytes.length);

  const encrypted = await encryptPayload(combined, pin);
  const path = `${Date.now()}_${filename}.enc`;

  const res = await ghFetch(`/contents/${encodeURIComponent(path)}`, {
    method: "PUT",
    body: JSON.stringify({
      message: "Add encrypted buffer item",
      content: bytesToBase64(encrypted),
      branch: CLOUD_BRANCH,
    }),
  });

  if (res.ok) {
    $("cloudStatus").textContent = "Загружено!";
    showToast("Сохранено в облако");
    refreshCloudList();
  } else {
    const err = await res.json().catch(() => ({}));
    $("cloudStatus").textContent = "Ошибка: " + (err.message || res.status);
  }
}

async function refreshCloudList() {
  const feed = $("cloudFeed");
  $("cloudStatus").textContent = "Загрузка списка...";
  const res = await ghFetch(`/contents/?ref=${CLOUD_BRANCH}`);
  if (!res.ok) {
    $("cloudStatus").textContent = res.status === 404 ? "Ветка облака пока пуста." : `Ошибка ${res.status}`;
    feed.innerHTML = `<p class="empty-hint">Нет файлов в облаке.</p>`;
    return;
  }

  const items = await res.json();
  const encItems = Array.isArray(items) ? items.filter((i) => i.name.endsWith(".enc")).reverse() : [];
  if (encItems.length === 0) {
    feed.innerHTML = `<p class="empty-hint">Облако пустое.</p>`;
    $("cloudStatus").textContent = "Готово";
    return;
  }

  feed.innerHTML = "";
  encItems.forEach((item) => {
    const el = document.createElement("div");
    el.className = "feed-item";
    el.innerHTML = `
      <div class="feed-meta"><span>🔒 ${escapeHtml(item.name)}</span><span>${formatBytes(item.size)}</span></div>
      <div class="feed-actions">
        <button class="btn-primary open-btn">🔓 Расшифровать</button>
        <button class="btn-danger-outline del-btn">Удалить</button>
      </div>
      <div class="decoded-area"></div>
    `;

    el.querySelector(".open-btn").onclick = async () => {
      const pin = $("cloudPin").value;
      if (!pin) return showToast("Введите PIN-код!");
      try {
        const fileRes = await ghFetch(`/git/blobs/${item.sha}`);
        const blobData = await fileRes.json();
        const packed = base64ToBytes(blobData.content);
        const plain = await decryptPayload(packed, pin);
        const nlIdx = plain.indexOf(10);
        const meta = JSON.parse(new TextDecoder().decode(plain.slice(0, nlIdx)));
        const body = plain.slice(nlIdx + 1);
        const area = el.querySelector(".decoded-area");

        if (meta.kind === "text") {
          const txt = new TextDecoder().decode(body);
          area.innerHTML = `<div class="feed-text">${escapeHtml(txt)}</div>`;
          const copyB = document.createElement("button");
          copyB.className = "btn-secondary";
          copyB.style.marginTop = "6px";
          copyB.textContent = "📋 Копировать";
          copyB.onclick = () => { navigator.clipboard.writeText(txt); showToast("Скопировано!"); };
          area.appendChild(copyB);
        } else {
          const blob = new Blob([body], { type: meta.mime || "application/octet-stream" });
          const url = URL.createObjectURL(blob);
          area.innerHTML = `<a class="btn-primary" href="${url}" download="${escapeHtml(meta.name)}" style="text-decoration:none;display:inline-block;margin-top:6px;">⬇️ Скачать ${escapeHtml(meta.name)}</a>`;
        }
      } catch {
        showToast("Неверный PIN или ошибка расшифровки!");
      }
    };

    el.querySelector(".del-btn").onclick = async () => {
      if (!$("cloudToken").value.trim()) return showToast("Для удаления нужен GitHub Token!");
      const delRes = await ghFetch(`/contents/${encodeURIComponent(item.path)}`, {
        method: "DELETE",
        body: JSON.stringify({ message: "Delete item", sha: item.sha, branch: CLOUD_BRANCH }),
      });
      if (delRes.ok) {
        el.remove();
        showToast("Удалено");
      }
    };

    feed.appendChild(el);
  });
  $("cloudStatus").textContent = `Найдено элементов: ${encItems.length}`;
}

$("cloudRefreshBtn").addEventListener("click", refreshCloudList);
$("cloudSendTextBtn").addEventListener("click", () => {
  const txt = $("cloudTextInput").value;
  if (!txt.trim()) return;
  uploadToCloud("note.txt", { kind: "text", name: "note.txt" }, new TextEncoder().encode(txt)).then(() => {
    $("cloudTextInput").value = "";
  });
});

$("cloudPickFileBtn").addEventListener("click", () => $("cloudFileInput").click());
$("cloudFileInput").addEventListener("change", async (e) => {
  const file = e.target.files[0];
  if (!file) return;
  const buf = new Uint8Array(await file.arrayBuffer());
  uploadToCloud(file.name, { kind: "file", name: file.name, mime: file.type }, buf);
  e.target.value = "";
});

const cloudDropZone = $("cloudDropZone");
cloudDropZone.addEventListener("dragover", (e) => { e.preventDefault(); cloudDropZone.classList.add("dragover"); });
cloudDropZone.addEventListener("dragleave", () => cloudDropZone.classList.remove("dragover"));
cloudDropZone.addEventListener("drop", async (e) => {
  e.preventDefault();
  cloudDropZone.classList.remove("dragover");
  const file = e.dataTransfer.files[0];
  if (file) {
    const buf = new Uint8Array(await file.arrayBuffer());
    uploadToCloud(file.name, { kind: "file", name: file.name, mime: file.type }, buf);
  }
});
