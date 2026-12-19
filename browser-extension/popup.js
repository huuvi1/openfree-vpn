const API_BASE = "http://127.0.0.1:17890";

let connected = false;
let currentProxy = "127.0.0.1:10808";

const elPill = document.getElementById("statusPill");
const elOffline = document.getElementById("offlineNotice");
const elMain = document.getElementById("mainUI");
const elPower = document.getElementById("btnPower");
const elStatus = document.getElementById("statusText");
const elSelect = document.getElementById("serverSelect");
const elInfo = document.getElementById("infoBox");

async function loadStatus() {
  try {
    const res = await fetch(`${API_BASE}/api/status`, { cache: "no-store" });
    if (!res.ok) throw new Error("offline");
    const st = await res.json();
    elOffline.classList.add("hidden");
    elMain.classList.remove("hidden");

    connected = Boolean(st.connected);
    currentProxy = st.proxy_address || "127.0.0.1:10808";
    if (connected) {
      elPill.className = "pill on";
      elPill.textContent = "ON";
      elPower.className = "power on";
      elStatus.textContent = `${st.active_server?.name || "VPN"} · ${st.real_ping_ms || 0} ms`;
      await chrome.runtime.sendMessage({ type: "SET_PROXY", enabled: true, hostPort: currentProxy });
    } else if (st.connecting) {
      elPill.className = "pill off";
      elPill.textContent = "...";
      elPower.className = "power busy";
      elStatus.textContent = "Đang kết nối...";
    } else {
      elPill.className = "pill off";
      elPill.textContent = "OFF";
      elPower.className = "power off";
      elStatus.textContent = st.last_error ? st.last_error : "Chưa kết nối";
      await chrome.runtime.sendMessage({ type: "SET_PROXY", enabled: false });
    }
    return true;
  } catch {
    elOffline.classList.remove("hidden");
    elMain.classList.add("hidden");
    elPill.className = "pill off";
    elPill.textContent = "OFF";
    return false;
  }
}

async function loadServers() {
  const res = await fetch(`${API_BASE}/api/servers`, { cache: "no-store" });
  const data = await res.json();
  const prev = elSelect.value;
  elSelect.innerHTML = "";
  (data.servers || []).forEach((s) => {
    const opt = document.createElement("option");
    opt.value = s.id;
    const ping = s.latency_ms ? `${s.latency_ms}ms` : "--";
    opt.textContent = `[${s.protocol.toUpperCase()}] ${s.name} (${ping})`;
    elSelect.appendChild(opt);
  });
  if (prev) elSelect.value = prev;
  elInfo.textContent = `${(data.servers || []).length} máy chủ sẵn sàng.`;
}

elPower.addEventListener("click", async () => {
  elPower.className = "power busy";
  if (connected) {
    elStatus.textContent = "Đang ngắt kết nối...";
    await fetch(`${API_BASE}/api/disconnect`, { method: "POST" });
    await chrome.runtime.sendMessage({ type: "SET_PROXY", enabled: false });
  } else {
    elStatus.textContent = "Đang kết nối & xác thực...";
    const res = await fetch(`${API_BASE}/api/connect`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ server_id: elSelect.value, system_proxy: false })
    });
    const d = await res.json();
    if (res.ok) {
      elInfo.textContent = `Đã xác thực Internet thật (${d.real_ping_ms} ms)`;
      await chrome.runtime.sendMessage({ type: "SET_PROXY", enabled: true, hostPort: currentProxy });
    } else {
      elInfo.textContent = d.error || "Kết nối thất bại";
    }
  }
  await loadStatus();
});

document.getElementById("btnPrune").addEventListener("click", async () => {
  elInfo.textContent = "Đang đo ping & lọc máy chủ chết...";
  const res = await fetch(`${API_BASE}/api/ping-prune`, { method: "POST" });
  const d = await res.json();
  await loadServers();
  elInfo.textContent = `Sống: ${d.alive} · Đã loại: ${d.removed}`;
});

document.getElementById("btnIp").addEventListener("click", async () => {
  elInfo.textContent = "Đang kiểm tra IP...";
  try {
    const res = await fetch("https://api.ipify.org?format=json", { cache: "no-store" });
    const d = await res.json();
    elInfo.textContent = `IP hiện tại: ${d.ip}`;
  } catch (e) {
    elInfo.textContent = `Lỗi kiểm tra IP: ${e.message}`;
  }
});

document.getElementById("btnRetry").addEventListener("click", async () => {
  if (await loadStatus()) await loadServers();
});

(async () => {
  if (await loadStatus()) await loadServers();
})();
