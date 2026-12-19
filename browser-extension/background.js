const API_BASE = "http://127.0.0.1:17890";

async function setBrowserProxy(enabled, hostPort = "127.0.0.1:10808") {
  if (enabled) {
    const [host, portStr] = hostPort.split(":");
    const port = parseInt(portStr || "10808", 10);
    await chrome.proxy.settings.set({
      value: {
        mode: "fixed_servers",
        rules: {
          singleProxy: { scheme: "http", host, port },
          bypassList: ["127.0.0.1", "localhost", "<local>"]
        }
      },
      scope: "regular"
    });
    await chrome.action.setBadgeText({ text: "ON" });
    await chrome.action.setBadgeBackgroundColor({ color: "#10B981" });
  } else {
    await chrome.proxy.settings.set({ value: { mode: "direct" }, scope: "regular" });
    await chrome.action.setBadgeText({ text: "OFF" });
    await chrome.action.setBadgeBackgroundColor({ color: "#64748B" });
  }
}

async function syncWithLocalApp() {
  try {
    const res = await fetch(`${API_BASE}/api/status`, { cache: "no-store" });
    if (!res.ok) throw new Error("not ok");
    const status = await res.json();
    await setBrowserProxy(Boolean(status.connected), status.proxy_address || "127.0.0.1:10808");
  } catch {
    await setBrowserProxy(false);
  }
}

chrome.runtime.onInstalled.addListener(() => {
  chrome.alarms.create("syncProxy", { periodInMinutes: 1 });
  syncWithLocalApp();
});

chrome.alarms.onAlarm.addListener((alarm) => {
  if (alarm.name === "syncProxy") syncWithLocalApp();
});

chrome.runtime.onMessage.addListener((msg, _sender, sendResponse) => {
  if (msg?.type === "SET_PROXY") {
    setBrowserProxy(Boolean(msg.enabled), msg.hostPort || "127.0.0.1:10808")
      .then(() => sendResponse({ ok: true }))
      .catch((e) => sendResponse({ ok: false, error: e.message }));
    return true;
  }
  return false;
});
