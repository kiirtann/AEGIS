// AEGIS Cross-browser background script (Chrome / Brave / Chromium / Firefox)
const api = typeof browser !== "undefined" ? browser : chrome;
const NATIVE_HOST_NAME = "com.vaultguard.native";
const CAPTURE_TTL_MS = 60 * 1000;

let nativePort = null;
let nextRequestId = 1;
const pendingRequests = new Map();

// Strictly in-memory pending login captures (never persisted to browser storage)
const pendingCaptures = new Map();

function ensureNativePort() {
  if (nativePort) {
    return nativePort;
  }
  nativePort = api.runtime.connectNative(NATIVE_HOST_NAME);
  nativePort.onMessage.addListener((response) => {
    const reqId = response && response.id;
    if (reqId && pendingRequests.has(reqId)) {
      const { resolve } = pendingRequests.get(reqId);
      pendingRequests.delete(reqId);
      resolve(response);
    }
  });
  nativePort.onDisconnect.addListener(() => {
    const errMsg =
      (api.runtime.lastError && api.runtime.lastError.message) ||
      "Disconnected from local AEGIS native host. Run scripts/install_native_host.py.";
    for (const { resolve } of pendingRequests.values()) {
      resolve({ ok: false, error: errMsg, code: "HOST_DISCONNECTED" });
    }
    pendingRequests.clear();
    nativePort = null;
  });
  return nativePort;
}

function sendToNativeHost(payload) {
  return new Promise((resolve) => {
    try {
      const port = ensureNativePort();
      const id = `aegis_${nextRequestId++}`;
      pendingRequests.set(id, { resolve });
      port.postMessage({ ...payload, id });
    } catch (err) {
      resolve({ ok: false, error: String(err), code: "HOST_ERROR" });
    }
  });
}

function normalizeHost(url) {
  try {
    const u = new URL(url);
    return u.hostname.toLowerCase().replace(/^www\./, "");
  } catch {
    return "";
  }
}

function prettifyServiceName(domain) {
  if (!domain) return "Website";
  const base = domain.split(".")[0] || domain;
  return base.charAt(0).toUpperCase() + base.slice(1);
}

async function updateBadgeForTab(tabId, url) {
  if (!tabId || !url || !/^https?:\/\//i.test(url)) {
    if (tabId && api.action) {
      api.action.setBadgeText({ tabId, text: "" });
    }
    return;
  }
  const resp = await sendToNativeHost({ action: "list_for_domain", url });
  if (!api.action) return;
  if (resp && resp.ok && resp.data && Array.isArray(resp.data.entries)) {
    const count = resp.data.entries.length;
    api.action.setBadgeText({ tabId, text: count > 0 ? String(count) : "" });
    if (count > 0) {
      api.action.setBadgeBackgroundColor({ tabId, color: "#2563eb" });
    }
  } else {
    api.action.setBadgeText({ tabId, text: "" });
  }
}

function pruneExpiredCapture(tabId) {
  const cap = pendingCaptures.get(tabId);
  if (cap && Date.now() - cap.createdAt > CAPTURE_TTL_MS) {
    pendingCaptures.delete(tabId);
    return null;
  }
  return cap || null;
}

if (api.tabs) {
  api.tabs.onActivated.addListener(({ tabId }) => {
    api.tabs.get(tabId, (tab) => {
      if (!api.runtime.lastError && tab && tab.url) {
        updateBadgeForTab(tabId, tab.url);
      }
    });
  });

  api.tabs.onUpdated.addListener((tabId, changeInfo, tab) => {
    if (changeInfo.status === "complete" && tab && tab.url) {
      updateBadgeForTab(tabId, tab.url);
    }
  });

  api.tabs.onRemoved.addListener((tabId) => {
    pendingCaptures.delete(tabId);
  });
}

api.runtime.onMessage.addListener((message, sender, sendResponse) => {
  if (!message) return false;

  // Direct popup -> native host bridge
  if (message.target === "vaultguard-native") {
    sendToNativeHost(message.payload).then((resp) => {
      if (
        resp &&
        resp.ok &&
        message.payload &&
        message.payload.action === "add_credential" &&
        api.tabs
      ) {
        api.tabs.query({ active: true, currentWindow: true }, (tabs) => {
          if (tabs && tabs[0]) {
            updateBadgeForTab(tabs[0].id, tabs[0].url);
          }
        });
      }
      sendResponse(resp);
    });
    return true;
  }

  const tabId = sender && sender.tab ? sender.tab.id : null;

  // Content script asks whether to suggest a strong password on a registration/new site
  if (message.type === "AEGIS_SUGGEST_PASSWORD") {
    const url = message.url || "";
    const isRegistration = Boolean(message.isRegistration);
    Promise.all([
      sendToNativeHost({ action: "list_for_domain", url }),
      sendToNativeHost({ action: "generate_password" }),
    ]).then(([listResp, genResp]) => {
      if (!genResp || !genResp.ok || !genResp.data) {
        sendResponse({ shouldSuggest: false });
        return;
      }
      const existingCount =
        listResp && listResp.ok && listResp.data && Array.isArray(listResp.data.entries)
          ? listResp.data.entries.length
          : 0;
      // Suggest on any registration/signup field, or on any new site with no saved credentials yet
      if (!isRegistration && existingCount > 0) {
        sendResponse({ shouldSuggest: false });
        return;
      }
      sendResponse({
        shouldSuggest: true,
        password: genResp.data.password,
        entropy_bits: genResp.data.entropy_bits,
        unlocked: Boolean(listResp && listResp.ok && listResp.data && listResp.data.unlocked),
      });
    });
    return true;
  }

  // Content script detected a login/signup submission
  if (message.type === "AEGIS_CAPTURE_LOGIN" && tabId) {
    const { url, username, password } = message;
    if (!url || !username || !password) {
      sendResponse({ shouldPrompt: false });
      return false;
    }
    sendToNativeHost({ action: "check_login_exists", url, username }).then((resp) => {
      if (!resp || !resp.ok || !resp.data || !resp.data.initialized) {
        sendResponse({ shouldPrompt: false });
        return;
      }
      if (resp.data.exists) {
        pendingCaptures.delete(tabId);
        sendResponse({ shouldPrompt: false });
        return;
      }
      const domain = resp.data.domain || normalizeHost(url);
      const capture = {
        url,
        domain,
        serviceName: resp.data.service_name || prettifyServiceName(domain),
        username,
        password,
        unlocked: Boolean(resp.data.unlocked),
        canSaveLocked: Boolean(resp.data.can_save_locked),
        createdAt: Date.now(),
      };
      pendingCaptures.set(tabId, capture);
      sendResponse({
        shouldPrompt: true,
        capture: {
          domain: capture.domain,
          serviceName: capture.serviceName,
          username: capture.username,
          unlocked: capture.unlocked,
          canSaveLocked: capture.canSaveLocked,
        },
      });
    });
    return true;
  }

  // Content script checks on page load if a redirect just occurred after login
  if (message.type === "AEGIS_GET_PENDING_CAPTURE" && tabId) {
    const cap = pruneExpiredCapture(tabId);
    const currentHost = normalizeHost(message.url || "");
    if (
      cap &&
      currentHost &&
      (currentHost === cap.domain ||
        currentHost.endsWith("." + cap.domain) ||
        cap.domain.endsWith("." + currentHost))
    ) {
      sendToNativeHost({ action: "status" }).then((st) => {
        const unlocked = Boolean(st && st.ok && st.data && st.data.unlocked);
        cap.unlocked = unlocked;
        sendResponse({
          capture: {
            domain: cap.domain,
            serviceName: cap.serviceName,
            username: cap.username,
            unlocked,
            canSaveLocked: Boolean(cap.canSaveLocked),
          },
        });
      });
      return true;
    }
    sendResponse({ capture: null });
    return false;
  }

  // User clicked "Save to AEGIS" in the floating banner
  if (message.type === "AEGIS_SAVE_PENDING_CAPTURE" && tabId) {
    const cap = pruneExpiredCapture(tabId);
    if (!cap) {
      sendResponse({ ok: false, error: "Login capture expired. Please try again." });
      return false;
    }
    const payload = {
      action: "add_credential",
      url: cap.url,
      service_name: (message.serviceName || cap.serviceName || cap.domain).trim(),
      username: cap.username,
      password: cap.password,
      label: "Personal",
    };
    if (message.masterPassword) {
      payload.master_password = message.masterPassword;
    }
    sendToNativeHost(payload).then((resp) => {
      if (resp && resp.ok) {
        pendingCaptures.delete(tabId);
        updateBadgeForTab(tabId, cap.url);
      }
      sendResponse(resp);
    });
    return true;
  }

  // User dismissed the floating banner
  if (message.type === "AEGIS_DISMISS_CAPTURE" && tabId) {
    pendingCaptures.delete(tabId);
    sendResponse({ ok: true });
    return false;
  }

  return false;
});
