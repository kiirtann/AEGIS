const api = typeof browser !== "undefined" ? browser : chrome;

let activeTab = null;
let currentUrl = "";
let isUnlocked = false;
let remainingSeconds = 0;
let countdownTimer = null;

const statusBadge = document.getElementById("statusBadge");
const lockBtn = document.getElementById("lockBtn");
const currentDomainEl = document.getElementById("currentDomain");
const errorBox = document.getElementById("errorBox");
const unlockSection = document.getElementById("unlockSection");
const unlockForm = document.getElementById("unlockForm");
const masterInput = document.getElementById("masterInput");
const entriesList = document.getElementById("entriesList");
const saveForm = document.getElementById("saveForm");
const saveUsername = document.getElementById("saveUsername");
const savePassword = document.getElementById("savePassword");
const genBtn = document.getElementById("genBtn");

function showError(msg) {
  if (!msg) {
    errorBox.classList.add("hidden");
    errorBox.textContent = "";
    return;
  }
  errorBox.textContent = msg;
  errorBox.classList.remove("hidden");
}

function nativeCall(payload) {
  return new Promise((resolve) => {
    api.runtime.sendMessage({ target: "vaultguard-native", payload }, (resp) => {
      if (api.runtime.lastError) {
        resolve({ ok: false, error: api.runtime.lastError.message });
      } else {
        resolve(resp || { ok: false, error: "No response from native host." });
      }
    });
  });
}

function updateBadge() {
  if (isUnlocked) {
    const mins = String(Math.floor(remainingSeconds / 60)).padStart(2, "0");
    const secs = String(remainingSeconds % 60).padStart(2, "0");
    statusBadge.textContent = `UNLOCKED ${mins}:${secs}`;
    statusBadge.className = "badge unlocked";
    lockBtn.classList.remove("hidden");
    unlockSection.classList.add("hidden");
  } else {
    statusBadge.textContent = "LOCKED";
    statusBadge.className = "badge locked";
    lockBtn.classList.add("hidden");
    unlockSection.classList.remove("hidden");
  }
}

function startCountdown() {
  if (countdownTimer) clearInterval(countdownTimer);
  countdownTimer = setInterval(() => {
    if (isUnlocked && remainingSeconds > 0) {
      remainingSeconds -= 1;
      if (remainingSeconds <= 0) {
        isUnlocked = false;
        refreshEntries();
      }
      updateBadge();
    }
  }, 1000);
}

async function refreshEntries() {
  showError("");
  const resp = await nativeCall({ action: "list_for_domain", url: currentUrl });
  if (!resp.ok) {
    showError(resp.error || "Unable to connect to local VaultGuard.");
    entriesList.innerHTML = "";
    return;
  }
  const { domain, unlocked, remaining_seconds, entries } = resp.data;
  currentDomainEl.textContent = domain || "(no web domain)";
  isUnlocked = Boolean(unlocked);
  remainingSeconds = Number(remaining_seconds || 0);
  updateBadge();

  entriesList.innerHTML = "";
  if (!entries || entries.length === 0) {
    entriesList.innerHTML = '<div class="hint">No stored credentials for this site yet.</div>';
    return;
  }

  for (const item of entries) {
    const div = document.createElement("div");
    div.className = "entry";

    const userEl = document.createElement("div");
    userEl.className = "entry-user";
    userEl.textContent = `${item.username}${item.label ? ` (${item.label})` : ""}`;

    const maskEl = document.createElement("div");
    maskEl.className = "entry-mask";
    maskEl.textContent = item.masked_password;

    const actions = document.createElement("div");
    actions.className = "row";

    const fillBtn = document.createElement("button");
    fillBtn.className = "btn primary";
    fillBtn.textContent = "Autofill";
    fillBtn.addEventListener("click", () => handleUseCredential(item, "autofill", maskEl));

    const copyBtn = document.createElement("button");
    copyBtn.className = "btn secondary";
    copyBtn.textContent = "Copy";
    copyBtn.addEventListener("click", () => handleUseCredential(item, "copy", maskEl));

    const revealBtn = document.createElement("button");
    revealBtn.className = "btn secondary";
    revealBtn.textContent = "Reveal";
    revealBtn.addEventListener("click", () => handleUseCredential(item, "reveal", maskEl));

    actions.append(fillBtn, copyBtn, revealBtn);
    div.append(userEl, maskEl, actions);
    entriesList.appendChild(div);
  }
}

async function handleUseCredential(item, mode, maskEl) {
  showError("");
  const resp = await nativeCall({
    action: "get_credentials",
    service_id: item.service_id,
    entry_id: item.entry_id,
  });
  if (!resp.ok) {
    if (resp.code === "LOCKED") {
      isUnlocked = false;
      updateBadge();
      masterInput.focus();
    }
    showError(resp.error);
    return;
  }
  remainingSeconds = Number(resp.data.remaining_seconds || 120);
  updateBadge();

  const cred = resp.data.credentials && resp.data.credentials[0];
  if (!cred) {
    showError("Credential not found.");
    return;
  }

  if (mode === "reveal") {
    maskEl.textContent = cred.password;
  } else if (mode === "copy") {
    await navigator.clipboard.writeText(cred.password);
    maskEl.textContent = "Copied to clipboard!";
  } else if (mode === "autofill" && activeTab && activeTab.id) {
    api.tabs.sendMessage(
      activeTab.id,
      { type: "VAULTGUARD_AUTOFILL", username: cred.username, password: cred.password },
      (res) => {
        if (api.runtime.lastError || !res || !res.ok) {
          showError("Could not find a visible login form on this page. Use Copy instead.");
        } else {
          window.close();
        }
      }
    );
  }
}

unlockForm.addEventListener("submit", async (e) => {
  e.preventDefault();
  showError("");
  const resp = await nativeCall({
    action: "unlock",
    master_password: masterInput.value,
  });
  masterInput.value = "";
  if (!resp.ok) {
    showError(resp.error || "Invalid master password.");
    return;
  }
  isUnlocked = true;
  remainingSeconds = Number(resp.data.remaining_seconds || 120);
  updateBadge();
  await refreshEntries();
});

lockBtn.addEventListener("click", async () => {
  await nativeCall({ action: "lock" });
  isUnlocked = false;
  remainingSeconds = 0;
  updateBadge();
  await refreshEntries();
});

genBtn.addEventListener("click", async () => {
  const resp = await nativeCall({ action: "generate_password", length: 22 });
  if (resp.ok && resp.data) {
    savePassword.value = resp.data.password;
  } else {
    showError(resp.error || "Failed to generate password.");
  }
});

saveForm.addEventListener("submit", async (e) => {
  e.preventDefault();
  showError("");
  const resp = await nativeCall({
    action: "add_credential",
    url: currentUrl,
    username: saveUsername.value.trim(),
    password: savePassword.value,
  });
  if (!resp.ok) {
    if (resp.code === "LOCKED") {
      isUnlocked = false;
      updateBadge();
      masterInput.focus();
    }
    showError(resp.error || "Failed to save credential.");
    return;
  }
  saveUsername.value = "";
  savePassword.value = "";
  remainingSeconds = Number(resp.data.remaining_seconds || 120);
  await refreshEntries();
});

async function init() {
  const tabs = await new Promise((resolve) =>
    api.tabs.query({ active: true, currentWindow: true }, resolve)
  );
  activeTab = tabs && tabs[0];
  currentUrl = (activeTab && activeTab.url) || "";
  try {
    currentDomainEl.textContent = new URL(currentUrl).hostname.replace(/^www\./, "") || "(no web domain)";
  } catch {
    currentDomainEl.textContent = "(no web domain)";
  }
  startCountdown();
  await refreshEntries();
}

init();
