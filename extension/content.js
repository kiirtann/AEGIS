// AEGIS Content Script: Inline Field Icon, Coordinated Confirm-Password Fill & Passwordless Save Banner
const api = typeof browser !== "undefined" ? browser : chrome;

let activeBannerHost = null;
let activeSuggestHost = null;
let activeIconHost = null;
let activeIconTarget = null;
let lastCapturedKey = "";

// Coordinate a single strong password suggestion per form (Password + Confirm Password stay in sync)
const formSuggestions = new WeakMap();

const REG_KEYWORDS =
  /\b(sign[\s_-]?up|register|registration|create[\s_-]?account|join|new[\s_-]?password|confirm[\s_-]?password|reset[\s_-]?password|set[\s_-]?password)\b/i;

function isVisible(el) {
  if (!el) return false;
  const style = window.getComputedStyle(el);
  return (
    style.display !== "none" &&
    style.visibility !== "hidden" &&
    el.offsetWidth > 0 &&
    el.offsetHeight > 0
  );
}

function setNativeValue(input, value) {
  const proto = Object.getPrototypeOf(input);
  const descriptor = Object.getOwnPropertyDescriptor(proto, "value");
  if (descriptor && descriptor.set) {
    descriptor.set.call(input, value);
  } else {
    input.value = value;
  }
  input.dispatchEvent(new Event("input", { bubbles: true }));
  input.dispatchEvent(new Event("change", { bubbles: true }));
}

function getVisiblePasswordInputs(rootScope = document) {
  return Array.from(rootScope.querySelectorAll('input[type="password"]')).filter(isVisible);
}

function getFormScope(pwInput) {
  return (pwInput && pwInput.form) || document;
}

function findLoginInputs(rootScope = document) {
  const passwordInputs = getVisiblePasswordInputs(rootScope);
  const passwordInput = passwordInputs[0] || null;
  let usernameInput = null;

  const scope = (passwordInput && passwordInput.form) || rootScope;
  const candidates = Array.from(
    scope.querySelectorAll(
      'input[type="email"], input[type="text"], input[autocomplete="username"], input[autocomplete="email"], input[name*="user" i], input[name*="email" i], input[name*="login" i], input[id*="user" i], input[id*="email" i]'
    )
  ).filter(isVisible);

  if (passwordInput && candidates.length > 0) {
    const allInputs = Array.from(scope.querySelectorAll("input")).filter(isVisible);
    const pwIndex = allInputs.indexOf(passwordInput);
    for (let i = pwIndex - 1; i >= 0; i--) {
      if (candidates.includes(allInputs[i])) {
        usernameInput = allInputs[i];
        break;
      }
    }
  }
  if (!usernameInput && candidates.length > 0) {
    usernameInput = candidates[0];
  }

  return { usernameInput, passwordInput, passwordInputs };
}

function isRegistrationPasswordField(pwInput) {
  if (!pwInput) return false;
  const ac = (pwInput.getAttribute("autocomplete") || "").toLowerCase();
  if (ac.includes("new-password")) return true;

  const scope = getFormScope(pwInput);
  const pwFields = getVisiblePasswordInputs(scope);
  if (pwFields.length >= 2) return true;

  const attrText = [
    pwInput.name,
    pwInput.id,
    pwInput.placeholder,
    pwInput.getAttribute("aria-label") || "",
    window.location.pathname,
    document.title,
  ].join(" ");
  if (REG_KEYWORDS.test(attrText)) return true;

  if (pwInput.form) {
    const btnText = Array.from(
      pwInput.form.querySelectorAll('button, input[type="submit"]')
    )
      .map((el) => (el.textContent || el.value || "").trim())
      .join(" ");
    if (REG_KEYWORDS.test(btnText)) return true;
  }

  return false;
}

// --- Autofill handler ---
api.runtime.onMessage.addListener((message, _sender, sendResponse) => {
  if (!message || message.type !== "VAULTGUARD_AUTOFILL") {
    return false;
  }
  const { usernameInput, passwordInput } = findLoginInputs();
  let filled = false;
  if (usernameInput && message.username) {
    setNativeValue(usernameInput, message.username);
    filled = true;
  }
  if (passwordInput && message.password) {
    setNativeValue(passwordInput, message.password);
    filled = true;
  }
  removeSuggestPopover();
  removeFieldIcon();
  sendResponse({ ok: filled });
  return false;
});

// --- Clean Inline AEGIS Shield Icon inside Password Field ---
function removeFieldIcon() {
  if (activeIconHost) {
    activeIconHost.remove();
    activeIconHost = null;
    activeIconTarget = null;
  }
}

function positionFieldIcon() {
  if (!activeIconHost || !activeIconTarget || !document.contains(activeIconTarget)) {
    removeFieldIcon();
    return;
  }
  const rect = activeIconTarget.getBoundingClientRect();
  if (rect.width === 0 || rect.height === 0) {
    removeFieldIcon();
    return;
  }
  const size = 24;
  activeIconHost.style.left = `${Math.round(rect.right - size - 10)}px`;
  activeIconHost.style.top = `${Math.round(rect.top + (rect.height - size) / 2)}px`;
}

function showFieldIcon(primaryPwInput, suggestion) {
  if (activeIconTarget === primaryPwInput && activeIconHost) {
    positionFieldIcon();
    return;
  }
  removeFieldIcon();

  const host = document.createElement("div");
  host.style.position = "fixed";
  host.style.zIndex = "2147483645";
  const shadow = host.attachShadow({ mode: "closed" });

  const style = document.createElement("style");
  style.textContent = `
    button {
      width: 24px;
      height: 24px;
      border-radius: 6px;
      border: 1px solid #3b82f6;
      background: #141e30;
      color: #60a5fa;
      display: flex;
      align-items: center;
      justify-content: center;
      cursor: pointer;
      padding: 0;
      box-shadow: 0 2px 6px rgba(0, 0, 0, 0.35);
      transition: background 0.15s, transform 0.15s;
    }
    button:hover {
      background: #2563eb;
      color: #ffffff;
      transform: scale(1.06);
    }
    svg {
      width: 14px;
      height: 14px;
      fill: currentColor;
    }
  `;

  const btn = document.createElement("button");
  btn.type = "button";
  btn.title = "AEGIS — Suggest strong password";
  // Crisp shield icon SVG
  btn.innerHTML =
    '<svg viewBox="0 0 24 24" aria-hidden="true"><path d="M12 2L4 5v6.09c0 5.05 3.41 9.76 8 10.91 4.59-1.15 8-5.86 8-10.91V5l-8-3zm0 15.5c-1.1 0-2-.9-2-2 0-.74.4-1.38 1-1.72V11h2v2.78c.6.34 1 .98 1 1.72 0 1.1-.9 2-2 2z"/></svg>';

  btn.addEventListener("mousedown", (e) => {
    e.preventDefault(); // keep focus cleanly without triggering blur flicker
  });
  btn.addEventListener("click", (e) => {
    e.preventDefault();
    e.stopPropagation();
    if (activeSuggestHost) {
      removeSuggestPopover();
    } else {
      const scope = getFormScope(primaryPwInput);
      const cached = formSuggestions.get(scope) || suggestion;
      showSuggestPopover(primaryPwInput, cached.password, cached.entropy_bits);
    }
  });

  shadow.append(style, btn);
  document.documentElement.appendChild(host);
  activeIconHost = host;
  activeIconTarget = primaryPwInput;
  positionFieldIcon();
}

window.addEventListener("scroll", positionFieldIcon, true);
window.addEventListener("resize", positionFieldIcon, true);

// --- Compact "Suggest Strong Password" Popover (opens on icon click) ---
function removeSuggestPopover() {
  if (activeSuggestHost) {
    activeSuggestHost.remove();
    activeSuggestHost = null;
  }
}

function showSuggestPopover(primaryPwInput, initialPassword, entropyBits) {
  removeSuggestPopover();
  if (!primaryPwInput || !document.contains(primaryPwInput)) return;

  const scope = getFormScope(primaryPwInput);
  const allPwFields = getVisiblePasswordInputs(scope);
  const hasConfirm = allPwFields.length >= 2;

  const rect = primaryPwInput.getBoundingClientRect();
  const host = document.createElement("div");
  host.style.position = "fixed";
  host.style.left = `${Math.max(12, Math.min(rect.right - 324, window.innerWidth - 336))}px`;
  host.style.top = `${Math.min(rect.bottom + 6, window.innerHeight - 160)}px`;
  host.style.zIndex = "2147483646";
  const shadow = host.attachShadow({ mode: "closed" });

  let currentPassword = initialPassword;

  const style = document.createElement("style");
  style.textContent = `
    .pop {
      width: 324px;
      background: #11161f;
      color: #e6edf3;
      border: 1px solid #2b384e;
      border-radius: 10px;
      box-shadow: 0 12px 30px rgba(0, 0, 0, 0.55);
      padding: 11px 13px;
      font-family: Inter, Cantarell, system-ui, sans-serif;
      font-size: 12.5px;
      box-sizing: border-box;
    }
    .hdr {
      display: flex;
      align-items: center;
      justify-content: space-between;
      margin-bottom: 7px;
    }
    .brand {
      font-weight: 800;
      letter-spacing: 1px;
      color: #60a5fa;
      font-size: 12px;
    }
    .close {
      background: transparent;
      border: none;
      color: #8b949e;
      font-size: 15px;
      cursor: pointer;
      padding: 0 4px;
    }
    .close:hover { color: #ffffff; }
    .pw-box {
      background: #0d1117;
      border: 1px solid #263042;
      border-radius: 7px;
      padding: 7px 9px;
      font-family: "JetBrains Mono", monospace;
      font-size: 12.5px;
      color: #f0f6fc;
      word-break: break-all;
      margin-bottom: 5px;
    }
    .meta {
      color: #4ade80;
      font-size: 11.5px;
      font-weight: 600;
      margin-bottom: 9px;
    }
    .row {
      display: flex;
      gap: 7px;
      justify-content: flex-end;
    }
    button.btn {
      border: none;
      border-radius: 7px;
      padding: 6px 11px;
      font-size: 12px;
      font-weight: 600;
      cursor: pointer;
    }
    button.primary {
      background: #2563eb;
      color: #ffffff;
    }
    button.primary:hover { background: #3b82f6; }
    button.secondary {
      background: #1b2230;
      color: #d0d7de;
      border: 1px solid #2b3547;
    }
    button.secondary:hover { background: #242e40; }
  `;

  const pop = document.createElement("div");
  pop.className = "pop";

  const hdr = document.createElement("div");
  hdr.className = "hdr";
  const brand = document.createElement("span");
  brand.className = "brand";
  brand.textContent = "AEGIS · STRONG PASSWORD";
  const closeBtn = document.createElement("button");
  closeBtn.className = "close";
  closeBtn.textContent = "×";
  hdr.append(brand, closeBtn);

  const pwBox = document.createElement("div");
  pwBox.className = "pw-box";
  pwBox.textContent = currentPassword;

  const meta = document.createElement("div");
  meta.className = "meta";
  meta.textContent = `${currentPassword.length} chars · ${entropyBits || 120} bits${hasConfirm ? " · Fills both fields" : ""}`;

  const row = document.createElement("div");
  row.className = "row";
  const regenBtn = document.createElement("button");
  regenBtn.className = "btn secondary";
  regenBtn.textContent = "↻ Regenerate";
  const useBtn = document.createElement("button");
  useBtn.className = "btn primary";
  useBtn.textContent = hasConfirm ? "Use in Both Fields" : "Use & Fill";
  row.append(regenBtn, useBtn);

  closeBtn.addEventListener("click", removeSuggestPopover);

  regenBtn.addEventListener("click", () => {
    api.runtime.sendMessage(
      { target: "vaultguard-native", payload: { action: "generate_password" } },
      (resp) => {
        if (resp && resp.ok && resp.data) {
          currentPassword = resp.data.password;
          formSuggestions.set(scope, {
            password: currentPassword,
            entropy_bits: resp.data.entropy_bits,
          });
          pwBox.textContent = currentPassword;
          meta.textContent = `${currentPassword.length} chars · ${resp.data.entropy_bits} bits${hasConfirm ? " · Fills both fields" : ""}`;
        }
      }
    );
  });

  useBtn.addEventListener("click", () => {
    const pwFields = getVisiblePasswordInputs(scope);
    if (pwFields.length >= 2) {
      for (const field of pwFields) {
        setNativeValue(field, currentPassword);
      }
    } else {
      setNativeValue(primaryPwInput, currentPassword);
    }
    removeSuggestPopover();
    removeFieldIcon();

    const { usernameInput } = findLoginInputs(scope);
    const username = usernameInput ? usernameInput.value.trim() : "";
    if (username) {
      attemptCapture(scope);
    }
  });

  pop.append(hdr, pwBox, meta, row);
  shadow.append(style, pop);
  document.documentElement.appendChild(host);
  activeSuggestHost = host;
}

// Show inline AEGIS icon inside the primary password field when focused (coordinated with Confirm Password)
document.addEventListener(
  "focusin",
  (event) => {
    const target = event.target;
    if (!(target instanceof HTMLInputElement) || target.type !== "password") {
      if (target !== activeIconHost && target !== activeSuggestHost) {
        removeSuggestPopover();
      }
      return;
    }
    if (!/^https?:\/\//i.test(window.location.href)) return;

    const scope = getFormScope(target);
    const pwFields = getVisiblePasswordInputs(scope);
    const primaryPwInput = pwFields[0] || target;

    // If user focuses the Confirm Password field when Password is already filled, sync or skip
    if (target !== primaryPwInput && primaryPwInput.value) {
      removeSuggestPopover();
      removeFieldIcon();
      return;
    }

    // Reuse the coordinated form-level suggestion if we already fetched one for this form!
    const existingSuggestion = formSuggestions.get(scope);
    if (existingSuggestion) {
      showFieldIcon(primaryPwInput, existingSuggestion);
      return;
    }

    const isReg = isRegistrationPasswordField(primaryPwInput);
    api.runtime.sendMessage(
      {
        type: "AEGIS_SUGGEST_PASSWORD",
        url: window.location.href,
        isRegistration: isReg,
      },
      (resp) => {
        if (api.runtime.lastError) return;
        if (resp && resp.shouldSuggest && resp.password) {
          const suggestion = {
            password: resp.password,
            entropy_bits: resp.entropy_bits,
          };
          formSuggestions.set(scope, suggestion);
          showFieldIcon(primaryPwInput, suggestion);
        }
      }
    );
  },
  true
);

// --- Auto-detect new login / registration submission ---
function attemptCapture(scope = document) {
  const { usernameInput, passwordInput } = findLoginInputs(scope);
  if (!passwordInput || !passwordInput.value) return;
  const username = usernameInput ? usernameInput.value.trim() : "";
  const password = passwordInput.value;
  if (!username || password.length < 3) return;

  const key = `${window.location.hostname}|${username}|${password.length}`;
  if (key === lastCapturedKey) return;
  lastCapturedKey = key;

  removeSuggestPopover();
  removeFieldIcon();

  api.runtime.sendMessage(
    {
      type: "AEGIS_CAPTURE_LOGIN",
      url: window.location.href,
      username,
      password,
    },
    (resp) => {
      if (api.runtime.lastError) return;
      if (resp && resp.shouldPrompt && resp.capture) {
        showSaveBanner(resp.capture);
      }
    }
  );
}

document.addEventListener(
  "submit",
  (event) => {
    const scope = event.target instanceof HTMLFormElement ? event.target : document;
    attemptCapture(scope);
  },
  true
);

document.addEventListener(
  "keydown",
  (event) => {
    if (
      event.key === "Enter" &&
      event.target instanceof HTMLInputElement &&
      event.target.type === "password"
    ) {
      attemptCapture(event.target.form || document);
    }
  },
  true
);

document.addEventListener(
  "click",
  (event) => {
    const btn =
      event.target && event.target.closest
        ? event.target.closest('button, input[type="submit"]')
        : null;
    if (!btn) return;
    const scope = btn.form || document;
    attemptCapture(scope);
  },
  true
);

// --- Closed Shadow DOM floating "Save to AEGIS?" banner (no master password needed!) ---
function removeBanner() {
  if (activeBannerHost) {
    activeBannerHost.remove();
    activeBannerHost = null;
  }
}

function showSaveBanner(capture) {
  removeBanner();

  const host = document.createElement("div");
  host.style.position = "fixed";
  host.style.top = "16px";
  host.style.right = "16px";
  host.style.zIndex = "2147483647";
  const shadow = host.attachShadow({ mode: "closed" });

  const style = document.createElement("style");
  style.textContent = `
    .card {
      width: 340px;
      background: #11161f;
      color: #e6edf3;
      border: 1px solid #2b384e;
      border-radius: 12px;
      box-shadow: 0 14px 36px rgba(0, 0, 0, 0.55);
      padding: 14px 16px;
      font-family: Inter, Cantarell, system-ui, sans-serif;
      font-size: 13px;
      box-sizing: border-box;
    }
    .hdr {
      display: flex;
      align-items: center;
      justify-content: space-between;
      margin-bottom: 8px;
    }
    .brand {
      font-weight: 800;
      letter-spacing: 1.2px;
      color: #60a5fa;
      font-size: 13px;
    }
    .close {
      background: transparent;
      border: none;
      color: #8b949e;
      font-size: 16px;
      cursor: pointer;
      padding: 0 4px;
    }
    .close:hover { color: #ffffff; }
    .title {
      font-weight: 700;
      font-size: 14px;
      margin-bottom: 4px;
      color: #f0f6fc;
    }
    .sub {
      font-size: 12.5px;
      color: #9da7b3;
      margin-bottom: 10px;
      word-break: break-all;
    }
    input {
      width: 100%;
      box-sizing: border-box;
      background: #0d1117;
      color: #f0f6fc;
      border: 1px solid #263042;
      border-radius: 7px;
      padding: 7px 9px;
      font-size: 13px;
      margin-bottom: 8px;
    }
    input:focus {
      outline: none;
      border-color: #3b82f6;
    }
    .err {
      color: #f87171;
      font-size: 12px;
      margin-bottom: 8px;
      display: none;
    }
    .ok {
      color: #4ade80;
      font-size: 12.5px;
      font-weight: 600;
      display: none;
    }
    .row {
      display: flex;
      gap: 8px;
      justify-content: flex-end;
      margin-top: 4px;
    }
    button.btn {
      border: none;
      border-radius: 7px;
      padding: 7px 12px;
      font-size: 12.5px;
      font-weight: 600;
      cursor: pointer;
    }
    button.primary {
      background: #2563eb;
      color: #ffffff;
    }
    button.primary:hover { background: #3b82f6; }
    button.secondary {
      background: #1b2230;
      color: #d0d7de;
      border: 1px solid #2b3547;
    }
    button.secondary:hover { background: #242e40; }
  `;

  const card = document.createElement("div");
  card.className = "card";

  const hdr = document.createElement("div");
  hdr.className = "hdr";
  const brand = document.createElement("span");
  brand.className = "brand";
  brand.textContent = "AEGIS";
  const closeBtn = document.createElement("button");
  closeBtn.className = "close";
  closeBtn.textContent = "×";
  hdr.append(brand, closeBtn);

  const title = document.createElement("div");
  title.className = "title";
  title.textContent = `Save login for ${capture.domain}?`;

  const sub = document.createElement("div");
  sub.className = "sub";
  sub.textContent = `Account: ${capture.username}`;

  const svcInput = document.createElement("input");
  svcInput.type = "text";
  svcInput.value = capture.serviceName || capture.domain;
  svcInput.placeholder = "Service name";

  const masterInput = document.createElement("input");
  masterInput.type = "password";
  masterInput.placeholder = "Master password (one-time upgrade to enable keyless saving)";
  if (capture.unlocked || capture.canSaveLocked) {
    masterInput.style.display = "none";
  }

  const errEl = document.createElement("div");
  errEl.className = "err";
  const okEl = document.createElement("div");
  okEl.className = "ok";

  const row = document.createElement("div");
  row.className = "row";
  const dismissBtn = document.createElement("button");
  dismissBtn.className = "btn secondary";
  dismissBtn.textContent = "Not now";
  const saveBtn = document.createElement("button");
  saveBtn.className = "btn primary";
  saveBtn.textContent = "Save to AEGIS";
  row.append(dismissBtn, saveBtn);

  const dismiss = () => {
    api.runtime.sendMessage({ type: "AEGIS_DISMISS_CAPTURE" });
    removeBanner();
  };
  closeBtn.addEventListener("click", dismiss);
  dismissBtn.addEventListener("click", dismiss);

  saveBtn.addEventListener("click", () => {
    errEl.style.display = "none";
    saveBtn.disabled = true;
    saveBtn.textContent = "Saving...";
    api.runtime.sendMessage(
      {
        type: "AEGIS_SAVE_PENDING_CAPTURE",
        serviceName: svcInput.value.trim(),
        masterPassword: masterInput.value || undefined,
      },
      (resp) => {
        saveBtn.disabled = false;
        saveBtn.textContent = "Save to AEGIS";
        if (resp && resp.ok) {
          okEl.textContent = `Encrypted & saved to ${resp.data.vault_file}`;
          okEl.style.display = "block";
          row.style.display = "none";
          setTimeout(removeBanner, 1600);
        } else {
          if (resp && (resp.code === "LOCKED" || resp.code === "AUTH_FAILED")) {
            masterInput.style.display = "block";
            masterInput.focus();
          }
          errEl.textContent = (resp && resp.error) || "Could not save login.";
          errEl.style.display = "block";
        }
      }
    );
  });

  card.append(hdr, title, sub, svcInput, masterInput, errEl, okEl, row);
  shadow.append(style, card);
  document.documentElement.appendChild(host);
  activeBannerHost = host;
}

// Check on page load in case a login/registration form just redirected
if (/^https?:\/\//i.test(window.location.href)) {
  api.runtime.sendMessage(
    { type: "AEGIS_GET_PENDING_CAPTURE", url: window.location.href },
    (resp) => {
      if (api.runtime.lastError) return;
      if (resp && resp.capture) {
        showSaveBanner(resp.capture);
      }
    }
  );
}
