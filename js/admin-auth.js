// js/admin-auth.js — Per-app admin password login (SHA-256)
const AdminAuth = (() => {
  const SESSION_KEY = "qatar_lng_admin_sessions_v1";
  const SESSION_TTL_MS = 8 * 60 * 60 * 1000; // 8-hour session

  // Replace these example SHA-256 hashes with your own per-app password hashes
  const APP_PASSWORDS = {
    attendance: "240be518fabd2724ddb6f04eeb1da5967448d7e831c08c8fa822809f74c720a9",
    database:   "6b86b273ff34fce19d6b804eff5a3f5747ada4eaa22f1d49c01e52ddb7875b4b",
    jsa:        "d4735e3a265e16eee03f59718b9b5d03019c07d8b6c51f90da3a666eec13ab35",
    "life-save":"4e07408562bedb8b60ce05c1decfe3ad16b72230967de01f640b7e4729b49fce",
    "motor-id": "4b227777d4dd1fc61c6f884f48641d02b4d121d3fd328cb08b5531fcacdabf8a",
    "sld-power":"ef2d127de37b942baad06145e54b0c619a1f22327b2ebbcfbec78f5564afe39d8",
    tbt:        "e7f6c011776e8db7cd330b54174fd76f7d0216b612387a5ffcfb81e6f09196831",
    admin:      "8c6976e5b5410415bde908bd4dee15dfb167a9c873fc4bb8a81f6f2ab448a918"
  };

  async function sha256(text) {
    const data = new TextEncoder().encode(text.trim());
    const buf = await crypto.subtle.digest("SHA-256", data);
    return Array.from(new Uint8Array(buf))
      .map((b) => b.toString(16).padStart(2, "0"))
      .join("");
  }

  function getSessions() {
    try {
      return JSON.parse(sessionStorage.getItem(SESSION_KEY) || "{}");
    } catch {
      return {};
    }
  }

  function saveSessions(sessions) {
    sessionStorage.setItem(SESSION_KEY, JSON.stringify(sessions));
  }

  function isAuthenticated(appKey) {
    const sessions = getSessions();
    const entry = sessions[appKey];
    if (!entry) return false;
    if (Date.now() - entry.loginAt > SESSION_TTL_MS) {
      delete sessions[appKey];
      saveSessions(sessions);
      return false;
    }
    return true;
  }

  async function login(appKey, password) {
    const expected = APP_PASSWORDS[appKey];
    if (!expected) {
      return { ok: false, message: "No admin password is configured for this app." };
    }
    const actual = await sha256(password);
    if (actual !== expected) {
      return { ok: false, message: "Incorrect password. Enter a valid admin password." };
    }
    const sessions = getSessions();
    sessions[appKey] = { loginAt: Date.now() };
    saveSessions(sessions);
    return { ok: true };
  }

  function logout(appKey) {
    const sessions = getSessions();
    delete sessions[appKey];
    saveSessions(sessions);
  }

  function openLoginModal(appKey, appTitle, onSuccess) {
    const old = document.getElementById("admin-login-overlay");
    if (old) old.remove();

    const overlay = document.createElement("div");
    overlay.id = "admin-login-overlay";
    overlay.style.cssText =
      "position:fixed;inset:0;background:rgba(0,0,0,.65);display:flex;align-items:center;justify-content:center;z-index:9999;padding:16px;";

    overlay.innerHTML = `
      <div style="background:#fff;color:#111;width:100%;max-width:350px;padding:22px;border-radius:10px;box-shadow:0 10px 30px rgba(0,0,0,.25);font-family:sans-serif;">
        <h3 style="margin:0 0 6px;font-size:18px;">${appTitle} — Admin Login</h3>
        <p style="margin:0 0 14px;font-size:13px;color:#555;">Enter the admin password to continue.</p>
        <input id="admin-pass-input" type="password" placeholder="Password" autocomplete="current-password"
          style="width:100%;box-sizing:border-box;padding:10px 12px;border:1px solid #cbd5e1;border-radius:6px;margin-bottom:8px;font-size:14px;" />
        <div id="admin-pass-error" style="color:#dc2626;font-size:13px;min-height:18px;margin-bottom:10px;"></div>
        <div style="display:flex;gap:8px;">
          <button id="admin-cancel-btn" type="button"
            style="flex:1;padding:10px;border:1px solid #cbd5e1;border-radius:6px;background:#f8fafc;color:#334155;cursor:pointer;">Cancel</button>
          <button id="admin-submit-btn" type="button"
            style="flex:2;padding:10px;border:0;border-radius:6px;background:#0f172a;color:#fff;font-weight:600;cursor:pointer;">Login</button>
        </div>
      </div>
    `;

    document.body.appendChild(overlay);

    const input = overlay.querySelector("#admin-pass-input");
    const err = overlay.querySelector("#admin-pass-error");
    const submitBtn = overlay.querySelector("#admin-submit-btn");
    const cancelBtn = overlay.querySelector("#admin-cancel-btn");

    async function handleSubmit() {
      const res = await login(appKey, input.value);
      if (res.ok) {
        overlay.remove();
        if (typeof onSuccess === "function") onSuccess();
      } else {
        err.textContent = res.message;
        input.select();
      }
    }

    submitBtn.addEventListener("click", handleSubmit);
    cancelBtn.addEventListener("click", () => overlay.remove());
    input.addEventListener("keydown", (e) => {
      if (e.key === "Enter") handleSubmit();
      if (e.key === "Escape") overlay.remove();
    });
    input.focus();
  }

  function requireAppAuth(appKey, appTitle, onUnlock) {
    if (isAuthenticated(appKey)) {
      if (typeof onUnlock === "function") onUnlock();
      return;
    }
    openLoginModal(appKey, appTitle, onUnlock);
  }

  return { requireAppAuth, isAuthenticated, logout, sha256 };
})();
