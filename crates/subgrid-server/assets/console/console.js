"use strict";

(() => {
  const themeKey = "subgrid.console.theme";
  const root = document.documentElement;
  const toggle = document.querySelector("[data-theme-toggle]");

  function applyTheme(value) {
    if (value === "light" || value === "dark") {
      root.setAttribute("data-theme", value);
    } else {
      root.removeAttribute("data-theme");
    }
    try {
      localStorage.setItem(themeKey, value);
    } catch {
      // Ignore storage errors.
    }
  }

  try {
    const saved = localStorage.getItem(themeKey);
    if (saved === "light" || saved === "dark") {
      root.setAttribute("data-theme", saved);
    }
  } catch {
    // Ignore storage errors.
  }

  if (toggle) {
    toggle.addEventListener("click", () => {
      const current = root.getAttribute("data-theme");
      if (current === "dark") applyTheme("light");
      else if (current === "light") applyTheme("system");
      else applyTheme("dark");
    });
  }

  function csrfToken() {
    const el = document.querySelector('meta[name="subgrid-csrf"]');
    return el ? el.getAttribute("content") || "" : "";
  }

  function b64urlToBytes(str) {
    const pad = "=".repeat((4 - (str.length % 4)) % 4);
    const b64 = (str + pad).replace(/-/g, "+").replace(/_/g, "/");
    const bin = atob(b64);
    const out = new Uint8Array(bin.length);
    for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
    return out;
  }

  function bytesToB64url(buf) {
    const bytes = new Uint8Array(buf);
    let bin = "";
    for (let i = 0; i < bytes.length; i++) bin += String.fromCharCode(bytes[i]);
    return btoa(bin).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
  }

  const loginForm = document.querySelector("[data-login-form]");
  const authStatus = document.querySelector("[data-auth-status]");
  if (loginForm) {
    loginForm.addEventListener("submit", async (e) => {
      e.preventDefault();
      const fd = new FormData(loginForm);
      if (authStatus) authStatus.textContent = "Signing in…";
      const res = await fetch("/api/v1/auth/login", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          username: String(fd.get("username") || "").trim(),
          password: String(fd.get("password") || ""),
        }),
      });
      if (res.ok) {
        window.location.href = "/console/";
      } else {
        const data = await res.json().catch(() => ({}));
        if (authStatus) authStatus.textContent = data.error || "Authentication failed";
      }
    });
  }

  const passkeyLoginBtn = document.querySelector("[data-passkey-login-btn]");
  if (passkeyLoginBtn && window.PublicKeyCredential) {
    passkeyLoginBtn.addEventListener("click", async () => {
      try {
        const usernameInput = loginForm ? loginForm.querySelector('input[name="username"]') : null;
        const username = usernameInput ? usernameInput.value.trim() : "";
        const startRes = await fetch("/api/v1/auth/passkey/login/start", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ username: username || null }),
        });
        const opts = await startRes.json();
        if (!startRes.ok) throw new Error(opts.error || "Failed to start Passkey login");
        const cred = await navigator.credentials.get({
          publicKey: {
            challenge: b64urlToBytes(opts.challenge),
            rpId: opts.rp_id,
            userVerification: "required",
            allowCredentials: (opts.allow_credentials || []).map((id) => ({
              type: "public-key",
              id: b64urlToBytes(id),
            })),
          },
        });
        const finRes = await fetch("/api/v1/auth/passkey/login/finish", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({
            credential_id: bytesToB64url(cred.rawId),
            client_data_json: bytesToB64url(cred.response.clientDataJSON),
            authenticator_data: bytesToB64url(cred.response.authenticatorData),
            signature: bytesToB64url(cred.response.signature),
          }),
        });
        if (finRes.ok) {
          window.location.href = "/console/";
        } else {
          const err = await finRes.json().catch(() => ({}));
          if (authStatus) authStatus.textContent = err.error || "Passkey login failed";
        }
      } catch (err) {
        if (authStatus) authStatus.textContent = err.message || "Passkey cancelled";
      }
    });
  }

  const logoutBtn = document.querySelector("[data-logout-btn]");
  if (logoutBtn) {
    logoutBtn.addEventListener("click", async () => {
      await fetch("/api/v1/auth/logout", {
        method: "POST",
        headers: { "X-CSRF-Token": csrfToken() },
      });
      window.location.href = "/console/login";
    });
  }

  const regBtn = document.querySelector("[data-register-passkey-btn]");
  const pkStatus = document.querySelector("[data-passkey-status]");
  if (regBtn && window.PublicKeyCredential) {
    regBtn.addEventListener("click", async () => {
      try {
        const label = window.prompt("Label for this Passkey:", "Security Key") || "Passkey";
        const startRes = await fetch("/api/v1/auth/passkey/register/start", {
          method: "POST",
          headers: { "X-CSRF-Token": csrfToken() },
        });
        const opts = await startRes.json();
        if (!startRes.ok) throw new Error(opts.error || "Failed to start registration");
        const cred = await navigator.credentials.create({
          publicKey: {
            challenge: b64urlToBytes(opts.challenge),
            rp: { id: opts.rp_id, name: "Subgrid" },
            user: {
              id: new TextEncoder().encode(opts.user_id),
              name: opts.username,
              displayName: opts.display_name,
            },
            pubKeyCredParams: [{ type: "public-key", alg: -7 }],
            authenticatorSelection: { userVerification: "required" },
          },
        });
        const finRes = await fetch("/api/v1/auth/passkey/register/finish", {
          method: "POST",
          headers: {
            "Content-Type": "application/json",
            "X-CSRF-Token": csrfToken(),
          },
          body: JSON.stringify({
            label,
            client_data_json: bytesToB64url(cred.response.clientDataJSON),
            attestation_object: bytesToB64url(cred.response.attestationObject),
          }),
        });
        if (finRes.ok) {
          window.location.reload();
        } else {
          const err = await finRes.json().catch(() => ({}));
          if (pkStatus) pkStatus.textContent = err.error || "Registration failed";
        }
      } catch (err) {
        if (pkStatus) pkStatus.textContent = err.message || "Registration cancelled";
      }
    });
  }

  document.querySelectorAll("[data-delete-passkey]").forEach((btn) => {
    btn.addEventListener("click", async () => {
      const id = btn.getAttribute("data-delete-passkey");
      const res = await fetch("/api/v1/auth/passkey/" + encodeURIComponent(id), {
        method: "DELETE",
        headers: { "X-CSRF-Token": csrfToken() },
      });
      if (res.ok) window.location.reload();
      else if (pkStatus) {
        const err = await res.json().catch(() => ({}));
        pkStatus.textContent = err.error || "Failed to remove passkey";
      }
    });
  });
})();
