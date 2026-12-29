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

  const themeChoices = document.querySelectorAll("[data-theme-choice]");

  function currentTheme() {
    const value = root.getAttribute("data-theme");
    return value === "light" || value === "dark" ? value : "system";
  }

  function syncThemeChoices() {
    const current = currentTheme();
    themeChoices.forEach((btn) => {
      btn.setAttribute("aria-pressed", btn.getAttribute("data-theme-choice") === current ? "true" : "false");
    });
  }

  themeChoices.forEach((btn) => {
    btn.addEventListener("click", () => {
      applyTheme(btn.getAttribute("data-theme-choice") || "system");
      syncThemeChoices();
    });
  });
  syncThemeChoices();

  // Legacy single-button toggle (kept for compatibility).
  if (toggle) {
    toggle.addEventListener("click", () => {
      const current = root.getAttribute("data-theme");
      if (current === "dark") applyTheme("light");
      else if (current === "light") applyTheme("system");
      else applyTheme("dark");
      syncThemeChoices();
    });
  }

  // Close <details> popovers (preferences, mobile nav) on outside click or Escape.
  document.addEventListener("click", (e) => {
    document.querySelectorAll("details.sg-preferences[open], details.sg-mobile-nav[open]").forEach((d) => {
      if (!d.contains(e.target)) d.removeAttribute("open");
    });
  });
  document.addEventListener("keydown", (e) => {
    if (e.key !== "Escape") return;
    document.querySelectorAll("details.sg-preferences[open], details.sg-mobile-nav[open]").forEach((d) => {
      d.removeAttribute("open");
      const summary = d.querySelector("summary");
      if (summary) summary.focus();
    });
  });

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

  const regForm = document.querySelector("[data-register-passkey-form]");
  const regBtn = document.querySelector("[data-register-passkey-btn]");
  const pkStatus = document.querySelector("[data-passkey-status]");
  const pkZh = document.documentElement.lang.toLowerCase().startsWith("zh");
  const pkMsg = (en, zh) => (pkZh ? zh : en);
  if (regBtn && !window.PublicKeyCredential && pkStatus) {
    pkStatus.textContent = pkMsg(
      "This browser does not support Passkeys (WebAuthn).",
      "当前浏览器不支持通行密钥（WebAuthn）。",
    );
  }
  if (regForm && regBtn && window.PublicKeyCredential) {
    regForm.addEventListener("submit", async (e) => {
      e.preventDefault();
      const pwInput = regForm.querySelector('input[name="current_password"]');
      const labelInput = regForm.querySelector('input[name="label"]');
      const currentPassword = pwInput ? pwInput.value : "";
      const label = (labelInput && labelInput.value.trim()) || "Passkey";
      if (!currentPassword) {
        if (pkStatus) {
          pkStatus.textContent = pkMsg(
            "Enter your current password to register a passkey.",
            "请输入当前密码以注册通行密钥。",
          );
        }
        if (pwInput) pwInput.focus();
        return;
      }
      regBtn.disabled = true;
      try {
        const startRes = await fetch("/api/v1/auth/passkey/register/start", {
          method: "POST",
          headers: { "Content-Type": "application/json", "X-CSRF-Token": csrfToken() },
          body: JSON.stringify({ current_password: currentPassword }),
        });
        const opts = await startRes.json().catch(() => ({}));
        if (pwInput) pwInput.value = "";
        if (!startRes.ok) {
          if (pkStatus) {
            pkStatus.textContent =
              opts.code === "invalid_current_password"
                ? pkMsg("Current password is incorrect or missing.", "当前密码错误或未填写。")
                : opts.error || pkMsg("Failed to start registration", "无法开始注册");
          }
          return;
        }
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
          if (pkStatus) pkStatus.textContent = err.error || pkMsg("Registration failed", "注册失败");
        }
      } catch (err) {
        if (pwInput) pwInput.value = "";
        if (pkStatus) pkStatus.textContent = err.message || pkMsg("Registration cancelled", "注册已取消");
      } finally {
        regBtn.disabled = false;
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

  const createNodeForm = document.querySelector("[data-create-node-form]");
  const nodeStatus = document.querySelector("[data-node-status]");
  if (createNodeForm) {
    createNodeForm.addEventListener("submit", async (e) => {
      e.preventDefault();
      const fd = new FormData(createNodeForm);
      const rawExports = String(fd.get("exports") || "").trim();
      const exportsList = rawExports
        ? rawExports.split(",").map((s) => s.trim()).filter(Boolean)
        : [];
      const res = await fetch("/api/v1/nodes", {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          "X-CSRF-Token": csrfToken(),
        },
        body: JSON.stringify({
          name: String(fd.get("name") || "").trim(),
          display_name: String(fd.get("display_name") || "").trim(),
          node_type: String(fd.get("node_type") || "general_host"),
          exports: exportsList,
        }),
      });
      if (res.ok) window.location.reload();
      else if (nodeStatus) {
        const err = await res.json().catch(() => ({}));
        nodeStatus.textContent = err.error || "Failed to create node";
      }
    });
  }

  document.querySelectorAll("[data-toggle-node]").forEach((btn) => {
    btn.addEventListener("click", async () => {
      const id = btn.getAttribute("data-toggle-node");
      const enabled = btn.getAttribute("data-next-enabled") === "true";
      const res = await fetch("/api/v1/nodes/" + encodeURIComponent(id), {
        method: "PATCH",
        headers: {
          "Content-Type": "application/json",
          "X-CSRF-Token": csrfToken(),
        },
        body: JSON.stringify({ enabled }),
      });
      if (res.ok) window.location.reload();
    });
  });

  document.querySelectorAll("[data-delete-node]").forEach((btn) => {
    btn.addEventListener("click", async () => {
      const id = btn.getAttribute("data-delete-node");
      if (!window.confirm("Delete this node and quarantine its overlay IP?")) return;
      const res = await fetch("/api/v1/nodes/" + encodeURIComponent(id), {
        method: "DELETE",
        headers: { "X-CSRF-Token": csrfToken() },
      });
      if (res.ok) window.location.reload();
      else if (nodeStatus) {
        const err = await res.json().catch(() => ({}));
        nodeStatus.textContent = err.error || "Failed to delete node";
      }
    });
  });

  const bundleStatus = document.querySelector("[data-bundle-status]");
  document.querySelectorAll("[data-issue-bundle]").forEach((btn) => {
    btn.addEventListener("click", async () => {
      const id = btn.getAttribute("data-issue-bundle");
      const format = btn.getAttribute("data-bundle-format") || "json";
      const res = await fetch("/api/v1/nodes/" + encodeURIComponent(id) + "/bundles", {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          "X-CSRF-Token": csrfToken(),
        },
        body: JSON.stringify({ format }),
      });
      const data = await res.json().catch(() => ({}));
      if (res.ok && data.download_url) {
        if (bundleStatus) {
          bundleStatus.textContent = "One-time bundle ready (single download): " + data.download_url;
        }
        window.location.href = data.download_url;
      } else if (bundleStatus) {
        bundleStatus.textContent = data.error || "Failed to issue offline bundle";
      }
    });
  });

  const createGroupForm = document.querySelector("[data-create-group-form]");
  const groupStatus = document.querySelector("[data-group-status]");
  if (createGroupForm) {
    createGroupForm.addEventListener("submit", async (e) => {
      e.preventDefault();
      const fd = new FormData(createGroupForm);
      const members = String(fd.get("member_node_ids") || "")
        .split(",")
        .map((s) => s.trim())
        .filter(Boolean);
      const res = await fetch("/api/v1/lan-groups", {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          "X-CSRF-Token": csrfToken(),
        },
        body: JSON.stringify({
          name: String(fd.get("name") || "").trim(),
          member_node_ids: members,
        }),
      });
      if (res.ok) window.location.reload();
      else if (groupStatus) {
        const err = await res.json().catch(() => ({}));
        groupStatus.textContent = err.error || "Failed to create LAN group";
      }
    });
  }

  document.querySelectorAll("[data-delete-group]").forEach((btn) => {
    btn.addEventListener("click", async () => {
      const id = btn.getAttribute("data-delete-group");
      const res = await fetch("/api/v1/lan-groups/" + encodeURIComponent(id), {
        method: "DELETE",
        headers: { "X-CSRF-Token": csrfToken() },
      });
      if (res.ok) window.location.reload();
    });
  });

  const securityPanel = document.querySelector("[data-link-security]");
  if (securityPanel) {
    const target = securityPanel.querySelector("[data-link-target]");
    const grants = securityPanel.querySelector("[data-link-grants]");
    const feedback = securityPanel.querySelector("[data-security-status]");
    const actions = securityPanel.querySelectorAll("[data-security-action]");
    const policyUrl = () => "/api/v1/nodes/" + encodeURIComponent(target.value) + "/management";
    let revision = null;
    function busy(on) {
      target.disabled = grants.disabled = on;
      actions.forEach((btn) => { btn.disabled = on; });
    }
    async function request(url, data, missing = false) {
      const options = data ? {
        method: "POST",
        headers: { "Content-Type": "application/json", "X-CSRF-Token": csrfToken() },
        body: JSON.stringify(data),
      } : {};
      const res = await fetch(url, options);
      if (missing && res.status === 404) return null;
      const result = await res.json();
      if (!res.ok) throw new Error(result.error || res.statusText);
      return result;
    }
    async function loadPolicy() {
      revision = null;
      grants.value = "";
      busy(true);
      try {
        const response = await request(policyUrl(), null, true);
        const doc = response && JSON.parse(response.payload);
        revision = doc ? doc.revision : 0;
        if (doc) grants.value = doc.grants.map((g) =>
          [g.source.split("/")[0], g.protocol, g.port].filter(Boolean).join(" ")
        ).join("\n");
        feedback.textContent = doc ? pkMsg("Published revision ", "已签发版本 ") + revision :
          pkMsg("No policy published.", "尚未签发策略。");
      } catch (e) { feedback.textContent = e.message; }
      finally { busy(false); }
    }
    target.addEventListener("change", loadPolicy);
    securityPanel.addEventListener("toggle", () => {
      if (securityPanel.open && revision === null) loadPolicy();
    });
    function download(policy) {
      const a = document.createElement("a");
      a.href = URL.createObjectURL(new Blob([JSON.stringify(policy)], {type: "application/json"}));
      a.download = "management-" + target.value + ".json";
      a.click();
      setTimeout(() => URL.revokeObjectURL(a.href), 2000);
    }
    function parseGrant(line) {
      const [ip, protocol, port, extra] = line.trim().split(/\s+/);
      const source = Array.from(target.options).find((o) => o.dataset.ip.split("/")[0] === ip);
      if (!source || extra || (protocol === "icmp" ? port :
        !["tcp", "udp"].includes(protocol) || !/^\d+$/.test(port) || +port < 1 || +port > 65535)) {
        throw new Error(pkMsg("Invalid source or service. ", "来源或服务无效。") + line);
      }
      return { source: source.value, protocol, port: port ? Number(port) : null };
    }
    actions.forEach((btn) => btn.addEventListener("click", async () => {
      const kind = btn.dataset.securityAction;
      busy(true);
      try {
        if (kind === "download") return download(await request(policyUrl()));
        const change = { kind, node_id: target.value };
        if (kind === "management") {
          if (revision === null) throw new Error(pkMsg("Reload the policy first.", "请先重新加载策略。"));
          change.revision = revision + 1;
          change.grants = grants.value.split("\n").filter((s) => s.trim()).map(parseGrant);
        } else {
          change.revision = (await request("/api/v1/hub/reload/status")).hub.config_revision;
          change.psk_version = Number(target.selectedOptions[0].dataset.keyVersion);
        }
        const staged = await request("/api/v1/nodes/review", change);
        if (staged.requires_passkey_step_up && !staged.step_up_active)
          throw new Error(pkMsg("Verify your passkey first.", "请先完成通行密钥验证。"));
        if (!window.confirm(staged.summary)) return;
        const result = await request("/api/v1/reviews/confirm", {review_token: staged.review_token});
        if (result.policy) {
          revision = change.revision;
          download(result.policy);
          feedback.textContent = pkMsg("Signed. Install the file on the destination spoke.", "已签发，请将文件安装到目标分支。");
        } else {
          if (kind === "link_rotate") window.alert(pkMsg("Download a new one-time bundle and reprovision the spoke.", "请下载新的一次性配置包并重新配置分支。"));
          window.location.reload();
        }
      } catch (e) { feedback.textContent = e.message; }
      finally { busy(false); }
    }));
  }

  const hubReloadBtn = document.querySelector("[data-hub-reload-btn]");
  const hubReloadStatus = document.querySelector("[data-hub-reload-status]");
  if (hubReloadBtn) {
    hubReloadBtn.addEventListener("click", async () => {
      const zh = root.lang.startsWith("zh");
      const message = (en, cn) => {
        if (hubReloadStatus) hubReloadStatus.textContent = zh ? cn : en;
      };
      hubReloadBtn.disabled = true;
      try {
        const headers = { "X-CSRF-Token": csrfToken(), "Content-Type": "application/json" };
        const review = await fetch("/api/v1/hub/reload/review", { method: "POST", headers });
        const staged = await review.json();
        if (!review.ok || !staged.review_token) throw new Error(staged.error || review.statusText);
        if (staged.requires_passkey_step_up && !staged.step_up_active) {
          message("Verify your passkey before restarting the Hub.", "请先完成通行密钥验证，再重启 Hub。");
          return;
        }
        if (!window.confirm(zh ? "应用配置并重启 Hub？转发会短暂中断。" : staged.summary)) return;
        message("Checking the configuration and restarting the Hub…", "正在校验配置并重启 Hub…");
        const res = await fetch("/api/v1/reviews/confirm", {
          method: "POST", headers, body: JSON.stringify({ review_token: staged.review_token }),
        });
        const data = await res.json();
        if (!res.ok) throw new Error(data.error || res.statusText);
        window.location.reload();
      } catch (err) {
        message("Could not verify activation. " + err.message, "未能确认配置生效。" + err.message);
      } finally {
        hubReloadBtn.disabled = false;
      }
    });
  }

  const dfStatus = document.querySelector("[data-df-status]");
  document.querySelectorAll("[data-df-approve]").forEach((btn) => {
    btn.addEventListener("click", async () => {
      const code = btn.getAttribute("data-df-approve");
      const res = await fetch("/api/v1/device-flow/requests/" + encodeURIComponent(code) + "/approve", {
        method: "POST",
        headers: { "X-CSRF-Token": csrfToken() },
      });
      if (res.ok) window.location.reload();
      else if (dfStatus) {
        const err = await res.json().catch(() => ({}));
        dfStatus.textContent = err.error || "Failed to approve request";
      }
    });
  });

  document.querySelectorAll("[data-df-deny]").forEach((btn) => {
    btn.addEventListener("click", async () => {
      const code = btn.getAttribute("data-df-deny");
      const res = await fetch("/api/v1/device-flow/requests/" + encodeURIComponent(code) + "/deny", {
        method: "POST",
        headers: { "X-CSRF-Token": csrfToken() },
      });
      if (res.ok) window.location.reload();
      else if (dfStatus) {
        const err = await res.json().catch(() => ({}));
        dfStatus.textContent = err.error || "Failed to deny request";
      }
    });
  });

  const createEnrTokForm = document.querySelector("[data-create-enrtok-form]");
  const enrTokStatus = document.querySelector("[data-enrtok-status]");
  if (createEnrTokForm) {
    createEnrTokForm.addEventListener("submit", async (e) => {
      e.preventDefault();
      const fd = new FormData(createEnrTokForm);
      const lanGroup = String(fd.get("lan_group_id") || "").trim();
      const res = await fetch("/api/v1/enrollment-tokens", {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          "X-CSRF-Token": csrfToken(),
        },
        body: JSON.stringify({
          node_type: String(fd.get("node_type") || "general_host"),
          max_uses: Number(fd.get("max_uses") || 1),
          ttl_secs: Number(fd.get("ttl_secs") || 86400),
          lan_group_id: lanGroup || null,
          description: String(fd.get("description") || "").trim(),
        }),
      });
      const data = await res.json().catch(() => ({}));
      if (res.ok && data.token) {
        if (enrTokStatus) {
          enrTokStatus.textContent = "One-time token (copy now, shown once): " + data.token;
        }
      } else if (enrTokStatus) {
        enrTokStatus.textContent = data.error || "Failed to issue token";
      }
    });
  }

  document.querySelectorAll("[data-revoke-enrtok]").forEach((btn) => {
    btn.addEventListener("click", async () => {
      const id = btn.getAttribute("data-revoke-enrtok");
      const res = await fetch("/api/v1/enrollment-tokens/" + encodeURIComponent(id) + "/revoke", {
        method: "POST",
        headers: { "X-CSRF-Token": csrfToken() },
      });
      if (res.ok) window.location.reload();
    });
  });

  const diagPollBtn = document.querySelector("[data-diag-poll-btn]");
  const diagStatus = document.querySelector("[data-diag-status]");
  if (diagPollBtn) {
    diagPollBtn.addEventListener("click", async () => {
      if (diagStatus) diagStatus.textContent = "Polling Hub UDS...";
      const res = await fetch("/api/v1/diagnostics/poll", {
        method: "POST",
        headers: { "X-CSRF-Token": csrfToken() },
      });
      const data = await res.json().catch(() => ({}));
      if (res.ok) {
        window.location.reload();
      } else if (diagStatus) {
        diagStatus.textContent = data.error || "UDS poll failed";
      }
    });
  }

  document.querySelectorAll("[data-probe-form]").forEach((form) => {
    form.addEventListener("submit", async (e) => {
      e.preventDefault();
      const nodeId = form.getAttribute("data-probe-form");
      const fd = new FormData(form);
      const mode = String(fd.get("mode") || "icmp");
      const portRaw = String(fd.get("port") || "").trim();
      const port = portRaw ? Number(portRaw) : mode === "tcp" ? 443 : null;
      if (diagStatus) diagStatus.textContent = "Running isolated " + mode + " probe...";
      const res = await fetch("/api/v1/diagnostics/nodes/" + encodeURIComponent(nodeId) + "/probe", {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          "X-CSRF-Token": csrfToken(),
        },
        body: JSON.stringify({ mode, port }),
      });
      const data = await res.json().catch(() => ({}));
      if (res.ok) {
        window.location.reload();
      } else if (diagStatus) {
        diagStatus.textContent = data.error || "Active probe failed";
      }
    });
  });

  const clusterRegForm = document.querySelector('[data-sg-form="cluster-hub-register"]');
  if (clusterRegForm) {
    clusterRegForm.addEventListener("submit", async (e) => {
      e.preventDefault();
      const fd = new FormData(clusterRegForm);
      const res = await fetch("/api/v1/cluster/hubs", {
        method: "POST",
        headers: { "Content-Type": "application/json", "X-CSRF-Token": csrfToken() },
        body: JSON.stringify({
          name: String(fd.get("name") || "").trim(),
          cluster_role: String(fd.get("cluster_role") || "standby"),
          ha_pattern: String(fd.get("ha_pattern") || "pattern_a"),
          client_cert_fingerprint_sha256: String(fd.get("client_cert_fingerprint_sha256") || "").trim(),
          endpoint_url: String(fd.get("endpoint_url") || "").trim(),
        }),
      });
      if (res.ok) window.location.reload();
      else alert("Register remote hub failed: " + ((await res.json().catch(() => ({}))).error || res.status));
    });
  }

  const bumpBtn = document.querySelector('[data-sg-action="cluster-epoch-bump"]');
  if (bumpBtn) {
    bumpBtn.addEventListener("click", async () => {
      const r1 = await fetch("/api/v1/cluster/epoch/bump", {
        method: "POST",
        headers: { "Content-Type": "application/json", "X-CSRF-Token": csrfToken() },
        body: JSON.stringify({}),
      });
      const d1 = await r1.json().catch(() => ({}));
      if (!r1.ok || !d1.review_token) {
        alert("Epoch bump review failed: " + (d1.error || r1.status));
        return;
      }
      if (!window.confirm(d1.summary || "Confirm HA cluster epoch bump?")) return;
      const r2 = await fetch("/api/v1/reviews/confirm", {
        method: "POST",
        headers: { "Content-Type": "application/json", "X-CSRF-Token": csrfToken() },
        body: JSON.stringify({ review_token: d1.review_token }),
      });
      if (r2.ok) window.location.reload();
      else alert("Epoch bump confirm failed: " + ((await r2.json().catch(() => ({}))).error || r2.status));
    });
  }

  const clusterStatus = document.getElementById("cluster-status");

  document.querySelectorAll("[data-sg-delete-hub]").forEach((btn) => {
    btn.addEventListener("click", async () => {
      const hubId = btn.getAttribute("data-sg-delete-hub");
      const hubName = btn.getAttribute("data-sg-hub-name") || hubId;
      const r1 = await fetch("/api/v1/cluster/hubs/" + encodeURIComponent(hubId), {
        method: "DELETE",
        headers: { "Content-Type": "application/json", "X-CSRF-Token": csrfToken() },
      });
      const d1 = await r1.json().catch(() => ({}));
      if (!r1.ok || !d1.review_token) {
        if (clusterStatus) clusterStatus.textContent = "Delete remote hub failed: " + (d1.message || d1.error || r1.status);
        return;
      }
      if (!window.confirm(d1.summary || ("Confirm deleting remote hub '" + hubName + "'?"))) return;
      const r2 = await fetch("/api/v1/reviews/confirm", {
        method: "POST",
        headers: { "Content-Type": "application/json", "X-CSRF-Token": csrfToken() },
        body: JSON.stringify({ review_token: d1.review_token }),
      });
      const d2 = await r2.json().catch(() => ({}));
      if (r2.ok) window.location.reload();
      else if (clusterStatus) clusterStatus.textContent = "Delete confirm failed: " + (d2.message || d2.error || r2.status);
    });
  });

  const bkpBtn = document.querySelector('[data-sg-action="backup-create"]');
  if (bkpBtn) {
    bkpBtn.addEventListener("click", async () => {
      const res = await fetch("/api/v1/backups", {
        method: "POST",
        headers: { "Content-Type": "application/json", "X-CSRF-Token": csrfToken() },
        body: JSON.stringify({}),
      });
      if (res.ok) window.location.reload();
      else if (clusterStatus) {
        const err = await res.json().catch(() => ({}));
        clusterStatus.textContent = "Online backup failed: " + (err.message || err.error || res.status);
      }
    });
  }

  document.querySelectorAll("[data-sg-verify-backup]").forEach((btn) => {
    btn.addEventListener("click", async () => {
      const dbPath = btn.getAttribute("data-sg-verify-backup");
      const manifestPath = btn.getAttribute("data-sg-verify-manifest");
      if (clusterStatus) clusterStatus.textContent = "Verifying backup integrity & Ed25519 signature...";
      const res = await fetch("/api/v1/backups/verify", {
        method: "POST",
        headers: { "Content-Type": "application/json", "X-CSRF-Token": csrfToken() },
        body: JSON.stringify({
          db_path: dbPath,
          manifest_path: manifestPath || null,
          allow_stale: true,
        }),
      });
      const data = await res.json().catch(() => ({}));
      if (res.ok) {
        const sha = String(data.actual_sha256 || "").slice(0, 16);
        const schema = data.actual_schema_version ?? "?";
        const epoch = data.manifest?.cluster_epoch ?? "?";
        const rev = data.manifest?.config_revision ?? "?";
        if (clusterStatus) {
          clusterStatus.textContent =
            "Backup verified OK: schema=v" + schema + " epoch=" + epoch + " rev=" + rev + " sha256=" + sha + "…";
        }
      } else if (clusterStatus) {
        clusterStatus.textContent = "Backup verification failed: " + (data.message || data.error || res.status);
      }
    });
  });

  // ---- v0.2 Wave 2: operator / session / passkey administration ----
  (function () {
    const show = (sel, msg) => {
      const el = document.querySelector(sel);
      if (el) el.textContent = msg;
    };
    async function call(method, url, body) {
      const headers = { "X-CSRF-Token": csrfToken() };
      if (body !== undefined) headers["Content-Type"] = "application/json";
      const res = await fetch(url, {
        method,
        headers,
        body: body !== undefined ? JSON.stringify(body) : undefined,
      });
      const data = await res.json().catch(() => ({}));
      return { res, data };
    }
    // Stages a reviewed mutation, then confirms it (two-step review).
    async function reviewed(url, body, statusSel) {
      const staged = await call("POST", url, body);
      if (!staged.res.ok || !staged.data.review_token) {
        show(statusSel, staged.data.error || "Request failed");
        return;
      }
      if (staged.data.requires_passkey_step_up && !staged.data.step_up_active) {
        show(statusSel, "Fresh passkey step-up is required before confirming this change.");
        return;
      }
      if (!window.confirm("Confirm: " + (staged.data.summary || "apply change") + "?")) return;
      const done = await call("POST", "/api/v1/reviews/confirm", { review_token: staged.data.review_token });
      if (done.res.ok) window.location.reload();
      else show(statusSel, done.data.error || "Confirmation failed");
    }
    const createForm = document.querySelector("[data-op-create]");
    if (createForm) {
      createForm.addEventListener("submit", (e) => {
        e.preventDefault();
        const fd = new FormData(createForm);
        const username = String(fd.get("username") || "").trim();
        reviewed(
          "/api/v1/operators",
          {
            username,
            display_name: String(fd.get("display_name") || "").trim() || username,
            password: String(fd.get("password") || ""),
            access_level: String(fd.get("access_level") || "operator"),
            capabilities: Number(fd.get("capabilities") || 0),
            must_change_password: true,
          },
          "[data-op-admin-status]"
        );
      });
    }
    document.querySelectorAll("[data-op-status]").forEach((btn) => {
      btn.addEventListener("click", () => {
        const id = btn.getAttribute("data-op-status");
        reviewed(
          "/api/v1/operators/" + encodeURIComponent(id) + "/status",
          { enabled: btn.getAttribute("data-op-enabled") === "true" },
          "[data-op-admin-status]"
        );
      });
    });
    document.querySelectorAll("[data-op-role]").forEach((form) => {
      form.addEventListener("submit", (e) => {
        e.preventDefault();
        const id = form.getAttribute("data-op-role");
        const fd = new FormData(form);
        reviewed(
          "/api/v1/operators/" + encodeURIComponent(id) + "/role",
          {
            access_level: String(fd.get("access_level") || "viewer"),
            capabilities: Number(fd.get("capabilities") || 0),
          },
          "[data-op-admin-status]"
        );
      });
    });
    async function revokeSession(id, all) {
      const { res, data } = await call(
        "POST",
        "/api/v1/operators/sessions/" + encodeURIComponent(id) + "/revoke",
        { all }
      );
      if (res.ok) window.location.reload();
      else show("[data-session-status]", data.error || "Failed to revoke session");
    }
    document.querySelectorAll("[data-session-revoke]").forEach((btn) => {
      btn.addEventListener("click", () => revokeSession(btn.getAttribute("data-session-revoke"), false));
    });
    document.querySelectorAll("[data-session-revoke-all]").forEach((btn) => {
      btn.addEventListener("click", () => {
        if (window.confirm("Revoke all sessions for this operator?")) {
          revokeSession(btn.getAttribute("data-session-revoke-all"), true);
        }
      });
    });
    document.querySelectorAll("[data-pk-rename]").forEach((form) => {
      form.addEventListener("submit", async (e) => {
        e.preventDefault();
        const cred = form.getAttribute("data-pk-rename");
        const op = form.getAttribute("data-pk-operator");
        const label = String(new FormData(form).get("label") || "").trim();
        const { res, data } = await call(
          "POST",
          "/api/v1/operators/" + encodeURIComponent(op) + "/passkeys/" + encodeURIComponent(cred) + "/rename",
          { label }
        );
        if (res.ok) window.location.reload();
        else show("[data-pk-admin-status]", data.error || "Failed to rename passkey");
      });
    });
    document.querySelectorAll("[data-pk-remove]").forEach((btn) => {
      btn.addEventListener("click", async () => {
        if (!window.confirm("Remove this passkey?")) return;
        const cred = btn.getAttribute("data-pk-remove");
        const op = btn.getAttribute("data-pk-operator");
        const { res, data } = await call(
          "DELETE",
          "/api/v1/operators/" + encodeURIComponent(op) + "/passkeys/" + encodeURIComponent(cred)
        );
        if (res.ok) window.location.reload();
        else show("[data-pk-admin-status]", data.error || "Failed to remove passkey");
      });
    });
  })();

  const alertTestForm = document.querySelector("[data-alert-test-form]");
  if (alertTestForm) {
    alertTestForm.addEventListener("submit", async (e) => {
      e.preventDefault();
      const status = alertTestForm.querySelector("[data-alert-test-status]");
      if (status) status.textContent = "…";
      try {
        const res = await fetch("/api/v1/alerts/test", {
          method: "POST",
          headers: { "X-CSRF-Token": csrfToken() },
        });
        const data = await res.json().catch(() => ({}));
        if (status) {
          status.textContent = res.ok
            ? `ok (HTTP ${data.http_status || ""})`
            : data.message || data.error || `HTTP ${res.status}`;
        }
      } catch {
        if (status) status.textContent = "network error";
      }
    });
  }

  // Language links keep the current path and other query parameters (filters, paging).
  document.querySelectorAll("[data-lang-choice]").forEach((a) => {
    try {
      const url = new URL(window.location.href);
      url.searchParams.set("lang", a.getAttribute("data-lang-choice") || "en");
      a.setAttribute("href", url.pathname + url.search + url.hash);
    } catch {
      // Keep the server-rendered href.
    }
  });
  const enrollment = document.querySelector("[data-enrollment]");
  if (enrollment) {
    const form = enrollment.querySelector("[data-issue]");
    const target = form.elements.target;
    const body = enrollment.querySelector("tbody:not([data-nodes])");
    const nodes = enrollment.querySelector("[data-nodes]");
    const pair = enrollment.querySelector("[data-pair]");
    const apps = enrollment.querySelector("[data-application]");
    const app = () => apps?.value || "";
    const notice = enrollment.querySelector("[role=status]");
    const code = enrollment.querySelector("[data-code]");
    const endpoint = "/api/v1/service-enrollment";
    let snapshot, busy = false, loading = false, ticket, expires;
    const labels = {
      issued: pkMsg("Awaiting scan", "等待扫码"), locked: pkMsg("Awaiting approval", "等待批准"),
      opening: pkMsg("Provisioning", "开通中"), waiting: pkMsg("Delivering", "下发中"),
      switching: pkMsg("Switching", "切换中"), revoking: pkMsg("Revoking", "吊销中"),
      active: pkMsg("Policy pending or disabled", "策略待确认或已禁用")
    };

    async function call(path, payload) {
      const res = await fetch(path, payload ? {
        method: "POST", headers: {"Content-Type":"application/json","X-CSRF-Token":csrfToken()},
        body: JSON.stringify(payload), cache: "no-store"
      } : {cache: "no-store"});
      if (res.status === 409) throw new Error(pkMsg("Check the pairing code, name and current selection. Refresh before retrying.", "请核对配对码、名称和当前选择，刷新后重试。"));
      if (!res.ok) throw new Error(pkMsg("Request failed. Check access and refresh before retrying.", "请求未完成，请检查权限并刷新状态。"));
      return res.json();
    }
    function options(select, skip) {
      const ready = snapshot.services.filter(s => s.ready && s.id !== skip);
      const previous = select.value || (!skip && (snapshot.default_node || (ready.length === 1 && ready[0].id)));
      select.replaceChildren(new Option(pkMsg("Select service", "选择服务节点"), ""));
      for (const service of snapshot.services) {
        if (service.id === skip) continue;
        const opt = new Option(service.label + (service.ready ? "" : pkMsg(" · unavailable", " · 不可用")), service.id);
        opt.disabled = !service.ready;
        select.add(opt);
        if (previous === service.id && service.ready) opt.selected = true;
      }
    }
    function button(cell, title, action, danger) {
      const b = document.createElement("button");
      b.className = danger ? "sg-btn sg-btn-danger" : "sg-btn";
      b.type = "button";
      b.textContent = title;
      b.onclick = action;
      cell.append(b);
    }
    function clearCode() {
      ticket = null;
      code.replaceChildren();
      form.querySelector("button").disabled = !snapshot;
    }
    function statusCell(row, text, ready) {
      const badge = document.createElement("span");
      badge.textContent = text;
      badge.className = "sg-badge " + (ready ? "sg-good" : "sg-warn");
      row.insertCell().append(badge);
    }
    function emptyRow(table, text) {
      const cell = table.insertRow().insertCell();
      cell.colSpan = 4;
      cell.className = "sg-muted";
      cell.textContent = text;
    }
    function render(data) {
      if (ticket && !data.devices.some(d => d.label === ticket && d.state === "issued")) clearCode();
      if (snapshot && snapshot.revision === data.revision) return;
      snapshot = data;
      options(target);
      form.querySelector("button").disabled = !!ticket || !data.services.some(s => s.ready);
      body.replaceChildren();
      if (nodes) {
        nodes.replaceChildren();
        if (!data.services.length) emptyRow(nodes, pkMsg("No paired nodes yet.", "尚未配对服务节点。"));
        for (const service of data.services) {
          const row = nodes.insertRow();
          const current = service.id === data.default_node;
          const count = data.devices.filter(d => d.target === service.id).length;
          row.insertCell().textContent = service.label + (current ? pkMsg(" · Default"," · 默认") : "");
          statusCell(row, service.ready ? pkMsg("Ready","可用") : pkMsg("Unavailable","不可用"), service.ready);
          row.insertCell().textContent = count;
          const actions = row.insertCell();
          if (!pair) continue;
          if (service.ready && !current) button(actions, pkMsg("Set default","设为默认"),
            () => mutate("default", service.label, service.id, ""));
          if (service.ready && !count) button(actions, pkMsg("Remove","移除"),
            () => mutate("remove", service.label, service.id, ""), true);
        }
      }
      if (!data.devices.length) emptyRow(body, pkMsg("No devices yet.", "尚未添加设备。"));
      for (const d of data.devices) {
        const row = body.insertRow();
        row.insertCell().textContent = d.label;
        row.insertCell().textContent = data.services.find(s => s.id === d.target)?.label || "—";
        statusCell(row, d.ready ? pkMsg("Authorized", "已授权") : labels[d.state] || d.state, d.ready);
        const cell = row.insertCell();
        if (d.state === "active" && data.services.some(s => s.ready && s.id !== d.target)) {
          const select = document.createElement("select");
          select.setAttribute("aria-label", pkMsg("New service", "新服务节点"));
          options(select, d.target);
          cell.append(select);
          button(cell, pkMsg("Switch", "切换"), () => {
            if (select.value) mutate("switch", d.label, d.id, select.value);
            else select.focus();
          });
        }
        if (d.state !== "revoking") button(cell, pkMsg("Revoke", "吊销"), () => mutate("revoke", d.label, d.id, d.target), true);
      }
    }
    async function refresh() {
      if (loading || busy) return;
      loading = true;
      try {
        const scope = app();
        const data = await call(endpoint + (scope ? "?application=" + encodeURIComponent(scope) : ""));
        if (!busy && scope === app()) render(data);
      } catch (e) { notice.textContent = e.message; }
      finally { loading = false; }
    }
    async function mutate(action, label, id, node, pin) {
      if (busy || !snapshot) return;
      busy = true;
      if (apps) apps.disabled = true;
      notice.textContent = "";
      try {
        const staged = await call(endpoint + "/review", {application:app(), action, label, id, target:node, revision:snapshot.revision, code:pin});
        if (staged.requires_passkey_step_up && !staged.step_up_active)
          throw new Error(pkMsg("Verify your passkey first.", "请先完成通行密钥验证。"));
        if (!window.confirm(staged.summary)) return;
        const result = await call("/api/v1/reviews/confirm", {review_token:staged.review_token});
        if (pair && pin) pair.reset();
        if (action === "default") target.value = "";
        if (result.svg) {
          ticket = label;
          expires = result.expires;
          // The server generates this SVG locally from the opaque ticket.
          const image = new DOMParser().parseFromString(result.svg, "image/svg+xml").documentElement;
          code.replaceChildren(image, document.createElement("p"));
          form.querySelector("button").disabled = true;
          countdown();
        } else notice.textContent = pkMsg("Request accepted. Check device status.", "请求已受理，请查看设备状态。");
      } catch (e) { notice.textContent = e.message; }
      finally { busy = false; if (apps) apps.disabled = false; refresh(); }
    }
    function countdown() {
      if (!ticket) return;
      const left = expires - Math.floor(Date.now()/1000);
      if (left <= 0) { clearCode(); notice.textContent = pkMsg("Expired", "二维码已过期"); }
      else code.lastChild.textContent = ticket + " · " + pkMsg("Scan within ", "扫码剩余 ") + left + " s";
    }
    form.addEventListener("submit", e => {
      e.preventDefault();
      if (!ticket) mutate("issue", form.elements.label.value, "", target.value);
    });
    pair?.addEventListener("submit", e => {
      e.preventDefault();
      mutate(e.submitter?.value || "pair", pair.elements.label.value, "", "",
        pair.elements.paircode.value.replace("-", ""));
    });
    apps?.addEventListener("change", () => {
      snapshot = null;
      clearCode();
      target.replaceChildren();
      body.replaceChildren();
      nodes.replaceChildren();
      form.reset();
      pair?.reset();
      notice.textContent = "";
      refresh();
    });
    window.addEventListener("pagehide", clearCode);
    setInterval(countdown, 1000);
    setInterval(refresh, 3000);
    refresh();
  }

})();
