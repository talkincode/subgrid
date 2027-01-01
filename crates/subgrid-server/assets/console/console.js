"use strict";

(() => {
  const themeKey = "subgrid.console.theme";
  const root = document.documentElement;
  const language = "?lang=" + encodeURIComponent(root.lang);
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
      if (authStatus) authStatus.textContent = pkMsg("Signing in…","正在登录…");
      const res = await fetch("/api/v1/auth/login", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          username: String(fd.get("username") || "").trim(),
          password: String(fd.get("password") || ""),
        }),
      });
      if (res.ok) {
        window.location.href = "/console/" + language;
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
          window.location.href = "/console/" + language;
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

  // Keep user-provided names and provider messages out of HTML parsing.
  const healthLabels = {
    online:pkMsg("Online","在线"),degraded:pkMsg("Degraded","降级"),
    offline:pkMsg("Offline","离线"),unknown:pkMsg("Unknown","未知")
  };
  const liveLabels = {...healthLabels,suspended:pkMsg("Suspended","已暂停")};
  function el(tag, text, cls) {
    const item = document.createElement(tag);
    if (text != null) item.textContent = text;
    if (cls) item.className = cls;
    return item;
  }
  function action(title, run, cls = "sg-btn") {
    const item = el("button", title, cls);
    item.type = "button";
    item.onclick = run;
    return item;
  }
  function field(tag, title) {
    const item = el(tag);
    item.setAttribute("aria-label", title);
    if (tag === "input") {
      item.type = "search";
      item.placeholder = title;
    } else item.add(new Option(title, ""));
    return item;
  }
  function cards(table) {
    const headers = [...table.tHead.rows[0].cells].map(th => th.textContent);
    table.classList.add("sg-cards");
    for (const row of table.tBodies[0].rows) {
      for (const cell of row.cells) {
        if (cell.colSpan === 1) cell.dataset.caption = headers[cell.cellIndex];
      }
    }
  }

  if (document.querySelector("#access, [data-create-enrtok-form], #create-group, [data-df-status], [data-group-status]")) {
    for (const table of document.querySelectorAll(".sg-main table.sg-table")) {
      if (!table.closest("[data-enrollment]") && table.tHead) cards(table);
    }
  }
  const createNodeForm = document.querySelector("[data-create-node-form]");
  const nodeStatus = document.querySelector("[data-node-status]");
  const nodeTable = document.querySelector(".sg-nodes-table");

  const deployFormats = [
    ["linux-systemd","Linux · systemd"], ["openwrt","OpenWrt"],
    ["routeros_rsc","MikroTik · RouterOS"], ["json",pkMsg("Other · JSON","其他平台 · JSON")]
  ];
  if (createNodeForm) {
    const form = createNodeForm;
    const name = form.elements.name;
    const platform = field("select", pkMsg("Choose platform","选择部署平台"));
    for (const [value, text] of deployFormats) platform.add(new Option(text,value));
    const intro = el("div",null,"sg-steps");
    const type = form.elements.node_type;
    const caption = el("label",pkMsg("Deployment platform","部署平台"));
    caption.append(platform);
    intro.append(el("strong",pkMsg("1  Choose device","1  选择设备")),type.closest("label"),caption);
    form.prepend(intro,el("strong",pkMsg("2  Network settings","2  网络信息")));
    const exportsField = form.elements.exports;
    const exportHint = el("small",pkMsg("Application nodes cannot export LANs.","应用节点不能共享局域网网段。"),"sg-muted");
    exportsField.after(exportHint);
    function syncType() {
      exportsField.disabled = type.value === "application";
      exportHint.hidden = !exportsField.disabled;
    }
    type.onchange = syncType;
    syncType();
    const rule = pkMsg("Start with a lowercase letter. Use up to 32 lowercase letters, digits, - or _. The name hub is reserved.",
      "以小写字母开头，可用小写字母、数字、连字符和下划线，最多 32 位。hub 为保留名称。");
    name.after(el("small",rule,"sg-muted"));
    name.maxLength = 32;
    name.oninput = () => name.setCustomValidity("");
    if (location.hash === "#provision-node") {
      form.closest("details").open = true;
      type.focus();
    }
    form.addEventListener("submit", async e => {
      e.preventDefault();
      const value = name.value.trim();
      if (!/^[a-z][a-z0-9_-]{0,31}$/.test(value) || value === "hub") {
        name.setCustomValidity(rule);
        name.reportValidity();
        return;
      }
      const submit = form.querySelector("button[type=submit]");
      if (submit.disabled) return;
      submit.disabled = true;
      nodeStatus.textContent = pkMsg("Creating node…","正在创建节点…");
      try {
        const res = await fetch("/api/v1/nodes", {
          method: "POST", headers: {"Content-Type":"application/json","X-CSRF-Token":csrfToken()},
          body: JSON.stringify({name:value, display_name:form.elements.display_name.value.trim(),
            node_type:type.value, exports:exportsField.disabled ? [] : exportsField.value.split(",").map(s=>s.trim()).filter(Boolean)})
        });
        const result = await res.json();
        if (!res.ok) {
          nodeStatus.textContent = pkMsg("Check the name and exported networks. ","请检查名称是否重复以及共享网段是否正确。") + (result.message || result.error || "");
          return;
        }
        history.replaceState(null,"",location.pathname + language + "#deploy/" + encodeURIComponent(result.node.id) + "/" + platform.value);
        location.reload();
      } catch {
        nodeStatus.textContent = pkMsg("Result unknown. Refresh the node list before retrying.","无法确认创建结果，请先刷新节点列表再重试。");
      } finally { submit.disabled = false; }
    });
  }

  if (nodeTable) {
    const table = nodeTable;
    const rows = Array.from(table.querySelectorAll("[data-node-id]"));
    const canRead = table.dataset.diagnostics === "true";
    const count = document.querySelector("[data-count]");
    const wrap = table.parentElement;
    const search = field("input",pkMsg("Name, IP or ID","搜索名称、地址或 ID"));
    const kind = field("select",pkMsg("All types","全部类型"));
    const state = field("select",pkMsg("All states","全部状态"));
    const sort = field("select",pkMsg("Peer order","按节点编号"));
    const toolbar = el("div",null,"sg-tools");
    count.setAttribute("aria-live","polite");
    const empty = el("p",pkMsg("No matches. Clear the filters to see all nodes.","没有匹配的节点，可清除筛选查看全部。"),"sg-muted");
    const health = el("span",null,"sg-muted");
    const snapshots = new Map();
    const labels = healthLabels;
    sort.add(new Option(pkMsg("Name","按名称"),"name"));
    if (canRead) {
      sort.add(new Option(pkMsg("Last seen","最近通信"),"recent"));
      for (const [value,text] of Object.entries(labels)) state.add(new Option(text,value));
    }
    state.add(new Option(pkMsg("Suspended","已暂停"),"suspended"));
    state.add(new Option(pkMsg("Enabled","未暂停"),"enabled"));
    function filter() {
      const q = search.value.trim().toLowerCase();
      let visible = 0;
      for (const row of rows) {
        const d = row.dataset;
        const suspended = d.state === "suspended";
        row.hidden = !d.search.includes(q) || (kind.value && d.kind !== kind.value)
          || (state.value && state.value !== (suspended ? "suspended" : "enabled")
            && (suspended || state.value !== d.live));
        if (!row.hidden) visible++;
      }
      count.textContent = visible + " / " + rows.length;
      empty.hidden = !!visible;
      const url = new URL(location.href);
      for (const [key,input] of Object.entries(fields)) {
        if (input.value) url.searchParams.set(key,input.value);
        else url.searchParams.delete(key);
      }
      history.replaceState(null,"",url);
    }
    function order() {
      const seen = r => snapshots.get(r.dataset.nodeId)?.node.last_seen_at || 0;
      const ordered = rows.slice().sort((a,b) => {
        if (sort.value === "name") return a.cells[1].textContent.localeCompare(b.cells[1].textContent);
        if (sort.value === "recent") return seen(b) - seen(a);
        return Number(a.cells[0].textContent) - Number(b.cells[0].textContent);
      });
      for (const row of ordered) table.tBodies[0].append(row);
      filter();
    }
    const dialog = el("dialog",null,"sg-detail");
    dialog.setAttribute("aria-labelledby","sg-node-heading");
    document.body.append(dialog);
    let timer;
    let current;
    const live = el("div",null,"sg-live");
    const liveMessage = el("p",null,"sg-muted");
    const feedback = document.querySelector("[data-bundle-status]");
    function stamp(seconds) {
      return seconds ? new Date(seconds*1000).toLocaleString(root.lang) : "—";
    }
    function showLive() {
      if (!current || !canRead) return;
      if (current.dataset.state === "suspended") {
        live.replaceChildren(el("strong",pkMsg("Suspended","已暂停")));
        return;
      }
      const item = snapshots.get(current.dataset.nodeId);
      const snap = item?.latest_snapshot;
      live.replaceChildren(el("strong",(current.dataset.wizard ? "4  " : "") + pkMsg("Check connection","验证连接")));
      if (!snap) live.append(el("p",pkMsg("No telemetry yet. Check deployment and refresh.","暂无采样，请检查部署情况后刷新。")));
      else {
        live.append(el("p",labels[item.liveness_state] + " · " + pkMsg("Sampled ","采样时间 ") + stamp(snap.captured_at)),
          el("p",pkMsg("Last seen ","最近通信 ") + stamp(item.node.last_seen_at)),
          el("p","↑ " + snap.tx_bytes.toLocaleString() + " B   ↓ " + snap.rx_bytes.toLocaleString() + " B"));
        if (item.liveness_state !== "online") live.append(el("p",snap.suggested_action));
      }
      const link = el("a",pkMsg("Link diagnostics ↗","链路诊断 ↗"));
      link.href = "/console/diagnostics" + language;
      live.append(action(pkMsg("Refresh","刷新"),refreshHealth),link);
    }
    let checking = false;
    async function refreshHealth() {
      if (!canRead || checking || !rows.length) return;
      checking = true;
      try {
        const row = current;
        const single = row && snapshots.size > 0;
        const url = single ? "/api/v1/diagnostics/nodes/" + encodeURIComponent(row.dataset.nodeId) + "?history_limit=1&probe_limit=1"
          : "/api/v1/diagnostics/overview";
        const res = await fetch(url,{cache:"no-store"});
        if (!res.ok) throw new Error();
        const data = await res.json();
        if (single) {
          snapshots.set(data.node.id,{...data,liveness_state:data.latest_snapshot?.liveness_state || "unknown"});
        } else {
          snapshots.clear();
          for (const item of data.nodes) snapshots.set(item.node.id,item);
        }
        for (const row of rows) {
          const d = row.dataset;
          d.live = snapshots.get(d.nodeId)?.liveness_state || "unknown";
          if (d.state === "suspended") continue;
          const badge = row.cells[6].querySelector(".sg-badge");
          badge.textContent = labels[d.live];
          badge.className = "sg-badge " + (d.live === "online" ? "sg-good" : d.live === "offline" ? "sg-bad" : "sg-warn");
        }
        health.textContent = liveMessage.textContent = "";
        if (sort.value === "recent") order(); else filter();
        showLive();
      } catch {
        health.textContent = pkMsg("Refresh failed. Data may be stale.","状态刷新失败，显示的可能是旧数据。");
        liveMessage.textContent = health.textContent;
      } finally { checking = false; }
    }
    function details(row, platform) {
      current = row;
      const d = row.dataset;
      const actions = row.querySelector(".sg-actions");
      const deploying = platform !== undefined;
      d.wizard = deploying ? "yes" : "";
      const heading = el("h2", (deploying ? pkMsg("Created · ","已创建 · ") : "") + row.cells[1].querySelector("strong").textContent);
      heading.id = "sg-node-heading";
      const head = el("div",null,"sg-panel-head");
      head.append(heading,action(pkMsg("Close","关闭"),()=>dialog.close()));
      const facts = el("dl",null,"sg-facts");
      facts.append(el("dt","ID"),el("dd",d.nodeId),
        el("dt",pkMsg("Config / key version","配置 / 密钥版本")),el("dd",d.config+" / "+d.key));
      for (const i of [1,2,3,4,5]) {
        facts.append(el("dt",row.cells[i].dataset.caption),el("dd",row.cells[i].innerText || row.cells[i].textContent));
      }
      const info = el("details",null,"sg-disclosure");
      info.open = !deploying;
      facts.classList.add("sg-disclosure-body");
      info.append(el("summary",row.cells[3].textContent + " · " + row.cells[2].textContent),facts);
      dialog.replaceChildren(head,info);
      const bundles = actions.querySelector(".sg-bundle-group");
      if (bundles) {
        dialog.append(el("strong",(deploying ? "3  " : "") + pkMsg("Deploy configuration","部署配置")),
          el("p",pkMsg("Download once, install on the node, then review any pending Hub changes.",
          "配置包仅可下载一次。请在目标设备上安装，再检查 Hub 是否需要应用变更。"),"sg-muted"));
        for (const btn of bundles.querySelectorAll("button")) {
          const format = btn.dataset.bundleFormat;
          btn.classList.toggle("sg-btn-primary",format === platform);
          btn.textContent = deployFormats.find(([value])=>value===format)?.[1] || format;
        }
        dialog.append(bundles);
      }
      const hub = el("a",pkMsg("Review Hub configuration ↗","检查 Hub 配置 ↗"));
      hub.href = "/console/hub" + language;
      dialog.append(hub);
      const security = document.querySelector("[data-link-security]");
      const target = security?.querySelector("[data-link-target]");
      if (target && Array.from(target.options).some(opt=>opt.value===d.nodeId)) {
        dialog.append(action(pkMsg("Manage access and keys","管理访问与密钥"),()=>{
          dialog.close();
          security.open = true;
          target.value = d.nodeId;
          target.dispatchEvent(new Event("change"));
          target.focus();
        }));
      }
      feedback.textContent = "";
      actions.hidden = false;
      dialog.append(live,liveMessage,feedback,actions);
      showLive();
      dialog.onclose = () => {
        clearInterval(timer);
        if (bundles) actions.prepend(bundles);
        actions.hidden = true; row.cells[7].append(actions);
        wrap.after(feedback);
        current = null;
      };
      dialog.showModal();
      if (canRead && platform !== undefined) {
        let ticks = 0;
        timer = setInterval(()=>{
          if (++ticks > 12 || d.live === "online") clearInterval(timer);
          else if (!document.hidden) refreshHealth();
        },5000);
      }
    }
    cards(table);
    const kinds = new Set();
    for (const row of rows) {
      const d = row.dataset;
      d.search = [d.nodeId,row.cells[0].textContent,row.cells[1].textContent,row.cells[3].textContent].join(" ").toLowerCase();
      d.live = "unknown";
      if (!kinds.has(d.kind)) {
        kinds.add(d.kind);
        kind.add(new Option(row.cells[2].textContent,d.kind));
      }
      row.querySelector(".sg-actions").hidden = true;
      row.cells[7].append(action(pkMsg("Details","详情"),()=>details(row)));
    }
    const fields = {q:search,kind,state,sort};
    const params = new URLSearchParams(location.search);
    for (const [key,input] of Object.entries(fields)) {
      input.value = params.get(key) || "";
      input.oninput = input === sort ? order : filter;
    }
    toolbar.append(search,kind,state,sort,action(pkMsg("Clear","清除筛选"),()=>{
      for (const input of Object.values(fields)) input.value = "";
      order();
    }));
    if (canRead) toolbar.append(action(pkMsg("Refresh","刷新"),refreshHealth),health);
    if (rows.length) {
      wrap.before(toolbar,empty);
      order();
      refreshHealth();
    }
    const [,id,preferred] = location.hash.split("/");
    if (location.hash.startsWith("#deploy/") || location.hash.startsWith("#inspect/")) {
      const row = rows.find(r=>encodeURIComponent(r.dataset.nodeId) === id);
      history.replaceState(null,"",location.pathname+location.search);
      if (row) details(row,preferred);
    }
  }
  for (const btn of document.querySelectorAll("[data-toggle-node], [data-delete-node]")) {
    btn.addEventListener("click", async () => {
      const remove = btn.hasAttribute("data-delete-node");
      const id = btn.dataset.deleteNode || btn.dataset.toggleNode;
      const enabled = btn.dataset.nextEnabled === "true";
      if (remove && !window.confirm(pkMsg("Delete this node and quarantine its overlay IP?", "确认删除此节点并暂时隔离其虚拟地址？"))) return;
      const controls = btn.parentElement.querySelectorAll("button");
      controls.forEach(b=>b.disabled = true);
      try {
        const res = await fetch("/api/v1/nodes/" + encodeURIComponent(id), {
          method: remove ? "DELETE" : "PATCH",
          headers: {"Content-Type":"application/json","X-CSRF-Token":csrfToken()},
          body: remove ? undefined : JSON.stringify({enabled})
        });
        if (res.ok) window.location.reload();
        else bundleStatus.textContent = pkMsg("Check permissions and node dependencies.","操作失败，请检查权限和节点依赖。");
      } catch {
        bundleStatus.textContent = pkMsg("Check node state before retrying.","连接中断，请先刷新并核对节点状态。");
      } finally { controls.forEach(b=>b.disabled = false); }
    });
  }

  const bundleStatus = document.querySelector("[data-bundle-status]");
  document.querySelectorAll("[data-issue-bundle]").forEach((btn) => {
    btn.addEventListener("click", async () => {
      const id = btn.getAttribute("data-issue-bundle");
      const format = btn.getAttribute("data-bundle-format") || "json";
      if (btn.disabled) return;
      btn.disabled = true;
      bundleStatus.textContent = pkMsg("Preparing download…","正在准备下载…");
      try {
        const res = await fetch("/api/v1/nodes/" + encodeURIComponent(id) + "/bundles", {
          method: "POST",
          headers: {"Content-Type":"application/json", "X-CSRF-Token":csrfToken()},
          body: JSON.stringify({ format }),
        });
        const data = await res.json();
        if (!res.ok || !data.download_url) throw new Error();
        bundleStatus.textContent = pkMsg("One-time download requested. Check your downloads.","已请求一次性下载，请检查浏览器下载记录。");
        window.location.href = data.download_url;
      } catch {
        bundleStatus.textContent = pkMsg("Download failed. Check node status and permissions.","下载失败，请检查节点状态和操作权限。");
      } finally { btn.disabled = false; }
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
        groupStatus.textContent = err.error || pkMsg("Failed to create LAN group","创建失败，请检查成员节点和组名。");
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

  const nodeLink = id => "/console/nodes" + language + "#inspect/" + encodeURIComponent(id);
  const hubLink = "/console/hub" + language;
  function jump(label, href, cls) {
    const a = el("a",label,cls);
    a.href = href;
    return a;
  }
  for (const svg of document.querySelectorAll("svg.sg-topology")) {
    svg.setAttribute("role","group");
    const tools = el("div",null,"sg-tools");
    const select = field("select",pkMsg("Inspect a node…","选择节点查看详情…"));
    for (const g of svg.querySelectorAll("[data-node],.sg-topo-hub")) {
      const id = g.dataset.node;
      const url = id ? nodeLink(id) : hubLink;
      g.setAttribute("role","link");
      g.setAttribute("tabindex","0");
      g.setAttribute("aria-label",g.querySelector("title").textContent);
      g.onclick = () => location.assign(url);
      g.onkeydown = e => { if (e.key === "Enter") location.assign(url); };
      if (id) select.add(new Option(g.querySelector(".sg-topo-node-label").textContent + " · " +
        liveLabels[g.dataset.liveness],id));
    }
    select.onchange = () => { if (select.value) location.assign(nodeLink(select.value)); };
    if (select.length > 1) tools.append(select);
    tools.append(jump(pkMsg("Hub management","Hub 管理"),hubLink,"sg-btn"));
    const frame = el("div",null,"sg-map");
    const zoom = action(pkMsg("Enlarge","放大"),()=>{
      const large = frame.classList.toggle("sg-zoom");
      zoom.setAttribute("aria-pressed",String(large));
      zoom.textContent = large ? pkMsg("Fit","适配") : pkMsg("Enlarge","放大");
      frame.scrollLeft = (frame.scrollWidth-frame.clientWidth)/2;
    },"sg-btn sg-map-zoom");
    zoom.setAttribute("aria-pressed","false");
    tools.append(zoom);
    svg.before(tools,frame);
    frame.append(svg);
  }

  const desk = document.querySelector("[data-workbench]");
  const diff = document.querySelector('[data-diff-preview="true"]');
  const localTime = sec => new Date(sec*1000).toLocaleString(root.lang);
  for (const t of document.querySelectorAll("time[data-unix]")) t.textContent = localTime(t.dataset.unix);
  if (desk) {
    const {nodes,interval,pending} = JSON.parse(desk.dataset.workbench);
    const head = el("div",null,"sg-panel-head");
    head.append(el("h2",pkMsg("Network health","网络状态")),
      jump(pkMsg("Alert settings","告警设置"),"/console/diagnostics"+language+"&tab=alerts"));
    desk.append(head);
    if (pending) desk.append(jump(pkMsg("Device requests awaiting approval · ","待审批设备 · ")+pending+" →",
      "/console/onboarding"+language,"sg-notice"));
    if (!nodes) desk.append(el("p",pkMsg("Telemetry unavailable","采样不可用"),"sg-bad-text"));
    else {
      const counts = el("div",null,"sg-counts");
      const issues = [];
      let latest = 0;
      for (const [state,label] of Object.entries(liveLabels)) {
        const list = nodes.filter(n=>n.state===state);
        const a = jump(label,"/console/nodes"+language+"&state="+state);
        a.dataset.health = state;
        a.append(el("strong",list.length));
        counts.append(a);
        if (state !== "suspended") {
          for (const node of list) {
            latest = Math.max(latest,node.at || 0);
            if (state !== "online") issues.push(node);
          }
        }
      }
      desk.append(counts);
      if (nodes.some(n=>n.state!=="suspended")) {
        const stale = !latest || Date.now()/1000-latest>Math.max(90,3*interval);
        const label = stale ? pkMsg("Missing or stale telemetry. Check diagnostics","采样缺失或已过期，请检查链路诊断")
          : pkMsg("Last sample","最近采样");
        desk.append(jump(label+(latest?" · "+localTime(latest):""),"/console/diagnostics"+language,
          stale?"sg-notice":"sg-muted"));
      }
      if (issues.length) {
        const list = el("div",null,"sg-issues");
        const more = el("details");
        more.append(el("summary",pkMsg("More alerts","更多告警")+" · "+(issues.length-3)));
        issues.forEach((n,i)=>{
          const link = jump(n.name,nodeLink(n.id));
          link.append(el("span",liveLabels[n.state]+" · "+(n.at?localTime(n.at):pkMsg("No sample","暂无采样"))+" →"));
          (i<3?list:more).append(link);
        });
        if (issues.length>3) list.append(more);
        desk.append(list);
      }
    }
  }

  function impact(view,expanded) {
    const box = el("div",null,"sg-impact");
    const kinds = {remove:pkMsg("Remove","移除"),add:pkMsg("Add","新增"),update:pkMsg("Update","更新")};
    const title = view.initial ? pkMsg("First deployment","首次部署") : view.different ?
      pkMsg("Pending changes","待应用变更") : pkMsg("Matches disk","与磁盘配置一致");
    box.append(el("strong",title+" · rev "+view.revision+pkMsg(" · Peers "," · 对等体 ")+view.before+" → "+view.after));
    if (view.settings_changed) box.append(el("div",pkMsg("Hub settings changed","Hub 设置有变化")));
    if (view.groups_changed) box.append(el("div",pkMsg("LAN membership changed","局域网组有变化")));
    for (const [kind,label] of Object.entries(kinds)) {
      const group = view.changes.filter(c=>c.kind===kind);
      if (!group.length) continue;
      const details = el("details");
      details.open = expanded || kind==="remove";
      details.append(el("summary",label+" · "+group.length));
      for (const c of group) details.append(el("div","#"+c.id+"  "+c.name));
      box.append(details);
      if (kind==="remove") box.append(el("p",pkMsg(
        "Removed peers will lose access. Check for unmanaged links before proceeding.",
        "移除后这些对等体将断开，请先核对是否包含未受管链路。"),"sg-bad-text"));
    }
    return box;
  }

  if (desk || diff) {
    fetch("/api/v1/hub/reload/status?compact=true",{cache:"no-store"}).then(async res=>{
      const {preview,last_status} = await res.json();
      if (!res.ok || !preview) throw new Error();
      if (diff && !diff.hidden) diff.replaceChildren(impact(preview,false));
      if (desk && preview.different) {
        const removed = preview.changes.filter(c=>c.kind==="remove").length;
        desk.append(jump(pkMsg("Pending Hub changes · Peers ","待应用 · 对等体 ")+preview.before+" → "+preview.after+
          (removed?pkMsg(" · Removals "," · 将移除 ")+removed:"")+" ↗",hubLink,"sg-notice"));
      }
      if (desk && last_status && last_status !== "applied") desk.append(jump(last_status==="rolled_back" ?
        pkMsg("Last restart rolled back","上次重启已回滚"):pkMsg("Last deployment failed. Check history","上次部署失败，请核查记录"),
        hubLink+"#history","sg-notice"));
    }).catch(()=> (desk||diff).append(el("p",pkMsg("Hub comparison unavailable","无法比较 Hub 配置"),"sg-bad-text")));
  }

  const hubReloadBtn = document.querySelector("[data-hub-reload-btn]");
  const hubReloadStatus = document.querySelector("[data-hub-reload-status]");
  function showReview(staged) {
    const modal = el("dialog",null,"sg-detail sg-review");
    modal.setAttribute("aria-labelledby","sg-review-title");
    const title = el("h2",pkMsg("Review changes","审查配置变更"));
    title.id = "sg-review-title";
    const head = el("div",null,"sg-panel-head");
    head.append(title,action(pkMsg("Cancel","取消"),()=>modal.close()));
    modal.append(head,impact(staged.preview,true),el("p",pkMsg(
      "Restarting interrupts forwarding briefly. The server validates first, then checks live status and attempts recovery if verification fails.",
      "重启会短暂中断转发。服务端先校验配置，重启后验证运行状态，验证失败时尝试回滚。")));
    if (staged.requires_passkey_step_up && !staged.step_up_active) {
      modal.append(el("p",pkMsg("Verify your passkey and review again.","请完成通行密钥验证后重新审查。"),"sg-notice"));
    } else {
      const apply = action(pkMsg("Apply and restart Hub","应用并重启 Hub"),()=>modal.close("apply"),"sg-btn sg-btn-primary");
      if (staged.preview.changes.some(c=>c.kind==="remove")) {
        const label = el("label",null,"sg-notice");
        const ack = el("input");
        ack.type = "checkbox";
        apply.disabled = true;
        ack.onchange = () => { apply.disabled = !ack.checked; };
        label.append(ack,pkMsg("I verified all removals","我已核对全部移除项"));
        modal.append(label);
      }
      modal.append(apply);
    }
    document.body.append(modal);
    return new Promise(resolve=>{
      modal.onclose = () => { modal.remove(); resolve(modal.returnValue==="apply"); };
      modal.showModal();
    });
  }
  if (hubReloadBtn) hubReloadBtn.onclick = async () => {
    const headers = { "X-CSRF-Token": csrfToken(), "Content-Type": "application/json" };
    hubReloadBtn.disabled = true;
    hubReloadStatus.textContent = pkMsg("Comparing configurations…","正在比较配置…");
    let submitted = false;
    try {
      const review = await fetch("/api/v1/hub/reload/review",{method:"POST",headers});
      const staged = await review.json();
      if (!review.ok || !staged.preview || !staged.review_token) throw new Error();
      hubReloadStatus.replaceChildren();
      if (!await showReview(staged)) return;
      submitted = true;
      hubReloadStatus.textContent = pkMsg("Waiting for validation, restart and live verification…","正在等待配置校验、重启和运行状态验证…");
      const res = await fetch("/api/v1/reviews/confirm",{
        method:"POST",headers,body:JSON.stringify({review_token:staged.review_token})
      });
      const data = await res.json();
      if (!res.ok || !data.reload) throw data;
      hubReloadStatus.replaceChildren(el("strong",pkMsg("Verified","已验证生效")+" · rev "+data.reload.revision+
        pkMsg(" · Peers "," · 对等体 ")+data.reload.peer_count,"sg-good-text"));
    } catch (err) {
      const reasons = {
        stale_review:pkMsg("Configuration changed. Review again.","配置已变化，请重新审查。"),
        check_failed:pkMsg("Validation failed. Live configuration unchanged.","校验未通过，运行配置未替换。"),
        reload_rolled_back:err.error?.endsWith("rollback_ok=true") ?
          pkMsg("Verification failed. Previous configuration restored.","验证失败，已恢复原配置。"):
          pkMsg("Recovery failed. Check the Hub manually now.","回滚失败，请立即人工检查 Hub。")
      };
      hubReloadStatus.replaceChildren(el("strong",reasons[err.code] || (submitted ?
        pkMsg("Result unconfirmed. Check history before retrying.","结果未确认，重试前请先核查记录。"):
        pkMsg("Cannot start review. Check configuration and permissions.","无法发起审查，请检查配置与权限。")),"sg-bad-text"));
    } finally {
      if (submitted) {
        document.querySelector("[data-diff-preview]").hidden = true;
        if (hubReloadStatus.querySelector(".sg-good-text")) {
          document.querySelector(".sg-facts-hub").hidden = true;
        }
        hubReloadStatus.append(" ",jump(pkMsg("Refresh and check history","刷新并核查记录"),hubLink+"#history"));
        // A fragment-only navigation would leave the previous revision visible.
        hubReloadStatus.lastChild.onclick = e => {
          e.preventDefault();
          history.replaceState(null,"",hubLink+"#history");
          location.reload();
        };
      }
      hubReloadBtn.disabled = false;
    }
  };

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
        dfStatus.textContent = err.error || pkMsg("Failed to approve request","设备审批失败，请确认申请是否仍然有效。");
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
        dfStatus.textContent = err.error || pkMsg("Failed to deny request","拒绝失败，请刷新后重试。");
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
          enrTokStatus.textContent = pkMsg("One-time token (copy now, shown once): ","令牌只显示一次，请立即复制并妥善保管。 ") + data.token;
        }
      } else if (enrTokStatus) {
        enrTokStatus.textContent = data.error || pkMsg("Failed to issue token","签发令牌失败，请核对有效期和使用次数。");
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
      if (diagStatus) diagStatus.textContent = pkMsg("Polling Hub UDS...","正在读取 Hub 状态…");
      const res = await fetch("/api/v1/diagnostics/poll", {
        method: "POST",
        headers: { "X-CSRF-Token": csrfToken() },
      });
      const data = await res.json().catch(() => ({}));
      if (res.ok) {
        window.location.reload();
      } else if (diagStatus) {
        diagStatus.textContent = data.error || pkMsg("UDS poll failed","无法读取 Hub 状态，请检查本地控制接口。");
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
    const aliasForm = enrollment.querySelector("[data-gateway-alias]");
    const limits = enrollment.querySelector("[data-gateway-bandwidth]");
    const editor = enrollment.querySelector("[data-bandwidth-editor]");
    const rateError = enrollment.querySelector("[data-bandwidth-unavailable]");
    const binding = enrollment.querySelector("[data-private-binding]");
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

    const devices = enrollment.querySelector("[data-devices]");
    const services = enrollment.querySelector("[data-services]");
    const issue = form.closest("details");
    if (!services) issue.open = true;
    const overview = el("p",null,"sg-muted");
    const refreshError = el("p",null,"sg-status");
    refreshError.setAttribute("role","alert");
    notice.before(refreshError);
    const tabs = el("div",null,"sg-actions sg-app-tabs");
    const issueHint = el("p",null,"sg-muted");
    const search = field("input",pkMsg("Find device","搜索设备"));
    const byService = field("select",pkMsg("All services","全部服务节点"));
    const byState = field("select",pkMsg("All states","全部授权状态"));
    const tools = el("div",null,"sg-tools");
    const noMatch = el("p",pkMsg("No matching devices.","没有匹配的设备。"),"sg-muted");
    noMatch.hidden = true;
    tools.append(search,byService,byState);
    devices.prepend(issueHint);
    body.closest(".sg-table-wrap").before(tools,noMatch);
    function filterDevices() {
      let hits = 0;
      for (const row of body.rows) {
        if (!row.dataset.device) continue;
        row.hidden = !row.cells[0].textContent.toLowerCase().includes(search.value.trim().toLowerCase())
          || (byService.value && row.dataset.service !== byService.value)
          || (byState.value && row.dataset.state !== byState.value);
        if (!row.hidden) hits++;
      }
      noMatch.hidden = hits > 0 || !snapshot?.devices.length;
    }
    for (const input of [search,byService,byState]) input.oninput = filterDevices;
    function showServices(show) {
      if (!services) return;
      devices.hidden = show;
      services.hidden = !show;
      for (const b of tabs.children) {
        b.setAttribute("aria-pressed",String(b === tabs.children[Number(show)]));
      }
    }
    if (apps) {
      if (apps.options.length === 1) {
        apps.hidden = true;
        apps.after(el("strong",app()));
      }
      services.querySelector("h3").hidden = true;
      tabs.append(action(pkMsg("Client devices","客户端设备"),()=>showServices(false)),
        action(pkMsg("Service nodes","服务节点"),()=>showServices(true)));
    }
    notice.before(overview,tabs);
    enrollment.insertBefore(notice,services || devices);
    function openTask() {
      showServices(location.hash === "#pair");
      if (pair && location.hash === "#pair") pair.closest("details").open = true;
      if (location.hash === "#issue") issue.open = true;
    }
    openTask();
    window.addEventListener("hashchange",openTask);
    const rule = pkMsg("Use 1–32 lowercase letters, digits or hyphens.","限 1–32 位小写字母、数字或连字符。");
    for (const input of enrollment.querySelectorAll('input[name="label"]')) {
      input.title = rule;
      input.after(el("small",rule,"sg-muted"));
      input.oninput = () => input.setCustomValidity(input.validity.patternMismatch ? rule : "");
    }
    function choices(menu, items) {
      const value = menu.value;
      menu.options.length = 1;
      for (const [id,label] of items) menu.add(new Option(label,id,false,value === id));
    }
    async function call(path, payload) {
      const res = await fetch(path, payload ? {
        method: "POST", headers: {"Content-Type":"application/json","X-CSRF-Token":csrfToken()},
        body: JSON.stringify(payload), cache: "no-store"
      } : {cache: "no-store"});
      if (res.status === 409) throw new Error(pkMsg("Check the pairing code, name and current selection. Refresh before retrying.", "请核对配对码、名称和当前选择，刷新后重试。"));
      if (res.status === 401) throw new Error(pkMsg("Sign in again to continue.","会话已过期，请重新登录。"));
      if (res.status === 503) {
        const detail = await res.json().catch(() => null);
        if (detail?.code === "bandwidth_unavailable") {
          throw new Error(pkMsg(
            "Could not verify bandwidth limits. Check the gateway before retrying.",
            "无法核实限速状态，请先检查网关再重试。",
          ));
        }
        throw new Error(pkMsg("Service unavailable. Check the provider connection.","服务不可达，请检查应用服务连接。"));
      }
      if (!res.ok) throw new Error(pkMsg("Request failed. Check access and refresh before retrying.", "请求未完成，请检查权限并刷新状态。"));
      return res.json();
    }
    function serviceName(service) {
      if (!service) return "—";
      const number = "一二三四五六七八九十"[service.lab - 1] || service.lab;
      const lab = service.lab && pkMsg("Lab " + service.lab, number + "号实验室");
      return [lab, service.alias, service.label].filter(Boolean).join(" · ");
    }
    let editing;
    function closeAlias() {
      editing = null;
      if (aliasForm) aliasForm.hidden = true;
    }
    function editAlias(service) {
      if (busy) return;
      editing = service;
      aliasForm.hidden = false;
      aliasForm.querySelector("[data-alias-subject]").textContent = serviceName(service);
      const input = aliasForm.elements.alias;
      input.value = service.alias;
      input.focus();
      input.select();
      validateAlias();
    }
    function validateAlias() {
      const input = aliasForm.elements.alias;
      const value = input.value.trim();
      const invalid = [...value].length > 48 || /\p{C}|^\p{M}| {2}|[^\S ]/u.test(value);
      const duplicate = value && snapshot.services.some(s => s.label.toLowerCase() === value.toLowerCase() ||
        (s.id !== editing.id && s.alias?.toLowerCase() === value.toLowerCase()));
      const reserved = /^(?:lab ?[0-9]+|[0-9一二三四五六七八九十百零〇两]+号实验室)$/i.test(value);
      input.setCustomValidity(invalid
        ? pkMsg("Use up to 48 printable characters separated by single spaces.", "请使用最多 48 个可显示字符，词间只留一个普通空格。")
        : reserved ? pkMsg("Lab numbers are reserved for the app.", "实验室编号由应用服务分配，请使用其他名称。")
        : duplicate ? pkMsg("This name is already in use by a service.", "此名称已被服务节点使用。")
        : "");
      aliasForm.querySelector("[type=submit]").disabled = value === editing.alias;
    }
    if (aliasForm) {
      aliasForm.querySelector("[data-alias-cancel]").onclick = closeAlias;
      aliasForm.oninput = validateAlias;
      aliasForm.onsubmit = event => {
        event.preventDefault();
        if (!editing || busy || !aliasForm.reportValidity()) return;
        const value = aliasForm.elements.alias.value.trim();
        if (value !== editing.alias) mutate("alias", editing.label, editing.id, "", undefined, value);
      };
    }
    let bandwidthBase, bandwidthId;
    function closeBandwidth() {
      bandwidthId = bandwidthBase = null;
      if (limits) limits.hidden = true;
    }
    if (limits) limits.querySelector("[data-bandwidth-cancel]").onclick = closeBandwidth;
    function openBandwidth(id) {
      if (busy || !snapshot) return;
      if (bandwidthId !== id) bandwidthBase = null;
      bandwidthId = id;
      renderBandwidth(snapshot);
      if (editor && !editor.hidden) editor.elements.download_mbps.focus();
      else limits.querySelector("[data-bandwidth-cancel]").focus();
    }
    function renderBandwidth(data) {
      if (!limits) return;
      rateError.hidden = !data.bandwidth_unavailable;
      if (!bandwidthId) return;
      const item = data.services.find(s => s.id === bandwidthId);
      if (!item || (!item.bandwidth && !data.bandwidth_unavailable)) {
        closeBandwidth();
        return;
      }
      limits.hidden = false;
      limits.querySelector("[data-bandwidth-subject]").textContent = serviceName(item);
      const rate = item.bandwidth;
      const stale = !!refreshError.textContent;
      const badge = limits.querySelector("[data-bandwidth-state]");
      const summary = limits.querySelector("[data-bandwidth-summary]");
      const unavailable = stale || data.bandwidth_unavailable || !rate;
      badge.className = "sg-badge " + (!unavailable && rate.applied ? "sg-good" : "sg-warn");
      if (editor) editor.hidden = unavailable;
      if (unavailable) {
        badge.textContent = pkMsg("Unavailable", "不可用");
        summary.textContent = pkMsg("Checking limits again…", "正在重新获取限速设置…");
        return;
      }
      badge.textContent = rate.applied ? pkMsg("Applied", "已生效") : pkMsg("Not applied", "未生效");
      const format = (kbps) => kbps ? (kbps / 1000) + " Mbps" : pkMsg("Unlimited", "不限速");
      summary.textContent = "↓ " + format(rate.download_kbps) + " · ↑ " + format(rate.upload_kbps);
      if (!editor) return;
      const { download_mbps: down, upload_mbps: up } = editor.elements;
      const review = limits.querySelector("[data-bandwidth-review]");
      const clear = limits.querySelector("[data-bandwidth-clear]");
      const reset = limits.querySelector("[data-bandwidth-reset]");
      const warning = limits.querySelector("#rate-warning");
      // Gateway identity and shaping revision can change independently of device activity.
      const key = JSON.stringify([item.id, item.label, item.lab, item.alias, rate.revision]);
      function load() {
        bandwidthBase = key;
        down.value = down.defaultValue = String(rate.download_kbps / 1000);
        up.value = up.defaultValue = String(rate.upload_kbps / 1000);
      }
      if (bandwidthBase !== key && (!bandwidthBase ||
        (down.value === down.defaultValue && up.value === up.defaultValue))) load();
      function parse(input) {
        const value = input.value.trim();
        const kbps = Math.round(Number(value) * 1000);
        const valid = /^(?:[0-9]+(?:\.[0-9]{1,3})?|\.[0-9]{1,3})$/.test(value) &&
          (kbps === 0 || (kbps >= 64 && kbps <= 1000000));
        input.setAttribute("aria-invalid", String(!valid));
        return valid ? kbps : null;
      }
      function update() {
        const download = parse(down);
        const upload = parse(up);
        const changed = bandwidthBase !== key;
        const invalid = download === null || upload === null;
        reset.hidden = !changed;
        reset.disabled = busy || stale;
        clear.hidden = changed;
        clear.disabled = busy || stale || (download === 0 && upload === 0);
        warning.textContent = changed
          ? pkMsg("Settings changed. Load the latest values before editing.", "设置已变更，请载入最新设置后再编辑。")
          : invalid ? pkMsg("Enter a valid limit for each direction.", "请为两个方向填写有效的限速值。") : "";
        review.disabled = changed || invalid || stale || busy ||
          (rate.applied && download === rate.download_kbps && upload === rate.upload_kbps);
        return { download_kbps: download, upload_kbps: upload, revision: rate.revision };
      }
      editor.oninput = update;
      reset.onclick = () => { load(); update(); };
      clear.onclick = () => { up.value = down.value = "0"; update(); };
      editor.onsubmit = async (event) => {
        event.preventDefault();
        const bandwidth = update();
        if (review.disabled || editor.hidden || limits.hidden) return;
        down.disabled = up.disabled = review.disabled = clear.disabled = true;
        try {
          await mutate("bandwidth", item.label, item.id, "", undefined, undefined, bandwidth);
        } finally {
          down.disabled = up.disabled = false;
          if (bandwidthBase) update();
        }
      };
      update();
    }
    function options(select, skip) {
      const ready = snapshot.services.filter(s => s.ready && s.id !== skip);
      const previous = select.value || (!skip && (snapshot.default_node || (ready.length === 1 && ready[0].id)));
      select.replaceChildren(new Option(pkMsg("Select service", "选择服务节点"), ""));
      for (const service of snapshot.services) {
        if (service.id === skip) continue;
        const opt = new Option(serviceName(service) + (service.ready ? "" : pkMsg(" · unavailable", " · 不可用")), service.id);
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
      // Limits and their applied state may change while the provider revision is stable.
      renderBandwidth(data);
      if (snapshot && snapshot.revision === data.revision &&
          snapshot.services.every((s, i) => !!s.bandwidth === !!data.services[i]?.bandwidth)) {
        snapshot = data;
        return;
      }
      const pending = new Map();
      for (const row of body.rows) {
        const value = row.querySelector("select")?.value;
        if (value) pending.set(row.dataset.device,{value,from:row.dataset.service});
      }
      const first = !snapshot;
      snapshot = data;
      const available = data.services.filter(service=>service.ready).length;
      overview.textContent = pkMsg("Available services ","可用服务 ") + available + " / " + data.services.length
        + pkMsg(" · Devices "," · 客户端 ") + data.devices.length
        + pkMsg(" · Awaiting scan "," · 待扫码 ") + data.devices.filter(d=>d.state === "issued").length;
      issueHint.textContent = available
        ? pkMsg("Authorization does not indicate a live connection.","授权状态不代表设备当前在线。")
        : pkMsg("No service is ready. Check the service connection or pair a node.","暂无可用服务，请检查服务连接或先配对服务节点。");
      if (first && location.hash !== "#pair" && location.hash !== "#issue") {
        showServices(!data.services.length);
        if (pair) pair.closest("details").open = !data.services.length;
        issue.open = !services || (!data.devices.length && available > 0);
      }
      if (editing) {
        const node = data.services.find(s => s.id === editing.id);
        if (!node || node.label !== editing.label || node.lab !== editing.lab || node.alias !== editing.alias) {
          closeAlias();
          notice.textContent = pkMsg("Service changed. Check the name and try again.", "服务节点已变更，请核对名称后重试。");
        } else validateAlias();
      }
      binding.hidden = !apps || !data.devices.some(d => d.state === "active");
      binding.textContent = data.private_follows_device
        ? pkMsg("Private access stays with this device when switching services.", "内网访问授权绑定设备，切换服务节点后仍保留。")
        : pkMsg("Switching services clears the private allowlist.", "切换服务节点后内网访问白名单会清空。");
      choices(byService,data.services.map(n=>[n.id,serviceName(n)]));
      choices(byState,new Map(data.devices.map(d=>[d.ready ? "authorized" : d.state,
        d.ready ? pkMsg("Authorized","已授权") : labels[d.state] || d.state])));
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
          row.insertCell().textContent = serviceName(service) + (current ? pkMsg(" · Default"," · 默认") : "");
          statusCell(row, service.ready ? pkMsg("Ready","可用") : pkMsg("Unavailable","不可用"), service.ready);
          row.insertCell().textContent = count;
          const actions = row.insertCell();
          if (!service.ready) actions.textContent = pkMsg("Check service connection","请检查服务连接");
          if (aliasForm && typeof service.alias === "string") {
            button(actions, pkMsg("Edit display name", "管理名称"), () => editAlias(service));
          }
          if (limits && service.bandwidth) {
            const open = action(pkMsg("Bandwidth limits", "网关限速"), () => openBandwidth(service.id));
            open.dataset.bandwidthOpen = "";
            actions.append(open);
          }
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
        row.dataset.device = d.id;
        row.dataset.service = d.target;
        row.dataset.state = d.ready ? "authorized" : d.state;
        row.insertCell().textContent = d.label;
        row.insertCell().textContent = serviceName(data.services.find(s => s.id === d.target));
        statusCell(row, d.ready ? pkMsg("Authorized", "已授权") : labels[d.state] || d.state, d.ready);
        const cell = row.insertCell();
        if (d.state === "active" && data.services.some(s => s.ready && s.id !== d.target)) {
          const select = document.createElement("select");
          select.setAttribute("aria-label", pkMsg("New service", "新服务节点"));
          options(select, d.target);
          const previous = pending.get(d.id);
          if (previous?.from === d.target && data.services.some(s=>s.id===previous.value && s.ready)) {
            select.value = previous.value;
          }
          cell.append(select);
          button(cell, pkMsg("Switch", "切换"), () => {
            if (select.value) mutate("switch", d.label, d.id, select.value);
            else select.focus();
          });
        }
        if (d.state === "active" && !cell.children.length) {
          cell.append(el("small",pkMsg("No other service available","暂无其他可用节点"),"sg-muted"));
        }
        if (pending.has(d.id) && pending.get(d.id).value !== d.target && !cell.querySelector("select")?.value) {
          notice.textContent = pkMsg("Service changed. Select a new target.","服务状态已变化，请重新选择目标节点。");
        }
        if (d.state !== "revoking") button(cell, pkMsg("Revoke", "吊销"), () => mutate("revoke", d.label, d.id, d.target), true);
      }
      cards(body.closest("table"));
      if (nodes) cards(nodes.closest("table"));
      filterDevices();
    }
    async function refresh() {
      if (loading || busy) return;
      loading = true;
      try {
        const scope = app();
        const data = await call(endpoint + (scope ? "?application=" + encodeURIComponent(scope) : ""));
        if (!busy && scope === app()) {
          refreshError.textContent = "";
          render(data);
        }
      } catch (e) {
        refreshError.textContent = pkMsg("Inventory may be outdated. Retrying… ","清单可能已过期，正在重试。") + e.message;
        if (snapshot) renderBandwidth(snapshot);
      }
      finally { loading = false; }
    }
    async function mutate(action, label, id, node, pin, alias, bandwidth) {
      if (busy || !snapshot) return;
      busy = true;
      if (apps) apps.disabled = true;
      notice.textContent = "";
      try {
        const staged = await call(endpoint + "/review", {application:app(), action, label, id, target:node, revision:snapshot.revision, code:pin, alias, bandwidth});
        if (staged.requires_passkey_step_up && !staged.step_up_active)
          throw new Error(pkMsg("Verify your passkey first.", "请先完成通行密钥验证。"));
        if (!window.confirm(staged.summary)) return;
        const result = await call("/api/v1/reviews/confirm", {review_token:staged.review_token});
        if (pair && pin) {
          pair.reset();
          pair.elements.label.setCustomValidity("");
          pair.closest("details").open = false;
        }
        if (action === "default") target.value = "";
        if (result.svg) {
          ticket = label;
          expires = result.expires;
          // The server generates this SVG locally from the opaque ticket.
          const image = new DOMParser().parseFromString(result.svg, "image/svg+xml").documentElement;
          code.replaceChildren(image, document.createElement("p"));
          form.querySelector("button").disabled = true;
          countdown();
        } else if (action === "alias") {
          closeAlias();
          notice.textContent = alias ? pkMsg("Display name saved.", "已保存管理名称。")
            : pkMsg("Display name cleared.", "已清除管理名称。");
        } else if (action === "bandwidth") {
          bandwidthBase = null;
          notice.textContent = pkMsg("Bandwidth limits saved.", "限速设置已保存。");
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
      const pin = pair.elements.paircode;
      if (!pin.reportValidity()) return;
      const mode = e.submitter?.value || "pair";
      mutate(mode, mode === "reject" ? "" : pair.elements.label.value, "", "",pin.value.replace("-", ""));
    });
    apps?.addEventListener("change", () => {
      snapshot = null;
      closeAlias();
      closeBandwidth();
      if (rateError) rateError.hidden = true;
      binding.hidden = true;
      overview.textContent = issueHint.textContent = search.value = "";
      byService.value = byState.value = "";
      clearCode();
      target.replaceChildren();
      body.replaceChildren();
      nodes.replaceChildren();
      form.reset();
      pair?.reset();
      for (const input of enrollment.querySelectorAll("input")) input.setCustomValidity("");
      notice.textContent = "";
      refresh();
    });
    window.addEventListener("pagehide", clearCode);
    setInterval(countdown, 1000);
    document.addEventListener("visibilitychange", () => { if (!document.hidden) refresh(); });
    setInterval(() => { if (!document.hidden) refresh(); }, 3000);
    refresh();
  }

})();
