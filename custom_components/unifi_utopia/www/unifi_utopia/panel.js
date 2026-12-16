/**
 * UniFi Utopia – Sidebar Panel
 *
 * Read-only by default. Action Mode toggle enables write operations.
 * Dynamic category sub-navigation when a category has 5+ devices.
 * Manual device identification tool for unknowns.
 */

const VERSION = "0.4.4";
const SIDEBAR_THRESHOLD = 5;

// Everything the panel renders goes through innerHTML, and a lot of it comes
// straight off the network (DHCP hostnames, ONVIF replies, miner APIs). A
// device on the LAN controls those strings, so escape every string in every
// WS response before it gets anywhere near a template.
const _ESC = { "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;", "`": "&#96;" };
const _esc = (s) => String(s).replace(/[&<>"'`]/g, (c) => _ESC[c]);
function _sanitize(v) {
  if (typeof v === "string") return _esc(v);
  if (Array.isArray(v)) return v.map(_sanitize);
  if (v && typeof v === "object") {
    const o = {};
    for (const [k, x] of Object.entries(v)) o[_esc(k)] = _sanitize(x);
    return o;
  }
  return v;
}
// alert()/confirm() show plain text, so undo _sanitize there (' not &#39;).
// Never put the result into innerHTML.
const _UNESC = Object.fromEntries(Object.entries(_ESC).map(([k, v]) => [v, k]));
const _plain = (s) => String(s).replace(/&(amp|lt|gt|quot|#39|#96);/g, (e) => _UNESC[e]);
// Move states that are still running; the Local Only view polls while any exist.
const LN_ACTIVE = ["moving", "waiting", "putting_back"];

class UniFiUtopiaPanel extends HTMLElement {
  constructor() {
    super();
    this.attachShadow({ mode: "open" });
    this._hass = null;
    this._view = "overview";
    this._viewArg = null;       // for category:<name> views
    this._actionMode = false;
    this._data = { clients: [] };
    this._overview = {};
    this._categories = {};
    this._pollTimer = null;
    this._sortCol = "category";
    this._sortAsc = true;
    this._filter = "";
    this._localnet = {};
    this._scanCache = {};
    this._scanning = new Set();
    this._quantifyResults = null;
    this._recs = {};
    this._miners = { rigs: [], summary: {} };
    this._report = null;          // opt-in usage report status
    this._reportPreview = null;
    this._lastView = null;
    this._initialized = false;
    this._modal = null;           // open dialog element (lives in the shadow root, outside #mc)
    this._lnPollTimer = null;     // fast localnet_status poll while moves run
    this._lnPollUntil = 0;        // keep polling a little after starting a move
    this._lnCoveredOpen = false;
    this._lnExcOff = new Set();   // suggested range-rule exceptions the user unticked
  }

  set hass(h) {
    this._hass = h;
    if (!this._initialized) { this._initialized = true; this._render(); this._fetchAll(); this._startPolling(); }
  }
  setConfig(c) {}
  connectedCallback() { if (this._hass && !this._initialized) { this._initialized = true; this._render(); this._fetchAll(); this._startPolling(); } }
  disconnectedCallback() { this._stopPolling(); this._stopMovePoll(); this._closeModal(); }

  // ── Data ──────────────────────────────────────────────────────────
  async _ws(type, extra = {}) { if (!this._hass) return null; try { return _sanitize(await this._hass.callWS({ type, ...extra })); } catch (e) { console.warn("[UB]", type, e); return null; } }

  async _fetchAll() {
    const [ov, cl, cats, ln, recs, mn, sr, rp, lr] = await Promise.all([
      this._ws("unifi_utopia/overview"),
      this._ws("unifi_utopia/clients"),
      this._ws("unifi_utopia/categories"),
      this._ws("unifi_utopia/localnet_status"),
      this._ws("unifi_utopia/recommendations"),
      this._ws("unifi_utopia/miners"),
      this._ws("unifi_utopia/scan_results"),
      this._ws("unifi_utopia/report_status"),
      this._ws("unifi_utopia/learned_rules"),
    ]);
    if (ov) this._overview = ov;
    if (cl) this._data = cl;
    if (cats) this._categories = cats.categories || {};
    if (ln) this._localnet = ln;
    if (recs) this._recs = recs;
    if (mn) this._miners = mn;
    if (sr && sr.results) this._scanCache = { ...sr.results, ...this._scanCache };
    if (rp) this._report = rp;
    if (lr) this._learned = lr;
    // A full render would pull focus out of an open dialog's inputs.
    if (this._modal) this._updateMain(); else this._render();
  }

  _startPolling() { this._stopPolling(); this._pollTimer = setInterval(() => this._fetchAll(), 30000); }
  _stopPolling() { if (this._pollTimer) { clearInterval(this._pollTimer); this._pollTimer = null; } }

  async _action(type, mac) { if (!this._actionMode) return; const r = await this._ws(type, { mac }); if (r && r.ok) setTimeout(() => this._fetchAll(), 800); }
  async _setCategory(mac, category, name) { const r = await this._ws("unifi_utopia/set_category", { mac, category, name: name || undefined }); if (r && r.ok) setTimeout(() => this._fetchAll(), 800); }
  async _quantify() {
    if (!this._actionMode) {
      alert("Action Mode must be enabled to run Quantify.\n\nThis scan identifies unknown devices and automatically categorizes them, which changes device data. Enable Action Mode in the sidebar first.");
      return;
    }
    const btn = this.shadowRoot.querySelector("[data-quantify]");
    if (btn) { btn.textContent = "🔬 Scanning... this takes a while"; btn.disabled = true; }
    const r = await this._ws("unifi_utopia/deep_scan_unknowns");
    if (r) {
      this._quantifyResults = r;
      setTimeout(() => this._fetchAll(), 1000);
    }
    if (btn) { btn.textContent = "🔬 Quantify Unknown Devices"; btn.disabled = false; }
  }

  async _scanDevice(mac) {
    const el = this.shadowRoot.getElementById(`scan-${mac.replace(/:/g,"")}`);
    if (el) el.innerHTML = '<div class="scan-loading">Scanning ~90 ports... this takes a few seconds</div>';
    this._scanning.add(mac.toLowerCase());
    if (!el) this._updateMain();
    const r = await this._ws("unifi_utopia/scan_device", { mac });
    this._scanning.delete(mac.toLowerCase());
    if (r) this._scanCache[mac.toLowerCase()] = r;
    this._updateMain();
  }

  async _removeLocal(mac) { if (!this._actionMode) { alert("Enable Action Mode first."); return; } const r = await this._ws("unifi_utopia/localnet_remove", { mac }); if (r && !r.ok) alert(_plain(`Error: ${r.error || "unknown"}`)); if (r) setTimeout(() => this._fetchAll(), 800); }
  async _ensureRule() { if (!this._actionMode) { alert("Enable Action Mode first."); return; } const r = await this._ws("unifi_utopia/localnet_ensure_rule"); if (r) alert(r.ok ? `Firewall rule ${r.status}: ${r.rule_id||"done"}` : `Error: ${r.error}`); setTimeout(() => this._fetchAll(), 800); }

  // ── Local-only moves ──────────────────────────────────────────────
  // Every "move to local only" button opens this one dialog. A login typed
  // here goes only into the WS call; the inputs are blanked and the dialog
  // removed before the result is shown.
  _openModal(html) {
    if (!this._modal) {
      const m = document.createElement("div");
      m.className = "modal-back";
      m.addEventListener("keydown", e => { if (e.key === "Escape" && !m.dataset.busy) this._closeModal(); });
      this._modal = m;
      this.shadowRoot.appendChild(m);
    }
    this._modal.innerHTML = `<div class="modal" role="dialog" aria-modal="true">${html}</div>`;
    this._modal.querySelectorAll("[data-mclose]").forEach(b => b.addEventListener("click", () => this._closeModal()));
    return this._modal;
  }
  _closeModal() {
    const m = this._modal;
    if (!m) return;
    this._modal = null;
    m.querySelectorAll("input").forEach(i => { i.value = ""; });
    m.remove();
  }
  _lnResult(r) {
    if (!r) return "The request failed. Check the Home Assistant log.";
    return _plain(r.ok ? (r.message || `${r.old_ip || "?"} → ${r.new_ip || "?"}`) : `Error: ${r.error || r.message || "unknown"}`);
  }
  _lnAfterChange() { this._lnPollUntil = Date.now() + 15000; setTimeout(() => this._fetchAll(), 1000); }

  async _approveMove(mac) {
    if (!this._actionMode) { alert("Enable Action Mode first."); return; }
    if (!mac) return;
    const close = '<div class="modal-actions"><button class="btn" data-mclose="1">Close</button></div>';
    this._openModal(`<h2>Move to local only</h2><div class="scan-loading">Checking ${_esc(mac)}…</div>${close}`);
    const p = await this._ws("unifi_utopia/localnet_plan", { mac });
    if (!this._modal) return;
    if (!p) { this._openModal(`<h2>Move to local only</h2><p>Couldn't plan this move. Check the Home Assistant log.</p>${close}`); return; }
    const title = `<h2>Move ${p.name || _esc(mac)} to local only</h2>`;
    if (p.refuse || p.ok === false) { this._openModal(`${title}<p>${p.message || p.error || "This device can't be moved."}</p>${close}`); return; }
    const steps = p.steps || [];
    const m = this._openModal(`${title}
      <div class="mono" style="font-size:13px;margin-bottom:8px">${p.ip || "?"} → ${p.target_ip || "?"}</div>
      ${steps.length ? `<div class="id-title">What happens</div><ol>${steps.map(s => `<li>${s}</li>`).join("")}</ol>` : ""}
      ${p.needs_login && !p.has_login ? `<div class="id-title" style="margin-top:10px">Camera login</div>
        <input type="text" class="id-name" id="lnUser" placeholder="Username" autocomplete="off" />
        <input type="password" class="id-name" id="lnPass" placeholder="Password" autocomplete="off" />
        <p style="margin-top:0">Saved in Home Assistant for this camera's later moves and Put back.</p>` : ""}
      ${p.has_login ? "<p>Using the saved camera login.</p>" : ""}
      <p>Blue Iris and other recorders aren't changed. You'll see the old and new IP here and in a notification.</p>
      <div class="modal-err" id="lnErr"></div>
      <div class="modal-actions"><button class="btn" data-mclose="1">Cancel</button><button class="btn btn-local" id="lnMove">Move</button></div>`);
    const mv = m.querySelector("#lnMove"), cancel = m.querySelector("[data-mclose]"), err = m.querySelector("#lnErr");
    (m.querySelector("#lnUser") || mv).focus();
    mv.addEventListener("click", async () => {
      const u = m.querySelector("#lnUser"), pw = m.querySelector("#lnPass");
      // The address approved here: the move is refused if another one took it meanwhile.
      const args = { mac, target_ip: _plain(p.target_ip || "") };
      if (u) {
        if (!u.value.trim()) { err.textContent = "Enter the camera's username."; u.focus(); return; }
        args.username = u.value.trim(); args.password = pw ? pw.value : "";
      }
      mv.disabled = cancel.disabled = true; mv.textContent = "Moving…"; m.dataset.busy = "1";
      const r = await this._ws("unifi_utopia/localnet_move", args);
      delete args.password;
      this._closeModal();
      alert(this._lnResult(r));
      this._lnAfterChange();
    });
  }

  async _putBack(mac) {
    if (!this._actionMode) { alert("Enable Action Mode first."); return; }
    const mv = ((this._localnet || {}).moves || {})[_esc(mac)] || {};
    const what = `This restores ${mv.old_ip || "its old IP"} and removes any per-device rule Utopia made for this move.`;
    if (!mv.needs_login) {
      if (!confirm(_plain(`Put back ${mv.name || mac}?\n\n${what}`))) return;
      const r = await this._ws("unifi_utopia/localnet_put_back", { mac });
      alert(this._lnResult(r));
      this._lnAfterChange();
      return;
    }
    // A static camera whose login isn't saved: ask for it, the same way as for a move.
    const m = this._openModal(`<h2>Put back ${mv.name || _esc(mac)}</h2>
      <p>${what}</p>
      <div class="id-title">Camera login</div>
      <input type="text" class="id-name" id="lnUser" placeholder="Username" autocomplete="off" />
      <input type="password" class="id-name" id="lnPass" placeholder="Password" autocomplete="off" />
      <p style="margin-top:0">Needed to change its address back on the camera. Saved in Home Assistant once the camera accepts it.</p>
      <div class="modal-err" id="lnErr"></div>
      <div class="modal-actions"><button class="btn" data-mclose="1">Cancel</button><button class="btn btn-local" id="lnPb">Put back</button></div>`);
    const go = m.querySelector("#lnPb"), cancel = m.querySelector("[data-mclose]"), err = m.querySelector("#lnErr");
    m.querySelector("#lnUser").focus();
    go.addEventListener("click", async () => {
      const u = m.querySelector("#lnUser"), pw = m.querySelector("#lnPass");
      if (!u.value.trim()) { err.textContent = "Enter the camera's username."; u.focus(); return; }
      const args = { mac, username: u.value.trim(), password: pw.value };
      go.disabled = cancel.disabled = true; go.textContent = "Putting back…"; m.dataset.busy = "1";
      const r = await this._ws("unifi_utopia/localnet_put_back", args);
      delete args.password;
      this._closeModal();
      alert(this._lnResult(r));
      this._lnAfterChange();
    });
  }

  async _createRangeRule(mc) {
    if (!this._actionMode) { alert("Enable Action Mode first."); return; }
    const cr = (this._localnet || {}).create_rule || {};
    const ips = [...mc.querySelectorAll("[data-lnexc]")].filter(cb => cb.checked).map(cb => cb.dataset.lnexc);
    const keep = (cr.suggested_exceptions || []).filter(s => ips.includes(_plain(s.ip)));
    const msg = `Create a controller rule that drops all of ${cr.cidr} from the internet?\n\n`
      + "Every device in that range loses internet access right away, including ones Utopia didn't assign.\n\n"
      + (keep.length ? `These stay online (an accept rule above the drop rule):\n${keep.map(s => `  ${s.name || ""} ${s.ip}`).join("\n")}` : "No exceptions: nothing in that range stays online.");
    if (!confirm(_plain(msg))) return;
    const r = await this._ws("unifi_utopia/localnet_create_range_rule", { exceptions: ips });
    if (!r) alert("The request failed. Check the Home Assistant log.");
    else if (r.ok) { this._lnExcOff.clear(); alert(_plain(`Created: ${(r.rules || []).map(x => `${x.name} (rule ${x.rule_index})`).join(", ") || "done"}`)); }
    else alert(_plain(`Error: ${r.error || "unknown"}`));
    setTimeout(() => this._fetchAll(), 800);
  }

  _lnActive() { return Date.now() < this._lnPollUntil || Object.values((this._localnet || {}).moves || {}).some(m => LN_ACTIVE.includes(m.status)); }
  // Called after every main render: poll every 5 s while a move runs and the
  // Local Only view is showing, stop otherwise.
  _lnSchedule() {
    if (this._view === "localnet" && this._lnActive()) { if (!this._lnPollTimer) this._lnPollTimer = setTimeout(() => this._lnPoll(), 5000); }
    else this._stopMovePoll();
  }
  _stopMovePoll() { if (this._lnPollTimer) { clearTimeout(this._lnPollTimer); this._lnPollTimer = null; } }
  async _lnPoll() {
    this._lnPollTimer = null;
    if (this._view !== "localnet") return;
    const ln = await this._ws("unifi_utopia/localnet_status");
    if (ln) this._localnet = ln;
    if (this._view !== "localnet") return;
    // Don't wipe a field the user is typing in (Check IP); the next round renders.
    const ae = this.shadowRoot.activeElement;
    if (ae && ae.tagName === "INPUT" && !(this._modal && this._modal.contains(ae))) this._lnSchedule();
    else this._updateMain();
  }
  _lnTime(v) {
    if (v == null || v === "") return 0;
    const ms = typeof v === "number" ? (v < 1e12 ? v * 1000 : v) : Date.parse(v);
    return isNaN(ms) ? 0 : ms;
  }

  // ── Render ────────────────────────────────────────────────────────
  _render() {
    const catIcons = this._overview.category_icons || {};
    const catLabels = this._overview.category_labels || {};

    // Build dynamic category nav items
    let catNav = "";
    const sorted = Object.entries(this._categories).sort((a, b) => b[1].count - a[1].count);
    for (const [cat, info] of sorted) {
      if (info.count >= SIDEBAR_THRESHOLD) {
        const active = this._view === "category" && this._viewArg === cat ? "active" : "";
        catNav += `<div class="nav-item sub ${active}" data-view="category" data-arg="${cat}">
          <span class="nav-icon">${info.icon}</span>
          <span class="nav-label">${info.label} <span class="nav-count">${info.count}</span></span>
        </div>`;
      }
    }

    this.shadowRoot.innerHTML = `
      <style>${CSS}</style>
      <div class="shell">
        <nav class="sidebar">
          <div class="brand"><div class="brand-icon">🛡</div><div class="brand-text">UniFi Utopia</div><div class="brand-ver">v${VERSION}</div></div>
          <div class="nav-items">
            ${this._nav("overview", "Overview", "📊")}
            ${this._nav("new", "New Devices", "🆕")}
            ${this._nav("suspicious", "Suspicious", "⚠")}
            ${this._nav("clients", "All Clients", "📋")}
            ${this._nav("recommendations", "Security", "🛡")}
            ${this._nav("identify", "Identify", "🔍")}
            ${this._nav("nas", "Network Access", "🌐")}
            ${this._nav("localnet", "Local Only", "🔒")}
            ${this._nav("storage", "Storage / NAS", "💾")}
            ${this._nav("mining", "Mining", "⛏")}
            ${this._nav("netmap", "Network Map", "🗺")}
            ${catNav ? '<div class="nav-divider">Categories</div>' + catNav : ""}
            ${this._nav("quarantined", "Quarantined", "🚫")}
            ${this._nav("ports", "Port Guide", "🔌")}
          </div>
          <div class="action-toggle">
            <label class="toggle-label"><input type="checkbox" id="at" /><span class="toggle-switch"></span><span class="toggle-text">Action Mode</span></label>
            <div class="toggle-hint" id="ah">Read-only</div>
          </div>
        </nav>
        <main class="content" id="mc"></main>
      </div>`;
    if (this._modal) this.shadowRoot.appendChild(this._modal);

    // Nav click handlers
    this.shadowRoot.querySelectorAll(".nav-item").forEach(el => {
      el.addEventListener("click", () => {
        this._view = el.dataset.view;
        this._viewArg = el.dataset.arg || null;
        this._render();
      });
    });

    // Action mode toggle
    const at = this.shadowRoot.getElementById("at");
    if (at) {
      at.checked = this._actionMode;
      at.addEventListener("change", e => {
        this._actionMode = e.target.checked;
        this.shadowRoot.getElementById("ah").textContent = this._actionMode ? "Actions enabled" : "Read-only";
        this._updateMain();
      });
    }
    this._updateMain();
  }

  _nav(view, label, icon) {
    const a = this._view === view && !this._viewArg ? "active" : "";
    return `<div class="nav-item ${a}" data-view="${view}"><span class="nav-icon">${icon}</span><span class="nav-label">${label}</span></div>`;
  }

  _updateMain() {
    const mc = this.shadowRoot.getElementById("mc");
    if (!mc) return;
    switch (this._view) {
      case "overview": mc.innerHTML = this._vOverview(); break;
      case "detail_connected": mc.innerHTML = this._vDetailConnected(); break;
      case "detail_wireless": mc.innerHTML = this._vDetailWireless(); break;
      case "detail_wired": mc.innerHTML = this._vDetailWired(); break;
      case "detail_blocked": mc.innerHTML = this._vDetailBlocked(); break;
      case "detail_trusted": mc.innerHTML = this._vDetailTrusted(); break;
      case "detail_threats": mc.innerHTML = this._vDetailThreats(); break;
      case "new": mc.innerHTML = this._vDeviceList(this._overview.new_devices || [], "New / Unidentified Devices", "Devices that haven't been classified yet."); break;
      case "suspicious": mc.innerHTML = this._vDeviceList((this._overview.suspicious_devices || []).sort((a,b) => (b.suspicion_score||0)-(a.suspicion_score||0)), "Suspicious Traffic", "Devices scored 3+ on behavioral heuristics."); break;
      case "clients": mc.innerHTML = this._vClients(); break;
      case "recommendations": mc.innerHTML = this._vRecommendations(); break;
      case "identify": mc.innerHTML = this._vIdentify(); break;
      case "nas": mc.innerHTML = this._vNAS(); break;
      case "localnet": mc.innerHTML = this._vLocalNet(); break;
      case "storage": mc.innerHTML = this._vStorage(); break;
      case "mining": mc.innerHTML = this._vMining(); break;
      case "netmap": mc.innerHTML = this._vNetMap(); break;
      case "category": mc.innerHTML = this._vCategory(); break;
      case "quarantined": mc.innerHTML = this._vDeviceList((this._data.clients||[]).filter(c=>c.state==="quarantined"||c.blocked), "Quarantined / Blocked", "Devices blocked on the controller."); break;
      case "ports": mc.innerHTML = this._vPorts(); break;
    }
    this._bindActions(mc);
    this._lnSchedule();
    // Counts toward the opt-in report only; the backend ignores it when off.
    if (this._view !== this._lastView) {
      this._lastView = this._view;
      if (this._report && this._report.enabled) this._ws("unifi_utopia/report_view", { view: this._view });
    }
  }

  _bindActions(mc) {
    mc.querySelectorAll("[data-statview]").forEach(el => {
      el.addEventListener("click", () => { this._view = el.dataset.statview; this._viewArg = null; this._render(); });
    });
    // Category grid items (in overview and detail views).
    mc.querySelectorAll("[data-view='category']").forEach(el => {
      el.addEventListener("click", () => { this._view = "category"; this._viewArg = el.dataset.arg; this._render(); });
    });
    mc.querySelectorAll("[data-action]").forEach(btn => {
      btn.addEventListener("click", () => {
        if (!this._actionMode) { alert("Enable Action Mode first."); return; }
        if (confirm(`${btn.dataset.action} device ${btn.dataset.mac}?`)) this._action(`unifi_utopia/${btn.dataset.action}`, btn.dataset.mac);
      });
    });
    const checkBtn = mc.querySelector("#checkIpBtn");
    if (checkBtn) {
      checkBtn.addEventListener("click", async () => {
        const input = mc.querySelector("#checkIpInput");
        const resultDiv = mc.querySelector("#checkIpResult");
        if (!input || !resultDiv) return;
        const ip = input.value.trim();
        if (!ip) { resultDiv.innerHTML = '<p style="color:#f0a500">Enter an IP address</p>'; return; }
        resultDiv.innerHTML = '<p>Checking...</p>';
        const r = await this._ws("unifi_utopia/check_ip", { ip });
        if (r) {
          resultDiv.innerHTML = `
            <div style="font-size:14px;font-weight:700;margin-bottom:8px">${r.summary}</div>
            <table class="data-table">
              <thead><tr><th></th><th>Check</th><th>Result</th></tr></thead>
              <tbody>
                ${r.checks.map(c => `<tr>
                  <td>${c.icon}</td>
                  <td>${c.check}</td>
                  <td>${c.result}</td>
                </tr>`).join("")}
              </tbody>
            </table>`;
        } else {
          resultDiv.innerHTML = '<p style="color:#f0a500">Check failed. Is that a valid IPv4 address?</p>';
        }
      });
    }
    mc.querySelectorAll("[data-quantify]").forEach(btn => {
      btn.addEventListener("click", () => this._quantify());
    });
    mc.querySelectorAll("[data-scanmac]").forEach(btn => {
      btn.addEventListener("click", () => this._scanDevice(btn.dataset.scanmac));
    });
    mc.querySelectorAll("[data-blockport]").forEach(btn => {
      btn.addEventListener("click", async () => {
        if (!this._actionMode) { alert("Enable Action Mode first."); return; }
        const port = parseInt(btn.dataset.blockport);
        const mac = btn.dataset.blockmac;
        if (confirm(`Block port ${port} for ${mac}? This creates a firewall rule on the UCG Max.`)) {
          const r = await this._ws("unifi_utopia/block_port", { mac, port });
          if (r && r.ok) { alert(`Port ${port} blocked for ${mac}`); btn.textContent = "Blocked"; btn.disabled = true; }
          else alert(`Failed: ${r?.error || "unknown error"}`);
        }
      });
    });
    // Every local-only button in the panel goes through the approve-move dialog.
    mc.querySelectorAll("[data-localassign]").forEach(btn => {
      btn.addEventListener("click", () => this._approveMove(btn.dataset.mac));
    });
    mc.querySelectorAll("[data-lnputback]").forEach(btn => {
      btn.addEventListener("click", () => this._putBack(btn.dataset.lnputback));
    });
    mc.querySelectorAll("[data-lncreaterule]").forEach(btn => {
      btn.addEventListener("click", () => this._createRangeRule(mc));
    });
    mc.querySelectorAll("[data-lnexc]").forEach(cb => {
      cb.addEventListener("change", () => { const ip = _esc(cb.dataset.lnexc); if (cb.checked) this._lnExcOff.delete(ip); else this._lnExcOff.add(ip); });
    });
    const cov = mc.querySelector("#lnCovered");
    if (cov) cov.addEventListener("toggle", () => { this._lnCoveredOpen = cov.open; });
    mc.querySelectorAll("[data-localremove]").forEach(btn => {
      btn.addEventListener("click", () => { if(confirm(_plain(`Forget Utopia's local-only record for ${btn.dataset.mac}?\n\nIts reservation and rules on the controller stay as they are. To undo a move, use Put back.`))) this._removeLocal(btn.dataset.mac); });
    });
    mc.querySelectorAll("[data-ensureFw]").forEach(btn => {
      btn.addEventListener("click", () => this._ensureRule());
    });
    mc.querySelectorAll("[data-rulekind]").forEach(sel => {
      sel.addEventListener("change", () => this._ruleUpdate(sel.dataset.rulekind, sel.dataset.rulekey, sel.value));
    });
    mc.querySelectorAll("[data-ruledel]").forEach(btn => {
      btn.addEventListener("click", () => { if (confirm("Delete this learned rule?")) this._ruleUpdate(btn.dataset.ruledel, btn.dataset.rulekey, null); });
    });
    mc.querySelectorAll("[data-report]").forEach(btn => {
      btn.addEventListener("click", () => this._reportAction(btn.dataset.report));
    });
    mc.querySelectorAll("[data-clearcat]").forEach(btn => {
      btn.addEventListener("click", async () => {
        if (!this._actionMode) { alert("Enable Action Mode first."); return; }
        const r = await this._ws("unifi_utopia/clear_category", { mac: btn.dataset.clearcat });
        if (r && r.ok) { btn.disabled = true; setTimeout(() => this._fetchAll(), 800); }
      });
    });
    mc.querySelectorAll("[data-setcat]").forEach(btn => {
      btn.addEventListener("click", () => {
        const mac = btn.dataset.mac;
        const cat = btn.dataset.setcat;
        const nameInput = mc.querySelector(`#name-${mac.replace(/:/g,"")}`);
        const name = nameInput ? nameInput.value : "";
        this._setCategory(mac, cat, name);
      });
    });
    const fi = mc.querySelector("#clientFilter");
    if (fi) { fi.value = this._filter; fi.addEventListener("input", e => { this._filter = e.target.value.toLowerCase(); this._updateMain(); }); }
    mc.querySelectorAll("[data-sort]").forEach(th => {
      th.addEventListener("click", () => { const c = th.dataset.sort; if (this._sortCol===c) this._sortAsc=!this._sortAsc; else { this._sortCol=c; this._sortAsc=true; } this._updateMain(); });
    });
  }

  // ── Views ─────────────────────────────────────────────────────────

  _vOverview() {
    const o = this._overview; const h = o.health || {};
    // Category summary
    let catSummary = "";
    const sorted = Object.entries(this._categories).sort((a,b) => b[1].count - a[1].count);
    if (sorted.length) {
      catSummary = `<div class="card"><h2>Device Categories</h2><div class="cat-grid">
        ${sorted.map(([cat, info]) => `<div class="cat-item clickable" data-view="category" data-arg="${cat}"><span class="cat-icon">${info.icon}</span><span class="cat-count">${info.count}</span><span class="cat-label">${info.label}</span></div>`).join("")}
      </div></div>`;
    }
    return `
      <h1>Network Overview</h1>
      <div class="stat-grid">
        ${this._stat("Connected", o.total_clients||0, "📱", "", "detail_connected")}
        ${this._stat("Wireless", o.wireless_count||0, "📶", "", "detail_wireless")}
        ${this._stat("Wired", o.wired_count||0, "🔗", "", "detail_wired")}
        ${this._stat("New", o.new_count||0, "🆕", o.new_count>0?"warn":"", "new")}
        ${this._stat("Suspicious", o.suspicious_count||0, "⚠", o.suspicious_count>0?"danger":"", "suspicious")}
        ${this._stat("Blocked", o.blocked_count||0, "🚫", "", "detail_blocked")}
        ${this._stat("Trusted", o.trusted_count||0, "✅", "", "detail_trusted")}
        ${this._stat("Threats", o.threat_events||0, "🐛", o.threat_events>0?"danger":"", "detail_threats")}
      </div>
      ${catSummary}
      <div class="card"><h2>Controller</h2>
        <table class="info-table">
          <tr><td>Status</td><td>${h.connection_ok?'<span class="badge ok">Connected</span>':'<span class="badge danger">Disconnected</span>'}</td></tr>
          <tr><td>Hostname</td><td>${h.hostname||"—"}</td></tr>
          <tr><td>Firmware</td><td>${h.version||"—"}</td></tr>
          <tr><td>Uptime</td><td>${h.uptime?(h.uptime/3600).toFixed(1)+" hrs":"—"}</td></tr>
        </table>
      </div>
      ${this._actionMode?"":"<div class=\"ro-banner\">Read-only mode — enable Action Mode in the sidebar</div>"}
      <div style="margin-top:16px;text-align:center">
        <button class="btn btn-quantify" data-quantify="1">🔬 Quantify Unknown Devices</button>
        <p style="font-size:10px;color:var(--secondary-text-color);margin-top:4px">Deep-scans all unknown devices using HTTP banners, TLS certs, SSH, DNS, NetBIOS, and TTL analysis</p>
      </div>
      ${this._vQuantifyResults()}
      ${this._vReportCard()}`;
  }

  _vReportCard() {
    const r = this._report;
    if (!r) return "";
    const p = this._reportPreview;
    return `<div class="card"><h2>Help improve UniFi Utopia</h2>
      <p>Off unless you turn it on. Once a day it sends counts and versions so problems on other networks can be found and fixed: how many clients, cameras and categories, which tools get used, poll times, controller API errors, and warnings logged by the integration.</p>
      <p><strong>Never sent:</strong> MAC or IP addresses, hostnames, device names, vendor strings from your network, entity ids, your controller's address. A check refuses the whole report if anything like that is in it. Press Preview to see exactly what would go.</p>
      <p>Status: ${r.enabled ? `<span class="badge ok">On</span>${r.last_day ? ` · last sent ${r.last_day}` : " · nothing sent yet"}` : '<span class="badge">Off</span>'}</p>
      <div class="rec-actions">
        ${r.enabled
          ? `<button class="btn" data-report="off">Turn off</button><button class="btn" data-report="send">Send a report now</button><button class="btn" data-report="newid">New anonymous ID</button>`
          : `<button class="btn btn-trust" data-report="on">Turn on</button>`}
        <button class="btn" data-report="preview">${p ? "Refresh preview" : "Preview"}</button>
      </div>
      ${p ? `<p style="font-size:11px">${p.bytes} bytes to ${p.url}${p.problems.length ? ` · <span style="color:#e94560">would be refused: ${p.problems.join("; ")}</span>` : ""}</p>
        <pre class="mono" style="max-height:320px;overflow:auto;font-size:10px;white-space:pre-wrap">${JSON.stringify(p.payload, null, 2)}</pre>` : ""}
    </div>`;
  }

  async _reportAction(what) {
    const cmd = { on: ["report_set", { enabled: true }], off: ["report_set", { enabled: false }],
      send: ["report_send", {}], newid: ["report_new_id", {}], preview: ["report_preview", {}] }[what];
    if (!cmd) return;
    if (what === "newid" && !confirm("Replace the anonymous ID? Reports after this count as a new install.")) return;
    const r = await this._ws(`unifi_utopia/${cmd[0]}`, cmd[1]);
    if (!r) return;
    if (what === "preview") this._reportPreview = r;
    else {
      this._report = { ...this._report, ...r };
      if (what === "send") alert(r.sent ? `Report sent (${r.bytes} bytes).` : `Not sent: ${r.reason}`);
    }
    this._updateMain();
  }

  _vQuantifyResults() {
    const q = this._quantifyResults;
    if (!q) return "";
    const rows = Object.entries(q.results || {});
    return `<div class="card"><h2>Quantify Results</h2>
      <p class="subtitle">${q.scanned || 0} scanned · ${q.identified || 0} applied (high confidence) · ${q.suggested || 0} suggested. Suggestions only change anything when you accept them.</p>
      ${rows.length ? `<table class="data-table">
        <thead><tr><th>Device</th><th>IP</th><th>Best guess</th><th>Confidence</th><th>Based on</th><th></th></tr></thead>
        <tbody>${rows.map(([mac, r]) => `<tr>
          <td>${r.name || `<span class="mono">${mac}</span>`}</td>
          <td class="mono">${r.ip || "—"}</td>
          <td>${r.best_guess === "unknown" ? "Still unknown" : `<strong>${r.best_guess}</strong>${r.best_description ? `<div style="font-size:10px">${r.best_description}</div>` : ""}`}</td>
          <td>${r.best_guess === "unknown" ? "—" : r.best_confidence}</td>
          <td style="font-size:10px">${(r.techniques_used || []).join(", ") || "—"}</td>
          <td>${r.best_guess === "unknown" ? "" : r.applied
            ? `<span class="badge ok">Applied</span> <button class="btn" data-clearcat="${mac}">Undo</button>`
            : `<button class="btn btn-trust" data-setcat="${r.best_guess}" data-mac="${mac}">Accept</button>`}</td>
        </tr>`).join("")}</tbody>
      </table>` : '<div class="empty">No unknown devices with an IP to scan.</div>'}
    </div>`;
  }

  // ── Detail views (stat card click-through) ────────────────────────

  _vRecommendations() {
    const r = this._recs || {};
    const netRecs = r.network_recs || [];
    const devRecs = r.device_recs || {};
    const totalDev = r.total_device_recs || 0;
    const critical = r.critical_count || 0;
    const high = r.high_count || 0;

    // Get top device recommendations (flatten, sort by priority, take top 20).
    const allDevRecs = [];
    for (const [mac, recs] of Object.entries(devRecs)) {
      for (const rec of recs) {
        allDevRecs.push({ ...rec, mac });
      }
    }
    const priOrder = { critical: 0, high: 1, medium: 2, low: 3, info: 4 };
    allDevRecs.sort((a, b) => (priOrder[a.priority] ?? 5) - (priOrder[b.priority] ?? 5));

    // Find the device name for each MAC.
    const clients = this._data.clients || [];
    const nameMap = {};
    clients.forEach(c => { nameMap[c.mac.toLowerCase()] = c.name || c.hostname || c.vendor || c.mac; });

    return `
      <h1>🛡 Security Recommendations</h1>
      <p class="subtitle">Prioritized security advice based on device analysis, port scans, vendor CVE history, and community best practices.</p>

      <div class="stat-grid">
        ${this._stat("Total Issues", totalDev, "📋", totalDev > 0 ? "warn" : "")}
        ${this._stat("Critical", critical, "🔴", critical > 0 ? "danger" : "")}
        ${this._stat("High", high, "🟠", high > 0 ? "warn" : "")}
        ${this._stat("Devices Affected", Object.keys(devRecs).length, "📱")}
      </div>

      ${netRecs.length ? `
        <div class="card"><h2>Network-Wide Recommendations</h2>
          ${netRecs.map(r => this._recCard(r)).join("")}
        </div>
      ` : ""}

      <div class="card"><h2>Per-Device Recommendations (top 30)</h2>
        ${allDevRecs.length === 0 ? '<div class="empty">No device-specific recommendations. Run port scans to get detailed advice.</div>' : ""}
        ${allDevRecs.slice(0, 30).map(r => `
          <div class="rec-item rec-${r.priority}">
            <div class="rec-header">
              <span class="rec-priority">${r.priority_label}</span>
              <span class="rec-device mono">${r.mac}</span>
              <span class="rec-name">${nameMap[r.mac] || ""}</span>
            </div>
            <div class="rec-title">${r.title}</div>
            <div class="rec-detail">${(r.detail || "").replace(/\n/g, "<br>")}</div>
            ${r.action !== "info" && this._actionMode ? `
              <div class="rec-actions">
                ${r.action === "quarantine" ? `<button class="btn btn-quarantine" data-action="quarantine" data-mac="${r.mac}">🚫 Quarantine</button>` : ""}
                ${r.action === "local_only" ? `<button class="btn btn-trust" data-localassign="${r.action_data?.category || "iot"}" data-mac="${r.mac}">🔒 Move to Local-Only</button>` : ""}
                ${r.action === "block_port" && r.action_data?.ports ? r.action_data.ports.map(p => `<button class="btn-port-block" data-blockport="${p}" data-blockmac="${r.mac}">Block port ${p}</button>`).join(" ") : ""}
                ${r.action === "review" ? this._scanSummary(r.mac) : ""}
              </div>
            ` : ""}
          </div>
        `).join("")}
      </div>

      <div class="card"><h2>About These Recommendations</h2>
        <p>Recommendations are generated from:</p>
        <ul style="font-size:12px;padding-left:20px;line-height:2">
          <li><strong>Vendor CVE databases</strong> — known vulnerabilities in Hikvision, Dahua, XMEye, Reolink, EZVIZ, Imou, Foscam</li>
          <li><strong>Port scan results</strong> — open ports mapped to security risks (Telnet, backdoors, exposed databases)</li>
          <li><strong>Traffic analysis</strong> — suspicious behavior flags from the heuristic scoring engine</li>
          <li><strong>Network placement</strong> — cameras on the main network that should be isolated</li>
          <li><strong>Community best practices</strong> — consensus from r/homelab, r/unifi, r/homeassistant on IoT isolation</li>
        </ul>
        <p style="margin-top:8px">Run <strong>port scans</strong> on unknown devices to get the most detailed recommendations.</p>
      </div>`;
  }

  _scanSummary(mac) {
    const key = mac.toLowerCase();
    if (this._scanning.has(key)) return '<span class="scan-loading">Scanning…</span>';
    const scan = this._scanCache[key];
    if (!scan || scan.status !== "complete") return `<button class="btn btn-scan" data-scanmac="${mac}">🔍 Scan Ports</button>`;
    const op = scan.open_ports || [];
    return `<span style="font-size:11px">${op.length ? `Open: <span class="mono">${op.join(", ")}</span>` : "No open ports"} · looks like <strong>${scan.guess_category}</strong> (${scan.guess_confidence})</span> <button class="btn btn-scan" data-scanmac="${mac}">Rescan</button>`;
  }

  _recCard(r) {
    return `<div class="rec-item rec-${r.priority}">
      <span class="rec-priority">${r.priority_label}</span>
      <div class="rec-title">${r.title}</div>
      <div class="rec-detail">${(r.detail || "").replace(/\n/g, "<br>")}</div>
    </div>`;
  }

  _vDetailConnected() {
    const clients = this._data.clients || [];
    const o = this._overview;
    const catCounts = o.category_counts || {};
    const catLabels = o.category_labels || {};
    const catIcons = o.category_icons || {};
    const totalTx = clients.reduce((s,c) => s + (c.tx_bytes||0), 0);
    const totalRx = clients.reduce((s,c) => s + (c.rx_bytes||0), 0);
    const avgRssi = clients.filter(c=>c.rssi).reduce((s,c,_,a) => s + c.rssi/a.length, 0);

    // Top talkers
    const topTalkers = clients.slice().sort((a,b) => ((b.tx_bytes||0)+(b.rx_bytes||0)) - ((a.tx_bytes||0)+(a.rx_bytes||0))).slice(0, 10);

    return `
      <button class="btn-back" data-statview="overview">← Back to Overview</button>
      <h1>📱 Connected Clients <span class="count">${clients.length}</span></h1>
      <p class="subtitle">Every device currently on your network. Tap any column to sort.</p>

      <div class="stat-grid">
        ${this._stat("Total", clients.length, "📱")}
        ${this._stat("Wireless", o.wireless_count||0, "📶")}
        ${this._stat("Wired", o.wired_count||0, "🔗")}
        ${this._stat("Total Upload", this._fmtB(totalTx), "⬆")}
        ${this._stat("Total Download", this._fmtB(totalRx), "⬇")}
        ${this._stat("Avg Signal", avgRssi?Math.round(avgRssi)+" dBm":"—", "📡")}
      </div>

      <div class="card"><h2>Category Breakdown</h2>
        <div class="cat-grid">
          ${Object.entries(catCounts).sort((a,b)=>b[1]-a[1]).map(([cat,cnt]) =>
            `<div class="cat-item"><span class="cat-icon">${catIcons[cat]||"❓"}</span><span class="cat-count">${cnt}</span><span class="cat-label">${catLabels[cat]||cat}</span></div>`
          ).join("")}
        </div>
      </div>

      <div class="card"><h2>Top 10 Bandwidth Users</h2>
        <table class="data-table"><thead><tr><th>MAC</th><th>Name</th><th>Vendor</th><th>Category</th><th>Upload</th><th>Download</th><th>Total</th></tr></thead><tbody>
          ${topTalkers.map(c => `<tr>
            <td class="mono">${c.mac}</td><td>${c.name||"—"}</td><td>${c.vendor||"?"}</td>
            <td>${c.category_icon||""} ${c.category_label||""}</td>
            <td>${this._fmtB(c.tx_bytes)}</td><td>${this._fmtB(c.rx_bytes)}</td>
            <td><strong>${this._fmtB((c.tx_bytes||0)+(c.rx_bytes||0))}</strong></td>
          </tr>`).join("")}
        </tbody></table>
      </div>

      <div class="card"><h2>All Connected (${clients.length})</h2>
        ${clients.map((d,i) => this._deviceCard(d, i+1)).join("")}
      </div>`;
  }

  _vDetailWireless() {
    const clients = (this._data.clients || []).filter(c => !c.wired);
    // Group by SSID
    const ssidMap = {};
    clients.forEach(c => { const s = c.essid||"Unknown"; ssidMap[s] = (ssidMap[s]||0)+1; });
    // Group by channel
    const chanMap = {};
    clients.forEach(c => { if(c.channel) chanMap[c.channel] = (chanMap[c.channel]||0)+1; });
    // Signal distribution
    const sigBuckets = {"Excellent (>-50)":0, "Good (-50 to -65)":0, "Fair (-65 to -75)":0, "Weak (-75 to -85)":0, "Very Weak (<-85)":0, "Unknown":0};
    clients.forEach(c => {
      const r = c.rssi;
      if(r==null) sigBuckets["Unknown"]++;
      else if(r>-50) sigBuckets["Excellent (>-50)"]++;
      else if(r>-65) sigBuckets["Good (-50 to -65)"]++;
      else if(r>-75) sigBuckets["Fair (-65 to -75)"]++;
      else if(r>-85) sigBuckets["Weak (-75 to -85)"]++;
      else sigBuckets["Very Weak (<-85)"]++;
    });

    return `
      <button class="btn-back" data-statview="overview">← Back to Overview</button>
      <h1>📶 Wireless Clients <span class="count">${clients.length}</span></h1>
      <p class="subtitle">All Wi-Fi connected devices with signal quality, SSID, channel, and radio band information.</p>

      <div class="card"><h2>By SSID</h2>
        <table class="data-table"><thead><tr><th>SSID</th><th>Clients</th></tr></thead><tbody>
          ${Object.entries(ssidMap).sort((a,b)=>b[1]-a[1]).map(([s,n]) => `<tr><td><strong>${s}</strong></td><td>${n}</td></tr>`).join("")}
        </tbody></table>
      </div>

      <div class="card"><h2>By Channel</h2>
        <table class="data-table"><thead><tr><th>Channel</th><th>Clients</th></tr></thead><tbody>
          ${Object.entries(chanMap).sort((a,b)=>a[0]-b[0]).map(([ch,n]) => `<tr><td>Channel ${ch}</td><td>${n}</td></tr>`).join("")}
        </tbody></table>
      </div>

      <div class="card"><h2>Signal Quality Distribution</h2>
        <table class="data-table"><thead><tr><th>Signal Level</th><th>Clients</th></tr></thead><tbody>
          ${Object.entries(sigBuckets).filter(([,n])=>n>0).map(([lbl,n]) => `<tr><td>${lbl}</td><td>${n}</td></tr>`).join("")}
        </tbody></table>
      </div>

      <div class="card"><h2>All Wireless Clients</h2>
        <table class="data-table"><thead><tr><th>MAC</th><th>Name</th><th>Vendor</th><th>IP</th><th>SSID</th><th>Ch</th><th>Radio</th><th>RSSI</th><th>TX/RX</th></tr></thead><tbody>
          ${clients.sort((a,b)=>(a.rssi||0)-(b.rssi||0)).map(c => `<tr class="${c.rssi&&c.rssi<-80?"row-warn":""}">
            <td class="mono">${c.mac}</td><td>${c.name||"—"}</td><td>${c.vendor||"?"}</td><td class="mono">${c.ip||"—"}</td>
            <td>${c.essid||"—"}</td><td>${c.channel||"—"}</td><td>${c.radio||"—"}</td>
            <td>${c.rssi!=null?c.rssi+" dBm":"—"}</td><td>${this._fmtB(c.tx_bytes)}/${this._fmtB(c.rx_bytes)}</td>
          </tr>`).join("")}
        </tbody></table>
      </div>`;
  }

  _vDetailWired() {
    const clients = (this._data.clients || []).filter(c => c.wired);
    const totalTx = clients.reduce((s,c) => s + (c.tx_bytes||0), 0);
    const totalRx = clients.reduce((s,c) => s + (c.rx_bytes||0), 0);

    return `
      <button class="btn-back" data-statview="overview">← Back to Overview</button>
      <h1>🔗 Wired Clients <span class="count">${clients.length}</span></h1>
      <p class="subtitle">Devices connected via Ethernet. These have stable, high-speed connections and no signal concerns.</p>

      <div class="stat-grid">
        ${this._stat("Wired Clients", clients.length, "🔗")}
        ${this._stat("Total Upload", this._fmtB(totalTx), "⬆")}
        ${this._stat("Total Download", this._fmtB(totalRx), "⬇")}
      </div>

      <div class="card"><h2>All Wired Clients</h2>
        <table class="data-table"><thead><tr><th>MAC</th><th>Name</th><th>Vendor</th><th>IP</th><th>Category</th><th>State</th><th>Upload</th><th>Download</th></tr></thead><tbody>
          ${clients.map(c => `<tr>
            <td class="mono">${c.mac}</td><td>${c.name||"—"}</td><td>${c.vendor||"?"}</td><td class="mono">${c.ip||"—"}</td>
            <td>${c.category_icon||""} ${c.category_label||""}</td><td><span class="badge ${c.state}">${c.state}</span></td>
            <td>${this._fmtB(c.tx_bytes)}</td><td>${this._fmtB(c.rx_bytes)}</td>
          </tr>`).join("")}
        </tbody></table>
      </div>`;
  }

  _vDetailBlocked() {
    const clients = (this._data.clients || []).filter(c => c.blocked);
    const quarantined = (this._data.clients || []).filter(c => c.state === "quarantined");
    const allBlocked = [...new Map([...clients, ...quarantined].map(c=>[c.mac,c])).values()];

    return `
      <button class="btn-back" data-statview="overview">← Back to Overview</button>
      <h1>🚫 Blocked Devices <span class="count">${allBlocked.length}</span></h1>
      <p class="subtitle">Devices currently blocked on the UniFi controller or quarantined by UniFi Utopia. These devices cannot access the network.</p>

      <div class="card">
        <h2>What "Blocked" Means</h2>
        <p>A blocked device has its MAC address added to the controller's block list. It can still see your Wi-Fi network and attempt to connect, but the controller will reject the association. The device gets no IP address and cannot send or receive any traffic.</p>
        <p style="margin-top:8px">To unblock a device, enable <strong>Action Mode</strong> and click the Trust button, or call <code>unifi_utopia.unblock_device</code>.</p>
      </div>

      ${allBlocked.length === 0 ? '<div class="empty">No blocked devices. Your network is allowing all connected clients.</div>' : ''}
      ${allBlocked.map((d,i) => this._deviceCard(d, i+1)).join("")}`;
  }

  _vDetailTrusted() {
    const clients = (this._data.clients || []).filter(c => c.state === "trusted");

    return `
      <button class="btn-back" data-statview="overview">← Back to Overview</button>
      <h1>✅ Trusted Devices <span class="count">${clients.length}</span></h1>
      <p class="subtitle">Devices you have explicitly marked as trusted. They will not appear in the New Devices review queue and will be automatically unblocked if blocked.</p>

      <div class="card">
        <h2>What "Trusted" Means</h2>
        <p>A trusted device is one you recognize and want on your network. When you trust a device:</p>
        <ul style="font-size:12px;padding-left:20px;margin-top:6px;line-height:1.8">
          <li>It's removed from the New Devices review queue</li>
          <li>If it was blocked, it's automatically unblocked on the controller</li>
          <li>It stays in your trusted list across restarts</li>
          <li>It won't be flagged by suspicious traffic analysis (but still monitored)</li>
        </ul>
      </div>

      <div class="card"><h2>Category Breakdown</h2>
        <div class="cat-grid">
          ${(() => {
            const cats = {};
            clients.forEach(c => { const k = c.category_label||"Unknown"; cats[k] = (cats[k]||0)+1; });
            return Object.entries(cats).sort((a,b)=>b[1]-a[1]).map(([cat,n]) =>
              `<div class="cat-item"><span class="cat-count">${n}</span><span class="cat-label">${cat}</span></div>`
            ).join("");
          })()}
        </div>
      </div>

      <div class="card"><h2>All Trusted (${clients.length})</h2>
        <table class="data-table"><thead><tr><th>MAC</th><th>Name</th><th>Vendor</th><th>IP</th><th>Category</th><th>SSID</th><th>TX/RX</th></tr></thead><tbody>
          ${clients.map(c => `<tr>
            <td class="mono">${c.mac}</td><td>${c.name||"—"}</td><td>${c.vendor||"?"}</td><td class="mono">${c.ip||"—"}</td>
            <td>${c.category_icon||""} ${c.category_label||""}</td><td>${c.essid||"—"}</td>
            <td>${this._fmtB(c.tx_bytes)}/${this._fmtB(c.rx_bytes)}</td>
          </tr>`).join("")}
        </tbody></table>
      </div>`;
  }

  _vDetailThreats() {
    const o = this._overview;
    const suspDevices = o.suspicious_devices || [];
    const evts = o.security_events || [];
    const hotspots = o.hotspots || [];
    const cameras = (this._data.clients||[]).filter(c => c.is_camera);
    const blocked = (this._data.clients||[]).filter(c => c.blocked);

    return `
      <button class="btn-back" data-statview="overview">← Back to Overview</button>
      <h1>🐛 Threat Overview <span class="count">${o.threat_events||0} events</span></h1>
      <p class="subtitle">Security events, suspicious devices, and potential threats detected on your network.</p>

      <div class="stat-grid">
        ${this._stat("Security Events", o.threat_events||0, "🛡", o.threat_events>0?"danger":"")}
        ${this._stat("Blocked by Local-Only", o.contained_blocks_24h||0, "🔒")}
        ${this._stat("Suspicious", o.suspicious_count||0, "⚠", o.suspicious_count>0?"danger":"")}
        ${this._stat("Cameras", cameras.length, "📹", cameras.length>0?"warn":"")}
        ${this._stat("Blocked", blocked.length, "🚫")}
      </div>

      <div class="card">
        <h2>What to Watch For</h2>
        <ul style="font-size:12px;padding-left:20px;line-height:2">
          <li><strong>IDS/IPS Events</strong> — The UCG Max's built-in intrusion detection has flagged traffic patterns that match known attack signatures</li>
          <li><strong>Suspicious Devices</strong> — Scored 3+ on our heuristic analysis: randomized MAC, unknown vendor, no hostname, camera phoning home, high bandwidth on guest network</li>
          <li><strong>Cameras on Main Network</strong> — IP cameras that aren't isolated to an IoT VLAN can be used as a pivot point to reach other devices</li>
          <li><strong>Devices Phoning Home</strong> — Cameras or IoT devices making outbound connections to cloud servers (ports 34567, 6789, 32100, etc.)</li>
        </ul>
      </div>

      <div class="card"><h2>Security events, last 24 hours (${evts.length})</h2>
        <p class="subtitle">From UniFi's security log. Blocks made by UniFi Utopia's own local-only rules aren't listed here; they're counted above and show on each device.</p>
        ${evts.length ? `<table class="data-table"><thead><tr><th>When</th><th>What</th><th>Severity</th><th>Rule</th></tr></thead><tbody>
          ${evts.slice(0, 50).map(e => `<tr><td class="mono">${e.time ? new Date(e.time).toLocaleString() : "—"}</td><td>${_esc(e.msg || e.title || e.key)}</td><td>${_esc(e.inner_alert_severity || "—")}</td><td>${_esc(e.rule || e.catname || "—")}</td></tr>`).join("")}
        </tbody></table>` : "<div class=\"empty\">Nothing in UniFi's security log.</div>"}
      </div>

      ${hotspots.length ? `<div class="card warn-card"><h2>📶 Camera Wi-Fi networks (${hotspots.length})</h2>
        <p class="subtitle">Wi-Fi networks that belong to one of your cameras, or have a camera setup-network name.</p>
        <table class="data-table"><thead><tr><th>Network</th><th>Why</th><th>Signal</th><th>Channel</th><th>Security</th></tr></thead><tbody>
          ${hotspots.map(h => `<tr><td>${_esc(h.essid || "(hidden)")} <span class="mono" style="font-size:10px">${_esc(h.bssid)}</span></td>
            <td>${h.reason === "own_camera" ? `<span class="badge danger">your camera ${_esc(h.camera_name || h.camera_mac)}</span>` : "camera setup name"}</td>
            <td>${h.rssi != null ? _esc(h.rssi) + " dBm" : "—"}</td><td>${_esc(h.channel ?? "—")}</td><td>${_esc(h.security || "open")}</td></tr>`).join("")}
        </tbody></table></div>` : ""}

      <div class="card danger-card"><h2>⚠ Suspicious Devices (${suspDevices.length})</h2>
        ${suspDevices.length === 0 ? '<div class="empty">No suspicious devices — your network looks clean.</div>' : ''}
        ${suspDevices.slice(0,10).map((d,i) => {
          const flags = d.suspicion_flags||[];
          return `<div style="padding:8px 0;border-bottom:1px solid var(--divider-color,#2a2a4a)">
            <div style="display:flex;gap:8px;align-items:center;flex-wrap:wrap">
              <span class="mono" style="font-weight:600">${d.mac}</span>
              <span>${d.name||"—"}</span>
              <span style="color:var(--secondary-text-color)">${d.vendor||"?"}</span>
              <span class="badge ${d.threat_level}">${d.threat_level} (${d.suspicion_score}pts)</span>
              ${d.is_camera?'<span class="badge camera">📹</span>':""}
            </div>
            ${flags.length?`<div style="margin-top:4px;font-size:11px">${flags.map(f=>`<div>⚠ ${f}</div>`).join("")}</div>`:""}
          </div>`;
        }).join("")}
      </div>

      ${cameras.length?`<div class="card warn-card"><h2>📹 Cameras on Network (${cameras.length})</h2>
        <p class="subtitle">Every detected camera. Consider isolating these to a local-only subnet (${this._lp()}.x) to prevent phone-home traffic.</p>
        <table class="data-table"><thead><tr><th>MAC</th><th>Name</th><th>Vendor</th><th>IP</th><th>State</th><th>Blocked</th><th>TX/RX</th></tr></thead><tbody>
          ${cameras.map(c=>`<tr>
            <td class="mono">${c.mac}</td><td>${c.name||"—"}</td><td>${c.vendor||"?"}</td><td class="mono">${c.ip||"—"}</td>
            <td><span class="badge ${c.state}">${c.state}</span></td><td>${c.blocked?"🚫":""}</td>
            <td>${this._fmtB(c.tx_bytes)}/${this._fmtB(c.rx_bytes)}</td>
          </tr>`).join("")}
        </tbody></table>
      </div>`:""}

      <div class="card">
        <h2>Recommended Actions</h2>
        <ol style="font-size:12px;padding-left:20px;line-height:2">
          <li>Review all <strong>Suspicious</strong> devices — quarantine anything you don't recognize</li>
          <li>Move cameras to the <strong>Local-Only</strong> subnet (🔒 in sidebar) to block internet access</li>
          <li>Check the <strong>Port Guide</strong> (🔌 in sidebar) for phone-home port reference</li>
          <li>Enable IDS/IPS on the UCG Max if not already active (Network → Security → Threat Management)</li>
        </ol>
      </div>`;
  }

  _vDeviceList(devices, title, subtitle) {
    return `<h1>${title} <span class="count">${devices.length}</span></h1>
      <p class="subtitle">${subtitle}</p>
      ${devices.length===0?'<div class="empty">None.</div>':""}
      ${devices.map((d,i) => this._deviceCard(d, i+1)).join("")}`;
  }

  _vClients() {
    let clients = (this._data.clients || []).slice();
    if (this._filter) clients = clients.filter(c => [c.mac,c.name,c.hostname,c.vendor,c.ip,c.essid,c.state,c.category,c.category_label].filter(Boolean).join(" ").toLowerCase().includes(this._filter));
    const s = (col) => col===this._sortCol ? (this._sortAsc?" ▲":" ▼") : "";
    clients.sort((a,b) => { let va=a[this._sortCol]||"", vb=b[this._sortCol]||""; if(typeof va==="number"&&typeof vb==="number") return this._sortAsc?va-vb:vb-va; return this._sortAsc?String(va).localeCompare(String(vb)):String(vb).localeCompare(String(va)); });

    return `<h1>All Clients <span class="count">${clients.length}</span></h1>
      <input type="text" id="clientFilter" class="filter-input" placeholder="Filter..." />
      <div class="table-wrap"><table class="data-table"><thead><tr>
        <th data-sort="category">Cat${s("category")}</th>
        <th data-sort="mac">MAC${s("mac")}</th>
        <th data-sort="name">Name${s("name")}</th>
        <th data-sort="vendor">Vendor${s("vendor")}</th>
        <th data-sort="ip">IP${s("ip")}</th>
        <th data-sort="state">State${s("state")}</th>
        <th data-sort="essid">SSID${s("essid")}</th>
        <th data-sort="threat_level">Threat${s("threat_level")}</th>
        ${this._actionMode?"<th>Actions</th>":""}
      </tr></thead><tbody>
        ${clients.map(c => `<tr class="${c.suspicious?"row-suspicious":""} ${c.is_camera?"row-camera":""}">
          <td>${c.category_icon||"❓"}</td>
          <td class="mono">${c.mac}</td>
          <td>${c.name||"—"}</td>
          <td>${c.vendor||"?"}</td>
          <td class="mono">${c.ip||"—"}</td>
          <td><span class="badge ${c.state}">${c.state}</span></td>
          <td>${c.essid||"—"}</td>
          <td>${c.threat_level!=="none"?`<span class="badge ${c.threat_level}">${c.threat_level}</span>`:""}</td>
          ${this._actionMode?`<td class="actions">${this._actBtns(c.mac)}</td>`:""}
        </tr>`).join("")}
      </tbody></table></div>`;
  }

  _vIdentify() {
    // Show devices that are "unknown" category or low confidence
    const clients = (this._data.clients || []).filter(c => c.category === "unknown" || c.confidence === "low");
    const catLabels = this._overview.category_labels || {};
    const catOptions = Object.entries(catLabels).map(([k,v]) => `<option value="${k}">${v}</option>`).join("");

    return `<h1>Identify Devices <span class="count">${clients.length}</span></h1>
      <p class="subtitle">Devices that need manual identification. Set their category and optionally rename them.</p>
      ${clients.length===0?'<div class="empty">All devices identified!</div>':""}
      ${clients.map((d, i) => {
        const mid = d.mac.replace(/:/g,"");
        return `<div class="device-card ${d.suspicious?"device-suspicious":""}">
          <div class="device-header">
            <span class="device-num">#${i+1}</span>
            <span class="device-mac mono">${d.mac}</span>
            <span class="badge ${d.category}">${d.category_icon||"❓"} ${d.category_label||"Unknown"}</span>
            ${d.confidence?`<span class="conf">${d.confidence} confidence</span>`:""}
          </div>
          <div class="device-body">
            <div class="device-info">
              <div class="info-row"><span class="info-label">Name</span><span>${d.name||"—"}</span></div>
              <div class="info-row"><span class="info-label">Hostname</span><span>${d.hostname||"—"}</span></div>
              <div class="info-row"><span class="info-label">Vendor</span><span>${d.vendor||"Unknown"}</span></div>
              <div class="info-row"><span class="info-label">IP</span><span class="mono">${d.ip ? `<a href="http://${d.ip}" target="_blank" rel="noopener" class="ip-link">${d.ip}</a>` : "—"}</span></div>
              <div class="info-row"><span class="info-label">SSID</span><span>${d.essid||"—"}</span></div>
              <div class="info-row"><span class="info-label">Wired</span><span>${d.wired?"Yes":"No"}</span></div>
              <div class="info-row"><span class="info-label">Signal</span><span>${d.rssi!=null?d.rssi+" dBm":"—"}</span></div>
              <div class="info-row"><span class="info-label">TX/RX</span><span>${this._fmtB(d.tx_bytes)} / ${this._fmtB(d.rx_bytes)}</span></div>
            </div>
            <div class="id-tool">
              <div class="id-title">Set Category:</div>
              <input type="text" id="name-${mid}" class="id-name" placeholder="Device name (optional)" value="${d.name||""}" />
              <div class="id-buttons">
                ${Object.entries(catLabels).map(([k,v]) => `<button class="btn btn-cat" data-setcat="${k}" data-mac="${d.mac}">${(this._overview.category_icons||{})[k]||""} ${v}</button>`).join("")}
              </div>
            </div>
          </div>
        </div>`;
      }).join("")}
      ${this._vLearnedRules(catLabels)}`;
  }

  _vLearnedRules(catLabels) {
    const L = this._learned || {};
    const rows = [
      ...Object.entries(L.vendor_rules || {}).map(([k, c]) => ["vendor", k, `vendor contains “${k}”`, c]),
      ...Object.entries(L.hostname_rules || {}).map(([k, c]) => ["hostname", k, `hostname starts “${k}”`, c]),
      ...Object.entries(L.mac_rules || {}).map(([k, c]) => ["mac", k, `MAC starts ${k}`, c]),
      ...(L.port_rules || []).map(r => ["port", r.ports.join(","), `ports ${r.ports.join(", ")}`, r.category]),
    ];
    return `<div class="card"><h2>Learned rules <span class="count">${rows.length}</span></h2>
      <p class="subtitle">Picked up from categories you set by hand, and used for devices nothing else can identify. Fix or delete any that are wrong.</p>
      ${rows.length ? `<table class="data-table"><thead><tr><th>Rule</th><th>Category</th>${this._actionMode ? "<th></th>" : ""}</tr></thead><tbody>
        ${rows.map(([kind, key, label, cat]) => `<tr>
          <td>${_esc(label)}</td>
          <td>${this._actionMode
            ? `<select data-rulekind="${_esc(kind)}" data-rulekey="${_esc(key)}">${Object.entries(catLabels).map(([k, v]) => `<option value="${k}"${k === cat ? " selected" : ""}>${v}</option>`).join("")}</select>`
            : _esc(catLabels[cat] || cat)}</td>
          ${this._actionMode ? `<td><button class="btn" data-ruledel="${_esc(kind)}" data-rulekey="${_esc(key)}">Delete</button></td>` : ""}
        </tr>`).join("")}
      </tbody></table>` : '<div class="empty">No learned rules yet. Setting a device\'s category by hand teaches one.</div>'}
    </div>`;
  }

  async _ruleUpdate(kind, key, category) {
    // key comes from a data- attribute, which the browser has already turned
    // back from &amp; etc. into the rule's real text.
    const r = await this._ws("unifi_utopia/learned_rule_update", { kind, key, category: category ?? null });
    if (r && r.ok) { this._learned = r; this._updateMain(); }
  }

  _vCategory() {
    const cat = this._viewArg;
    const info = this._categories[cat] || {};

    // Try filtering from clients list first.
    let clients = (this._data.clients || []).filter(c => c.category === cat);

    // If no matches but category says it has items, the clients WS
    // might have failed or categories don't match. Fall back to
    // fetching from the category-specific endpoint.
    if (clients.length === 0 && info.count > 0) {
      // Show loading and fetch directly.
      if (!this._catCache) this._catCache = {};
      if (this._catCache[cat]) {
        clients = this._catCache[cat];
      } else {
        // Trigger async fetch.
        this._ws("unifi_utopia/category_clients", { category: cat }).then(r => {
          if (r && r.clients) {
            this._catCache[cat] = r.clients;
            this._updateMain();
          }
        });
        return `<h1>${info.icon||""} ${info.label||cat} <span class="count">${info.count}</span></h1>
          <div class="loading">Loading ${info.label || cat} devices...</div>`;
      }
    }

    return `<h1>${info.icon||""} ${info.label||cat} <span class="count">${clients.length}</span></h1>
      ${clients.map((d,i) => this._deviceCard(d, i+1)).join("")}
      ${clients.length===0?'<div class="empty">No devices in this category.</div>':""}`;
  }

  _vNAS() {
    const clients = this._data.clients || [];
    const o = this._overview || {};
    const ln = this._localnet || {};
    const fw = ln.firewall || {};
    const assignments = ln.assignments || {};
    const assignedMacs = new Set(Object.keys(assignments));

    // Group devices by access level.
    const internetAccess = [];    // Normal DHCP, has internet
    const localOnly = [];         // On ${this._lp()}.x, no internet
    const blocked = [];           // Quarantined / blocked on controller
    const unreviewed = [];        // State=new, no decision yet

    // Local only: assigned by Utopia, or cut off by a controller rule (the range rule).
    const isLocal = c => assignedMacs.has(c.mac.toLowerCase()) || !!c.contained_by;
    clients.forEach(c => {
      if (c.blocked || c.state === "quarantined") blocked.push(c);
      else if (isLocal(c)) localOnly.push(c);
      else if (c.state === "new") unreviewed.push(c);
      else internetAccess.push(c);
    });

    // Cameras on main network (not local-only, not blocked).
    const camerasExposed = clients.filter(c =>
      c.is_camera && !isLocal(c) && !c.containment && !c.blocked && c.state !== "quarantined"
    );

    // Risk summary.
    const risks = [];
    if (assignments && Object.keys(assignments).length > 0 && !fw.exists) risks.push({icon:"🟡", text:"Some local-only devices may not have internet blocking rules yet"});
    if (camerasExposed.length) risks.push({icon:"🟠", text:`${camerasExposed.length} camera(s) have unrestricted internet access`});
    if (unreviewed.length > 20) risks.push({icon:"🟡", text:`${unreviewed.length} devices haven't been reviewed yet`});
    const suspCount = clients.filter(c => c.suspicious).length;
    if (suspCount) risks.push({icon:"🟠", text:`${suspCount} device(s) flagged as suspicious`});

    return `
      <h1>🌐 Network Access Security</h1>
      <p class="subtitle">Complete view of which devices can reach the internet, which are local-only, and which are blocked.</p>

      ${risks.length ? `
        <div class="card danger-card">
          <h2>Action Required</h2>
          ${risks.map(r => `<div style="padding:4px 0;font-size:13px">${r.icon} ${r.text}</div>`).join("")}
        </div>
      ` : '<div class="card" style="border-color:#4caf50"><h2 style="color:#4caf50">✅ Network looks good</h2><p>No immediate access control issues found.</p></div>'}

      <div class="stat-grid">
        ${this._stat("Internet Access", internetAccess.length, "🌍", "", "detail_connected")}
        ${this._stat("Local Only", localOnly.length, "🔒")}
        ${this._stat("Blocked", blocked.length, "🚫")}
        ${this._stat("Unreviewed", unreviewed.length, "🆕", unreviewed.length > 10 ? "warn" : "", "new")}
        ${this._stat("Cameras Exposed", camerasExposed.length, "📹", camerasExposed.length > 0 ? "danger" : "")}
      </div>

      <div class="card">
        <h2>Internet Blocking</h2>
        <table class="info-table">
          <tr><td>Method</td><td><span class="badge ok">${ln.range_rule ? `Range rule: ${ln.range_rule.name || ln.range_rule.cidr}` : "Per-device traffic rules"}</span></td></tr>
          <tr><td>Status</td><td>${ln.range_rule ? `<span class="badge ok">${(ln.range_rule.covered || []).length} devices cut off</span>` : fw.blocked_count ? `<span class="badge ok">${fw.blocked_count}/${fw.total_devices} devices blocked</span>` : fw.total_devices ? '<span class="badge warn">Devices assigned but rules pending</span>' : '<span class="badge ok">No devices assigned yet</span>'}</td></tr>
        </table>
        <p style="margin-top:6px;font-size:11px;color:var(--secondary-text-color)">${ln.range_rule ? `Your controller's rule cuts all of ${ln.range_rule.cidr} off from the internet. Devices outside it that Utopia assigns get a traffic rule of their own.` : "Internet access is blocked per-device automatically when you assign a device to Local Only. Each device gets its own traffic rule on the UCG Max."}</p>
      </div>

      <div class="card">
        <h2>Access Level Summary</h2>
        <table class="data-table">
          <thead><tr><th>Level</th><th>Description</th><th>Devices</th><th>Risk</th></tr></thead>
          <tbody>
            <tr><td>🌍 Internet</td><td>Full network + internet access (normal DHCP)</td><td>${internetAccess.length}</td><td>${camerasExposed.length ? '<span class="badge warn">Cameras exposed</span>' : '<span class="badge ok">OK</span>'}</td></tr>
            <tr><td>🔒 Local Only</td><td>Network access but no internet (${this._lp()}.x)</td><td>${localOnly.length}</td><td><span class="badge ok">Isolated</span></td></tr>
            <tr><td>🚫 Blocked</td><td>Quarantined — no network access at all</td><td>${blocked.length}</td><td><span class="badge ok">Contained</span></td></tr>
            <tr><td>🆕 Unreviewed</td><td>Not yet classified — needs your decision</td><td>${unreviewed.length}</td><td>${unreviewed.length > 10 ? '<span class="badge warn">Review needed</span>' : '<span class="badge ok">OK</span>'}</td></tr>
          </tbody>
        </table>
      </div>

      ${camerasExposed.length ? `
        <div class="card warn-card">
          <h2>📹 Cameras With Internet Access (${camerasExposed.length})</h2>
          <p class="subtitle">These cameras can phone home to cloud servers. Move them to Local Only to block internet while keeping local streaming.</p>
          <table class="data-table">
            <thead><tr><th>MAC</th><th>Name</th><th>Vendor</th><th>IP</th><th>Threat</th>${this._actionMode ? '<th>Action</th>' : ''}</tr></thead>
            <tbody>
              ${camerasExposed.map(c => `<tr>
                <td class="mono">${c.mac}</td>
                <td>${c.name||"—"}</td>
                <td>${c.vendor||"?"}</td>
                <td class="mono">${c.ip||"—"}</td>
                <td>${c.threat_level !== "none" ? `<span class="badge ${c.threat_level}">${c.threat_level}</span>` : ""}</td>
                ${this._actionMode ? `<td>
                  <button class="btn btn-trust" data-localassign="${c.category||'camera'}" data-mac="${c.mac}" style="font-size:10px">🔒 Local Only</button>
                  <button class="btn btn-quarantine" data-action="quarantine" data-mac="${c.mac}" style="font-size:10px">🚫 Block</button>
                </td>` : ''}
              </tr>`).join("")}
            </tbody>
          </table>
        </div>
      ` : ''}

      <div class="card">
        <h2>🔒 Local Only Devices (${localOnly.length})</h2>
        ${localOnly.length === 0 ? '<div class="empty">No devices assigned to local-only yet. Use the Local Only view to assign devices.</div>' : `
          <table class="data-table">
            <thead><tr><th>MAC</th><th>Name</th><th>Vendor</th><th>IP</th><th>Category</th></tr></thead>
            <tbody>
              ${localOnly.map(c => {
                const a = assignments[c.mac.toLowerCase()] || {};
                return `<tr>
                  <td class="mono">${c.mac}</td>
                  <td>${c.name||"—"}</td>
                  <td>${c.vendor||"?"}</td>
                  <td class="mono">${a.ip || c.ip||"—"}</td>
                  <td>${c.category_icon||""} ${c.category_label||""}</td>
                </tr>`;
              }).join("")}
            </tbody>
          </table>
        `}
      </div>

      <div class="card">
        <h2>🚫 Blocked / Quarantined (${blocked.length})</h2>
        ${blocked.length === 0 ? '<div class="empty">No blocked devices.</div>' : `
          <table class="data-table">
            <thead><tr><th>MAC</th><th>Name</th><th>Vendor</th><th>IP</th><th>State</th>${this._actionMode ? '<th>Action</th>' : ''}</tr></thead>
            <tbody>
              ${blocked.map(c => `<tr>
                <td class="mono">${c.mac}</td>
                <td>${c.name||"—"}</td>
                <td>${c.vendor||"?"}</td>
                <td class="mono">${c.ip||"—"}</td>
                <td><span class="badge danger">${c.blocked ? "blocked" : c.state}</span></td>
                ${this._actionMode ? `<td>
                  <button class="btn btn-trust" data-action="trust" data-mac="${c.mac}" style="font-size:10px">✅ Trust</button>
                  <button class="btn btn-ignore" data-action="unblock" data-mac="${c.mac}" style="font-size:10px">Unblock</button>
                </td>` : ''}
              </tr>`).join("")}
            </tbody>
          </table>
        `}
      </div>

      <div class="card">
        <h2>How Network Access Levels Work</h2>
        <table class="data-table" style="font-size:12px">
          <thead><tr><th>Level</th><th>Internet</th><th>Local Network</th><th>How to Assign</th></tr></thead>
          <tbody>
            <tr><td>🌍 Internet (default)</td><td>✅ Yes</td><td>✅ Yes</td><td>Default for all DHCP devices (192.168.3.x)</td></tr>
            <tr><td>🔒 Local Only</td><td>🚫 No</td><td>✅ Yes</td><td>Assign in Local Only view → gets ${this._lp()}.x + firewall block</td></tr>
            <tr><td>🚫 Blocked</td><td>🚫 No</td><td>🚫 No</td><td>Quarantine or Block → controller rejects all connections</td></tr>
            <tr><td>✅ Trusted (reserved)</td><td>✅ Yes</td><td>✅ Yes</td><td>Trust + DHCP reservation in 192.168.1.x</td></tr>
          </tbody>
        </table>
        <p style="margin-top:10px;font-size:12px">
          <strong>Recommended workflow for cameras:</strong> Scan ports → review vendor/model → if it's a camera, move to <strong>Local Only</strong>.
          The camera keeps working for local RTSP/ONVIF streaming but can't phone home to Chinese cloud servers.
          If a device is actively malicious (backdoor ports, rogue DHCP), <strong>Block</strong> it entirely.
        </p>
      </div>

      ${!this._actionMode ? '<div class="ro-banner">Read-only mode — enable Action Mode in the sidebar to change device access levels</div>' : ''}`;
  }

  _hasNasDevices() {
    const cats = this._categories || {};
    return (cats["nas"] && cats["nas"].count > 0);
  }

  _getNasDevices() {
    return (this._data.clients || []).filter(c => c.category === "nas");
  }

  _vStorage() {
    const nasDevices = this._getNasDevices();

    // If no NAS from client list, try category cache.
    let devices = nasDevices;
    if (devices.length === 0 && this._catCache && this._catCache["nas"]) {
      devices = this._catCache["nas"];
    }
    if (devices.length === 0 && this._hasNasDevices()) {
      this._ws("unifi_utopia/category_clients", { category: "nas" }).then(r => {
        if (r && r.clients) {
          if (!this._catCache) this._catCache = {};
          this._catCache["nas"] = r.clients;
          this._updateMain();
        }
      });
      return `<h1>💾 Storage / NAS</h1><div class="loading">Loading NAS devices...</div>`;
    }

    // Identify UNAS vs other NAS.
    const unas = devices.filter(d => {
      const v = (d.vendor || "").toLowerCase();
      const h = (d.hostname || d.name || "").toLowerCase();
      return v.includes("ubiquiti") || h.includes("unas") || h.includes("unifi-nas");
    });
    const otherNas = devices.filter(d => !unas.includes(d));

    return `
      <h1>💾 Storage / NAS <span class="count">${devices.length}</span></h1>
      <p class="subtitle">Network-attached storage devices detected on your network.</p>

      ${unas.length ? `
        <div class="card" style="border-color:#0f9b8e">
          <h2>UniFi NAS (UNAS)</h2>
          ${unas.map(d => `
            <div style="display:flex;gap:12px;align-items:center;padding:8px 0;border-bottom:1px solid var(--divider-color,#2a2a4a)">
              <span style="font-size:28px">💾</span>
              <div>
                <div style="font-weight:600">${d.name || d.hostname || "UniFi NAS"}</div>
                <div class="mono" style="font-size:11px;color:var(--secondary-text-color)">${d.ip || "—"} • ${d.mac}</div>
                <div style="font-size:11px;color:var(--secondary-text-color)">${d.vendor || "Ubiquiti"}</div>
              </div>
            </div>
          `).join("")}

          <div style="margin-top:12px">
            <h3 style="font-size:13px;margin-bottom:8px">HA Backup to UNAS</h3>
            <p style="font-size:12px;line-height:1.6">
              The UniFi NAS can serve as your Home Assistant backup target.
            </p>
            <ol style="font-size:12px;padding-left:20px;line-height:2;margin-top:6px">
              <li>On the UNAS, create an SMB share (e.g. <code>ha-backups</code>)</li>
              <li>Create a user with write access to that share</li>
              <li>In HA, install the <strong>Samba Backup</strong> add-on (Settings → Add-ons)</li>
              <li>Configure it:
                <ul style="padding-left:16px;line-height:1.8">
                  <li>Host: <code>${unas[0]?.ip || "your-unas-ip"}</code></li>
                  <li>Share: <code>ha-backups</code></li>
                  <li>Username/Password: the user you created</li>
                </ul>
              </li>
              <li>Set a backup schedule (daily recommended)</li>
              <li>Test with a manual backup first</li>
            </ol>
          </div>

          <div style="margin-top:12px">
            <h3 style="font-size:13px;margin-bottom:8px">Network Recommendations</h3>
            <ul style="font-size:12px;padding-left:20px;line-height:2">
              <li>Keep the UNAS on your <strong>trusted network</strong> (192.168.1.x) with a reserved IP</li>
              <li>The UNAS needs internet access for firmware updates and cloud features</li>
              <li>Do <strong>NOT</strong> put it on the local-only subnet (${this._lp()}.x)</li>
              <li>Consider giving it a static IP via DHCP reservation for reliable backups</li>
            </ul>
          </div>
        </div>
      ` : ""}

      ${otherNas.length ? `
        <div class="card">
          <h2>Other NAS Devices (${otherNas.length})</h2>
          <table class="data-table">
            <thead><tr><th>Name</th><th>Vendor</th><th>IP</th><th>MAC</th><th>State</th></tr></thead>
            <tbody>
              ${otherNas.map(d => `<tr>
                <td>${d.name || d.hostname || "—"}</td>
                <td>${d.vendor || "?"}</td>
                <td class="mono">${d.ip || "—"}</td>
                <td class="mono">${d.mac}</td>
                <td><span class="badge ${d.state || "new"}">${d.state || "new"}</span></td>
              </tr>`).join("")}
            </tbody>
          </table>

          <div style="margin-top:12px">
            <h3 style="font-size:13px;margin-bottom:8px">Backup Options</h3>
            <p style="font-size:12px;line-height:1.6">
              These NAS devices can also be used for HA backups via SMB, NFS, or rsync.
              Install the <strong>Samba Backup</strong> or <strong>Remote Backup</strong> add-on in HA.
            </p>
          </div>
        </div>
      ` : ""}

      ${devices.length === 0 ? `
        <div class="card">
          <h2>No NAS Detected Yet</h2>
          <p style="font-size:12px;line-height:1.6">No devices have been categorized as NAS yet. If you have a NAS on your network, you can:</p>
          <ol style="font-size:12px;padding-left:20px;line-height:2;margin-top:6px">
            <li>Go to <strong>Identify</strong> in the sidebar</li>
            <li>Find your NAS device in the list</li>
            <li>Click the <strong>NAS / Storage</strong> category button to categorize it</li>
            <li>The system will learn the pattern and detect similar devices automatically</li>
          </ol>
          <p style="font-size:12px;margin-top:8px"><strong>Supported NAS devices:</strong> UniFi NAS (UNAS), Synology, QNAP, TrueNAS, Unraid, Western Digital MyCloud, Asustor, TerraMaster, Drobo, Buffalo LinkStation</p>
        </div>
      ` : ""}
    `;
  }

  _vNetMap() {
    const clients = this._data.clients || [];
    const o = this._overview || {};
    const h = o.health || {};
    const cats = this._categories || {};
    const ln = this._localnet || {};
    const assignments = ln.assignments || {};
    const assignedMacs = new Set(Object.keys(assignments));

    // Group by subnet.
    const trusted = clients.filter(c => c.ip && c.ip.startsWith("192.168.1."));
    const localOnly = clients.filter(c => c.ip && c.ip.startsWith(this._lp() + "."));
    const dhcp = clients.filter(c => c.ip && c.ip.startsWith("192.168.3."));
    const other = clients.filter(c => c.ip && !c.ip.startsWith("192.168.1.") && !c.ip.startsWith(this._lp() + ".") && !c.ip.startsWith("192.168.3."));

    // Category counts per zone.
    const countCats = (list) => {
      const m = {};
      list.forEach(c => { const k = c.category_icon || "❓"; m[k] = (m[k]||0)+1; });
      return Object.entries(m).map(([i,n]) => `${i}${n}`).join(" ");
    };

    // Build SVG network diagram.
    const svgW = 800, svgH = 520;

    return `
      <h1>🗺 Network Map</h1>
      <p class="subtitle">Visual layout of your network — devices grouped by subnet and access level.</p>

      <div class="netmap-container">
        <svg viewBox="0 0 ${svgW} ${svgH}" xmlns="http://www.w3.org/2000/svg" class="netmap-svg">
          <defs>
            <linearGradient id="grd1" x1="0%" y1="0%" x2="100%" y2="100%">
              <stop offset="0%" stop-color="#0f9b8e" stop-opacity="0.15"/>
              <stop offset="100%" stop-color="#0f9b8e" stop-opacity="0.05"/>
            </linearGradient>
            <linearGradient id="grd2" x1="0%" y1="0%" x2="100%" y2="100%">
              <stop offset="0%" stop-color="#e94560" stop-opacity="0.12"/>
              <stop offset="100%" stop-color="#e94560" stop-opacity="0.04"/>
            </linearGradient>
            <linearGradient id="grd3" x1="0%" y1="0%" x2="100%" y2="100%">
              <stop offset="0%" stop-color="#42a5f5" stop-opacity="0.12"/>
              <stop offset="100%" stop-color="#42a5f5" stop-opacity="0.04"/>
            </linearGradient>
            <filter id="shadow"><feDropShadow dx="0" dy="2" stdDeviation="3" flood-opacity="0.3"/></filter>
          </defs>

          <!-- Internet cloud -->
          <ellipse cx="400" cy="45" rx="90" ry="30" fill="#1a1a2e" stroke="#e94560" stroke-width="2" filter="url(#shadow)"/>
          <text x="400" y="50" text-anchor="middle" fill="#e94560" font-size="14" font-weight="bold">🌍 Internet</text>

          <!-- Router -->
          <rect x="330" y="95" width="140" height="50" rx="10" fill="#16213e" stroke="#0f9b8e" stroke-width="2" filter="url(#shadow)"/>
          <text x="400" y="118" text-anchor="middle" fill="#0f9b8e" font-size="12" font-weight="bold">🌐 UCG Max</text>
          <text x="400" y="135" text-anchor="middle" fill="#888" font-size="9">${h.hostname || "192.168.1.1"}</text>

          <!-- Connection: Internet to Router -->
          <line x1="400" y1="75" x2="400" y2="95" stroke="#e94560" stroke-width="2" stroke-dasharray="6,3"/>

          <!-- Connection lines: Router to zones -->
          <line x1="350" y1="145" x2="140" y2="190" stroke="#4caf50" stroke-width="2"/>
          <line x1="400" y1="145" x2="400" y2="190" stroke="#e94560" stroke-width="2"/>
          <line x1="450" y1="145" x2="660" y2="190" stroke="#42a5f5" stroke-width="2"/>

          <!-- Zone 1: Trusted (192.168.1.x) -->
          <rect x="20" y="190" width="240" height="${Math.max(180, 100 + trusted.length * 4)}" rx="12" fill="url(#grd1)" stroke="#4caf50" stroke-width="1.5"/>
          <text x="140" y="215" text-anchor="middle" fill="#4caf50" font-size="13" font-weight="bold">✅ Trusted — 192.168.1.x</text>
          <text x="140" y="233" text-anchor="middle" fill="#888" font-size="10">Reserved IPs • Full Internet</text>
          <text x="140" y="253" text-anchor="middle" fill="#ccc" font-size="22" font-weight="bold">${trusted.length}</text>
          <text x="140" y="268" text-anchor="middle" fill="#888" font-size="10">devices</text>
          <text x="140" y="290" text-anchor="middle" fill="#aaa" font-size="10">${countCats(trusted)}</text>

          <!-- Zone 2: Local Only (${this._lp()}.x) -->
          <rect x="280" y="190" width="240" height="${Math.max(180, 100 + localOnly.length * 4)}" rx="12" fill="url(#grd2)" stroke="#e94560" stroke-width="1.5"/>
          <text x="400" y="215" text-anchor="middle" fill="#e94560" font-size="13" font-weight="bold">🔒 Local Only — ${this._lp()}.x</text>
          <text x="400" y="233" text-anchor="middle" fill="#888" font-size="10">Reserved IPs • NO Internet</text>
          <text x="400" y="253" text-anchor="middle" fill="#ccc" font-size="22" font-weight="bold">${localOnly.length}</text>
          <text x="400" y="268" text-anchor="middle" fill="#888" font-size="10">devices</text>
          <text x="400" y="290" text-anchor="middle" fill="#aaa" font-size="10">${countCats(localOnly)}</text>
          <!-- Firewall icon -->
          <text x="400" y="175" text-anchor="middle" fill="#e94560" font-size="16">🛡</text>

          <!-- Zone 3: DHCP (192.168.3.x) -->
          <rect x="540" y="190" width="240" height="${Math.max(180, 100 + dhcp.length * 4)}" rx="12" fill="url(#grd3)" stroke="#42a5f5" stroke-width="1.5"/>
          <text x="660" y="215" text-anchor="middle" fill="#42a5f5" font-size="13" font-weight="bold">📱 DHCP — 192.168.3.x</text>
          <text x="660" y="233" text-anchor="middle" fill="#888" font-size="10">Dynamic IPs • Full Internet</text>
          <text x="660" y="253" text-anchor="middle" fill="#ccc" font-size="22" font-weight="bold">${dhcp.length}</text>
          <text x="660" y="268" text-anchor="middle" fill="#888" font-size="10">devices</text>
          <text x="660" y="290" text-anchor="middle" fill="#aaa" font-size="10">${countCats(dhcp)}</text>

          <!-- Blocked indicator on local-only zone -->
          <line x1="395" y1="160" x2="395" y2="190" stroke="#e94560" stroke-width="2"/>
          <line x1="405" y1="160" x2="405" y2="190" stroke="#e94560" stroke-width="2"/>
          <line x1="388" y1="170" x2="412" y2="170" stroke="#e94560" stroke-width="2"/>

          <!-- Legend -->
          <rect x="20" y="${svgH - 60}" width="760" height="50" rx="8" fill="#16213e" stroke="#2a2a4a" stroke-width="1"/>
          <circle cx="50" cy="${svgH - 35}" r="6" fill="#4caf50"/><text x="62" y="${svgH - 31}" fill="#aaa" font-size="10">Internet Access</text>
          <circle cx="200" cy="${svgH - 35}" r="6" fill="#e94560"/><text x="212" y="${svgH - 31}" fill="#aaa" font-size="10">No Internet (Blocked)</text>
          <circle cx="380" cy="${svgH - 35}" r="6" fill="#42a5f5"/><text x="392" y="${svgH - 31}" fill="#aaa" font-size="10">Dynamic / Unmanaged</text>
          <text x="560" y="${svgH - 31}" fill="#666" font-size="10">Total: ${clients.length} devices</text>
        </svg>
      </div>

      <div class="card">
        <h2>Zone Details</h2>
        <table class="data-table">
          <thead><tr><th>Zone</th><th>Subnet</th><th>IP Type</th><th>Internet</th><th>Devices</th><th>Cameras</th></tr></thead>
          <tbody>
            <tr>
              <td>✅ Trusted</td><td class="mono">192.168.1.0/24</td><td>Reserved</td>
              <td><span class="badge ok">Yes</span></td><td>${trusted.length}</td>
              <td>${trusted.filter(c=>c.is_camera).length}</td>
            </tr>
            <tr>
              <td>🔒 Local Only</td><td class="mono">${this._lcidr()}</td><td>Reserved</td>
              <td><span class="badge danger">Blocked</span></td><td>${localOnly.length}</td>
              <td>${localOnly.filter(c=>c.is_camera).length}</td>
            </tr>
            <tr>
              <td>📱 DHCP</td><td class="mono">192.168.3.0/24</td><td>Dynamic</td>
              <td><span class="badge ok">Yes</span></td><td>${dhcp.length}</td>
              <td>${dhcp.filter(c=>c.is_camera).length}</td>
            </tr>
            ${other.length ? `<tr>
              <td>❓ Other</td><td class="mono">Various</td><td>Mixed</td>
              <td>—</td><td>${other.length}</td>
              <td>${other.filter(c=>c.is_camera).length}</td>
            </tr>` : ""}
          </tbody>
        </table>
      </div>

      ${trusted.filter(c=>c.is_camera).length ? `
        <div class="card warn-card">
          <h2>⚠ Cameras on Trusted Network</h2>
          <p class="subtitle">${trusted.filter(c=>c.is_camera).length} camera(s) are on the trusted subnet with full internet access. Consider moving them to Local Only.</p>
          <table class="data-table">
            <thead><tr><th>MAC</th><th>Name</th><th>Vendor</th><th>IP</th></tr></thead>
            <tbody>${trusted.filter(c=>c.is_camera).map(c => `<tr>
              <td class="mono">${c.mac}</td><td>${c.name||"—"}</td><td>${c.vendor||"?"}</td><td class="mono">${c.ip}</td>
            </tr>`).join("")}</tbody>
          </table>
        </div>
      ` : ""}

      ${dhcp.filter(c=>c.is_camera).length ? `
        <div class="card danger-card">
          <h2>🚨 Cameras on DHCP (Unsecured)</h2>
          <p class="subtitle">${dhcp.filter(c=>c.is_camera).length} camera(s) are on the DHCP pool with full internet. They can phone home freely.</p>
          <table class="data-table">
            <thead><tr><th>MAC</th><th>Name</th><th>Vendor</th><th>IP</th></tr></thead>
            <tbody>${dhcp.filter(c=>c.is_camera).map(c => `<tr>
              <td class="mono">${c.mac}</td><td>${c.name||"—"}</td><td>${c.vendor||"?"}</td><td class="mono">${c.ip}</td>
            </tr>`).join("")}</tbody>
          </table>
        </div>
      ` : ""}
    `;
  }

  _vLocalNet() {
    const ln = this._localnet || {};
    const assignments = ln.assignments || {};
    const ranges = ln.ranges || [];
    const fw = ln.firewall || {};
    const assignArr = Object.entries(assignments);
    const catLabels = this._overview.category_labels || {};
    const catIcons = this._overview.category_icons || {};
    const A = this._actionMode;
    const rr = ln.range_rule;
    const pd = ln.per_device || {};
    const cr = ln.create_rule || {};
    const cands = ln.candidates || [];
    const movesBy = ln.moves || {};
    const moves = Object.values(movesBy).sort((a, b) => this._lnTime(b.started) - this._lnTime(a.started));
    const drift = ln.drift || [];
    const plural = (n, w) => `${n} ${w}${n === 1 ? "" : "s"}`;
    const hint = (t) => `<div style="font-size:10px;color:var(--secondary-text-color);margin-top:6px">${t}</div>`;

    // 1. Internet blocking: the range rule first, per-device rules as the fallback.
    let blocking;
    if (rr) {
      const exc = rr.exceptions || [];
      const cov = rr.covered || [];
      const cs = { holding: ["ok", "blocked attempts"], quiet: ["ok", "quiet"], leaking: ["danger", "NOT contained"] };
      blocking = `<div class="card">
        <h2>Internet Blocking</h2>
        <table class="info-table">
          <tr><td>Range rule</td><td><strong>${rr.name || "—"}</strong>${rr.rule_index != null ? ` (${rr.source === "firewall_policy" ? "policy" : "rule"} ${rr.rule_index})` : ""}</td></tr>
          <tr><td>Blocks</td><td><span class="mono">${rr.cidr || this._lcidr()}</span> from the internet</td></tr>
          <tr><td>Exceptions</td><td>${exc.length ? exc.map(e => `${e.name || "—"} <span class="mono">${e.address || ""}</span>`).join("<br>") : "None"}</td></tr>
        </table>
        ${cov.length ? `<details id="lnCovered"${this._lnCoveredOpen ? " open" : ""}><summary><strong>${plural(cov.length, "device")} cut off</strong></summary>
          <table class="data-table"><thead><tr><th>Name</th><th>IP</th><th>Category</th><th>Internet</th></tr></thead><tbody>
            ${cov.map(c => { const b = cs[c.containment]; return `<tr>
              <td>${c.name || `<span class="mono">${c.mac}</span>`}</td>
              <td class="mono">${c.ip || "—"}</td>
              <td>${c.category_label || "—"}</td>
              <td>${b ? `<span class="badge ${b[0]}">${b[1]}</span>` : "—"}</td>
            </tr>`; }).join("")}
          </tbody></table></details>` : '<p style="margin-top:8px">No devices in that range right now.</p>'}
        <p style="margin-top:6px;font-size:11px">Per-device rules (fallback): ${plural(pd.count || 0, "\"UB:\" rule")} for ${plural(pd.total || 0, "device")} Utopia assigned.</p>
        <p style="margin-top:6px;font-size:11px;color:var(--secondary-text-color)">The range rule cuts off every device in ${rr.cidr || this._lcidr()}, whoever put it there. Per-device rules only cover devices Utopia assigned.</p>
      </div>`;
    } else {
      const sug = cr.suggested_exceptions || [];
      blocking = `<div class="card">
        <h2>Internet Blocking</h2>
        <table class="info-table">
          <tr><td>Method</td><td>Per-device traffic rules on the controller</td></tr>
          <tr><td>Status</td><td>${fw.blocked_count ? `<span class="badge ok">${fw.blocked_count}/${fw.total_devices} devices blocked</span>` : fw.total_devices ? '<span class="badge warn">Rules pending</span>' : '<span class="badge ok">No devices assigned yet</span>'}</td></tr>
        </table>
        ${fw.total_devices && fw.blocked_count < fw.total_devices ? '<button class="btn" data-ensureFw="1">Create Missing Rules</button>' : ""}
        <p style="margin-top:6px;font-size:11px;color:var(--secondary-text-color)">No range rule blocks ${this._lcidr()}. Each device Utopia assigns gets its own "UB:" traffic rule. Other devices in ${this._lp()}.x can still reach the internet.</p>
        ${cr.possible ? `<div class="ln-offer">
          <h3 style="font-size:13px;margin-bottom:6px">Create a range rule</h3>
          <p>Adds a rule on the controller that drops all of <span class="mono">${cr.cidr}</span> from the internet. Every device in that range is cut off, not only the ones Utopia assigned. Ticked devices get an accept rule above it and stay online.</p>
          ${sug.map(s => `<label class="ln-check"><input type="checkbox" data-lnexc="${s.ip}"${this._lnExcOff.has(s.ip) ? "" : " checked"} /> ${s.name || "—"} <span class="mono">${s.ip}</span> <span class="conf">${s.reason || ""}</span></label>`).join("")}
          ${A ? '<button class="btn btn-local" style="margin-top:8px" data-lncreaterule="1">Create range rule</button>' : hint("Enable Action Mode to create it")}
        </div>` : ""}
      </div>`;
    }

    // 2. Problem devices outside the local range.
    const problems = `<div class="card">
      <h2>Problem devices <span class="count">${cands.length}</span></h2>
      <p class="subtitle">Devices outside ${this._lp()}.x that should be local only. Approving a move gives the device an address in ${this._lp()}.x.</p>
      ${cands.length === 0 ? `<div class="empty">No problem devices outside ${this._lp()}.x.</div>` : cands.map(c => {
        const busy = movesBy[c.mac] && LN_ACTIVE.includes(movesBy[c.mac].status);
        return `<div class="device-card" style="padding:10px;margin-bottom:6px">
          <div style="display:flex;align-items:center;gap:8px;flex-wrap:wrap">
            <strong>${c.name || c.mac}</strong>
            <span class="mono">${c.ip || "—"}</span>
            <span style="color:var(--secondary-text-color)">${c.vendor || "?"}</span>
            <span class="badge ${c.category}">${c.category_icon || ""} ${c.category_label || ""}</span>
            <span class="badge ${c.priority}">${c.priority} priority</span>
          </div>
          ${(c.reasons || []).length ? `<ul class="ln-list">${c.reasons.map(r => `<li>${r}</li>`).join("")}</ul>` : ""}
          <div style="font-size:11px;margin-top:4px">Moves to <span class="mono">${c.target_ip || "—"}</span></div>
          ${busy ? '<div style="margin-top:6px"><span class="badge warn">moving</span></div>'
            : A ? `<div style="margin-top:6px"><button class="btn btn-local" data-localassign="${c.category || "iot"}" data-mac="${c.mac}">Approve move</button></div>`
            : hint("Enable Action Mode to move")}
        </div>`;
      }).join("")}
    </div>`;

    // 3. Moves, newest first.
    const ms = { moving: ["warn", "moving"], waiting: ["warn", "waiting"], done: ["ok", "done"], failed: ["danger", "failed"], putting_back: ["warn", "putting back"], put_back: ["", "put back"] };
    const movesCard = moves.length ? `<div class="card">
      <h2>Moves <span class="count">${moves.length}</span></h2>
      ${moves.map(m => {
        const st = ms[m.status] || ["", m.status || "?"];
        const t = this._lnTime(m.started);
        const u = m.unreachable;
        const cb = m.contained_by && typeof m.contained_by === "object" ? m.contained_by.name : m.contained_by;
        return `<div class="device-card" style="padding:10px;margin-bottom:6px">
          <div style="display:flex;align-items:center;gap:8px;flex-wrap:wrap">
            <strong>${m.name || m.mac}</strong>
            <span class="mono">${m.old_ip || "?"} → ${m.new_ip || "?"}</span>
            <span class="badge ${st[0]}">${st[1]}</span>
            ${t ? `<span class="conf">${new Date(t).toLocaleString()}</span>` : ""}
          </div>
          ${m.message ? `<div style="font-size:11px;margin-top:4px">${m.message}</div>` : ""}
          ${m.status === "done" && cb ? `<div style="font-size:11px;margin-top:4px">Internet blocked by ${cb}</div>` : ""}
          ${u ? `<div class="ln-alert"><strong>Can't reach it.</strong> Look for MAC <span class="mono">${u.mac || m.mac}</span>; it should be on <span class="mono">${u.expected_ip || m.new_ip || "?"}</span>.${u.how ? `<br>${u.how}` : ""}</div>` : ""}
          ${m.status === "done" ? '<div style="font-size:11px;margin-top:4px"><strong>Update Blue Iris or any recorder to the new IP.</strong></div>' : ""}
          ${A && m.can_put_back ? `<div style="margin-top:6px"><button class="btn btn-ignore" data-lnputback="${m.mac}">Put back</button></div>` : ""}
        </div>`;
      }).join("")}
    </div>` : "";

    // 4. Reservations where Utopia and the controller disagree.
    const driftCard = drift.length ? `<div class="card warn-card">
      <h2>Out of step with the controller <span class="count">${drift.length}</span></h2>
      <p class="subtitle">Utopia's record and the controller disagree on these addresses. Utopia now follows the controller.</p>
      <table class="data-table"><thead><tr><th>Device</th><th>Utopia had</th><th>Controller has</th></tr></thead><tbody>
        ${drift.map(d => `<tr>
          <td>${d.name ? `${d.name} ` : ""}<span class="mono">${d.mac}</span></td>
          <td class="mono">${d.utopia_ip || "—"}</td>
          <td class="mono">${d.controller_ip || "none"}</td>
        </tr>`).join("")}
      </tbody></table>
    </div>` : "";

    return `<h1>🔒 Local-Only Network</h1>
      <p class="subtitle">Devices on ${this._lp()}.x have no internet access. They work locally only.</p>

      ${blocking}
      ${problems}
      ${movesCard}
      ${driftCard}

      <div class="card">
        <h2>IP Range Allocation</h2>
        <table class="data-table"><thead><tr><th>Category</th><th>Range</th><th>Used</th><th>Available</th></tr></thead><tbody>
          ${ranges.map(r => `<tr>
            <td>${catIcons[r.category]||''} ${catLabels[r.category]||r.category}</td>
            <td class="mono">${r.range}</td>
            <td>${r.used}</td>
            <td>${r.available}</td>
          </tr>`).join('')}
        </tbody></table>
      </div>

      <div class="card">
        <h2>Current Assignments <span class="count">${assignArr.length}</span></h2>
        ${assignArr.length === 0 ? '<div class="empty">No local-only assignments yet.</div>' : `
          <table class="data-table"><thead><tr><th>MAC</th><th>IP</th><th>Category</th><th>Name</th>${this._actionMode?'<th>Remove</th>':''}</tr></thead><tbody>
            ${assignArr.map(([mac, info]) => `<tr>
              <td class="mono">${mac}</td>
              <td class="mono">${info.ip}</td>
              <td>${catIcons[info.category]||''} ${catLabels[info.category]||info.category}</td>
              <td>${info.name||'—'}</td>
              ${this._actionMode?`<td><button class="btn btn-quarantine" data-localremove="1" data-mac="${mac}">Remove</button></td>`:''}
            </tr>`).join('')}
          </tbody></table>
        `}
      </div>

      <div class="card">
        <h2>Check IP Availability</h2>
        <div style="display:flex;gap:8px;align-items:center;margin-bottom:12px">
          <input type="text" id="checkIpInput" class="filter-input" placeholder="e.g. ${this._lp()}.35" style="width:200px;margin:0" />
          <button class="btn btn-scan" id="checkIpBtn">🔍 Check</button>
        </div>
        <div id="checkIpResult"></div>
      </div>

      <div class="card">
        <h2>Setup Guide</h2>
        <p>This system manages the <strong>${this._lcidr()}</strong> subnet on your flat network. Devices in ${this._lp()}.x are kept off the internet in one of two ways:</p>
        <ol style="font-size:12px;padding-left:20px;margin-top:4px;line-height:1.8">
          <li><strong>Range rule</strong>: one controller firewall rule drops all of ${this._lcidr()} from the internet. Accept rules above it (a NAS, say) keep chosen devices online.</li>
          <li><strong>Per-device rules</strong> (fallback): a "UB: &lt;mac&gt; local-only" traffic rule for each device Utopia assigns.</li>
        </ol>
        <p style="margin-top:8px"><strong>How a move works:</strong></p>
        <ol style="font-size:12px;padding-left:20px;margin-top:4px;line-height:1.8">
          <li>Enable <strong>Action Mode</strong> in the sidebar</li>
          <li>Under <strong>Problem devices</strong>, click <strong>Approve move</strong></li>
          <li>Check the steps, enter the camera login if asked, and click <strong>Move</strong></li>
          <li>The device gets a reserved IP in its category range (e.g. cameras → .30-.50); progress shows under <strong>Moves</strong></li>
          <li>Update Blue Iris or any recorder to the new IP. Utopia doesn't change them.</li>
          <li>The device can still talk locally (RTSP, ONVIF, etc.) but cannot reach the internet</li>
          <li><strong>Put back</strong> restores the old IP</li>
        </ol>
        <p style="margin-top:8px;font-size:11px;color:var(--secondary-text-color)">
          IP ranges are configurable. Default layout: cameras .30-.50, ESPHome .51-.70, lights .71-.90, speakers .91-.100, IoT .101-.120, streaming .121-.130, printers .131-.140, gaming .141-.150, crypto .151-.160, NAS .161-.170, HA .171-.180, networking .181-.190, computers .191-.210, phones .211-.220, tablets .221-.230.
        </p>
      </div>`;
  }

  _vMining() {
    const rigs = (this._miners && this._miners.rigs) || [];
    const s = (this._miners && this._miners.summary) || {};
    const fmtHr = hs => {
      if (!hs) return "—";
      if (hs >= 1e12) return (hs/1e12).toFixed(2) + " TH/s";
      if (hs >= 1e9)  return (hs/1e9).toFixed(2) + " GH/s";
      if (hs >= 1e6)  return (hs/1e6).toFixed(2) + " MH/s";
      if (hs >= 1e3)  return (hs/1e3).toFixed(2) + " kH/s";
      return Math.round(hs) + " H/s";
    };
    const profit = s.profit_usd_day || 0;
    const profitClass = profit > 0 ? "ok" : profit < 0 ? "danger" : "medium";

    let body;
    if (!rigs.length) {
      body = `<div class="card"><h2>No miners discovered</h2>
        <p>Detection runs on every coordinator poll and triggers when:</p>
        <ul>
          <li>The port scanner tags a device as <strong>crypto</strong> (cgminer 4028, Antminer web 8081, Stratum, blockchain P2P)</li>
          <li>The vendor OUI matches a known ASIC brand (<strong>Goldshell</strong>, Bitmain, MicroBT, Canaan, Innosilicon, IceRiver)</li>
        </ul>
        <p>If a rig is missing, run <strong>Quantify Unknown Devices</strong> from the Overview tab to populate the port-scan cache.</p>
      </div>`;
    } else {
      body = `
        <div class="stat-grid">
          ${this._stat("Rigs", s.rig_count || 0, "⛏")}
          ${this._stat("Reachable", `${s.reachable || 0} / ${s.rig_count || 0}`, "📡")}
          ${this._stat("Hashrate", fmtHr(s.total_hashrate_hs), "⚡")}
          ${this._stat("Power", `${s.total_power_w || 0} W`, "🔌")}
          ${this._stat("Revenue/day", `$${(s.revenue_usd_day || 0).toFixed(2)}`, "💵")}
          ${this._stat("Cost/day", `$${(s.cost_usd_day || 0).toFixed(2)}`, "💸")}
          ${this._stat("Net profit/day", `$${profit.toFixed(2)}`, profit >= 0 ? "📈" : "📉", profitClass)}
        </div>

        <div class="card">
          <h2>Discovered Rigs</h2>
          <p class="subtitle">Electricity priced at <strong>$${(s.electricity_usd_per_kwh || 0.08).toFixed(2)}/kWh</strong>. Live profitability uses minerstat.com prices (10-min cache). Power marked <em>(rated)</em> is the manufacturer spec — Goldshell rigs don't report wall power.</p>
          <div class="table-wrap"><table class="data-table">
            <thead><tr>
              <th>IP</th><th>Model</th><th>API</th><th>Coin</th><th>Hashrate</th><th>Temp</th><th>Power</th>
              <th>Rev/day</th><th>Cost/day</th><th>Profit/day</th>
            </tr></thead>
            <tbody>
              ${rigs.map(r => {
                const reach = r.reachable ? "" : ' <span class="badge danger">no API</span>';
                const temp = (r.extras && r.extras.temp_c) ? r.extras.temp_c + "°C" : "—";
                const powerSrc = r.power_source === "rated" ? ' <span class="conf">(rated)</span>' : "";
                const apiBadge = r.source === "goldshell" ? '<span class="badge ok">goldshell</span>'
                              : r.source === "cgminer" ? '<span class="badge ok">cgminer</span>'
                              : "—";
                const pc = (r.profit_usd_day || 0) >= 0 ? "" : "row-warn";
                return `<tr class="${pc}">
                  <td class="mono">${r.ip ? `<a href="http://${r.ip}" target="_blank" rel="noopener" class="ip-link">${r.ip}</a>` : "—"}</td>
                  <td>${r.model || "—"}${reach}</td>
                  <td>${apiBadge}</td>
                  <td>${r.coin || "—"}</td>
                  <td>${r.hashrate_display || "—"}</td>
                  <td>${temp}</td>
                  <td>${r.power_w || 0} W${powerSrc}</td>
                  <td>$${(r.revenue_usd_day || 0).toFixed(2)}</td>
                  <td>$${(r.cost_usd_day || 0).toFixed(2)}</td>
                  <td><strong>$${(r.profit_usd_day || 0).toFixed(2)}</strong></td>
                </tr>`;
              }).join("")}
            </tbody>
          </table></div>
        </div>`;
    }

    return `<h1>⛏ Crypto Miner Profitability</h1>${body}`;
  }

  _vPorts() {
    return `<h1>Port & Protocol Guide</h1>
      <div class="card danger-card"><h2>📹 Camera Phone-Home (RED FLAG)</h2><table class="data-table"><thead><tr><th>Port</th><th>Protocol</th><th>Meaning</th></tr></thead><tbody>
        <tr class="row-danger"><td>34567</td><td>XMEye</td><td>Chinese DVR phoning home</td></tr>
        <tr class="row-danger"><td>34568</td><td>XMEye Media</td><td>DVR sending video to China</td></tr>
        <tr class="row-danger"><td>9530</td><td>Dahua</td><td>Dahua debug/backdoor</td></tr>
        <tr class="row-danger"><td>6789</td><td>P2P Cloud</td><td>Camera calling home</td></tr>
        <tr class="row-danger"><td>32100</td><td>Reolink P2P</td><td>Reolink cloud</td></tr>
        <tr class="row-danger"><td>19000</td><td>EZVIZ</td><td>EZVIZ/Hikvision cloud</td></tr>
      </tbody></table></div>
      <div class="card"><h2>📹 Camera Ports</h2><table class="data-table"><thead><tr><th>Port</th><th>Protocol</th><th>Meaning</th></tr></thead><tbody>
        <tr><td>554</td><td>RTSP</td><td>Live video stream</td></tr><tr><td>8000</td><td>Hikvision</td><td>SDK management</td></tr><tr><td>37777</td><td>Dahua</td><td>DVR connection</td></tr>
      </tbody></table></div>
      <div class="card warn-card"><h2>⚠ Risky</h2><table class="data-table"><thead><tr><th>Port</th><th>Protocol</th><th>Meaning</th></tr></thead><tbody>
        <tr class="row-warn"><td>23</td><td>Telnet</td><td>Insecure access — backdoor</td></tr><tr class="row-warn"><td>21</td><td>FTP</td><td>Insecure file transfer</td></tr><tr class="row-warn"><td>445</td><td>SMB</td><td>File sharing — lateral movement</td></tr><tr class="row-warn"><td>1900</td><td>UPnP</td><td>Auto-open firewall</td></tr>
      </tbody></table></div>`;
  }

  // ── Components ────────────────────────────────────────────────────
  _stat(l,v,i,t="",click="") { return `<div class="stat-card ${t} ${click?"clickable":""}" ${click?`data-statview="${click}"`:``}><div class="stat-icon">${i}</div><div class="stat-value">${v}</div><div class="stat-label">${l}</div></div>`; }

  _deviceCard(d, num) {
    const flags = d.suspicion_flags||[]; const dpi = d.dpi||{}; const cats = dpi.top_categories||[];
    const scan = this._scanCache[d.mac.toLowerCase()] || null;
    const mid = d.mac.replace(/:/g,"");

    let scanHtml = "";
    if (scan && scan.status === "complete") {
      const op = scan.open_ports || [];
      const pd = scan.port_details || [];
      const w = scan.warnings || [];
      const rec = scan.recommendations || [];
      scanHtml = `
        <div class="scan-result">
          <div class="scan-header">
            <span class="scan-title">🔍 Port Scan Results</span>
            <span class="badge ${scan.guess_risk==="critical"?"danger":scan.guess_risk==="high"?"danger":scan.guess_risk==="medium"?"medium":"ok"}">${scan.guess_risk} risk</span>
            <span class="badge ${scan.guess_category}">${scan.guess_category}</span>
            <span class="conf">${scan.guess_confidence} confidence</span>
          </div>
          <div class="scan-guess">${scan.guess_description}</div>
          <div class="scan-ports">
            <div class="scan-subtitle">${op.length} open port${op.length!==1?"s":""}</div>
            ${pd.length?`<table class="dpi-table">
              <tr><th>Port</th><th>Service</th><th>Type</th>${this._actionMode?"<th></th>":""}</tr>
              ${pd.map(p => `<tr class="${p.group.includes("insecure")||p.group.includes("backdoor")||p.group.includes("xmeye")?"row-danger":p.group.includes("cloud")?"row-warn":""}">
                <td>${_esc(p.port)}</td><td>${_esc(p.name)}</td><td>${_esc(p.group)}</td>
                ${this._actionMode?`<td><button class="btn-port-block" data-blockport="${_esc(p.port)}" data-blockmac="${_esc(d.mac)}">Block</button></td>`:""}
              </tr>`).join("")}
            </table>`:"<div>No ports responded.</div>"}
          </div>
          ${w.length?`<div class="scan-warnings"><div class="flags-title">⚠ Warnings:</div>${w.map(x=>`<div class="flag-item" style="color:#e94560">🔴 ${x}</div>`).join("")}</div>`:""}
          ${rec.length?`<div class="scan-recs"><div class="scan-subtitle">Recommendations:</div>${rec.map(x=>`<div class="flag-item">💡 ${x}</div>`).join("")}</div>`:""}
        </div>`;
    }

    return `<div class="device-card ${d.suspicious?"device-suspicious":""} ${d.is_camera?"device-camera":""}">
      <div class="device-header">
        <span class="device-num">#${num}</span>
        <span class="device-mac mono">${d.mac}</span>
        <span class="badge ${d.category}">${d.category_icon||"❓"} ${d.category_label||""}</span>
        ${d.is_camera?'<span class="badge camera">📹 CAM</span>':""}
        ${d.suspicious?`<span class="badge ${d.threat_level}">${d.threat_level.toUpperCase()}</span>`:""}
        <span class="badge ${d.state}">${d.state}</span>
      </div>
      <div class="device-body">
        <div class="device-info">
          <div class="info-row"><span class="info-label">Name</span><span>${d.name||"—"}</span></div>
          <div class="info-row"><span class="info-label">Vendor</span><span>${d.vendor||"Unknown"}</span></div>
          <div class="info-row"><span class="info-label">IP</span><span class="mono">${d.ip ? `<a href="http://${d.ip}" target="_blank" rel="noopener" class="ip-link">${d.ip}</a>` : "—"}</span></div>
          <div class="info-row"><span class="info-label">SSID</span><span>${d.essid||"—"}</span></div>
          <div class="info-row"><span class="info-label">Signal</span><span>${d.rssi!=null?d.rssi+" dBm":"—"}</span></div>
          <div class="info-row"><span class="info-label">TX/RX</span><span>${this._fmtB(d.tx_bytes)} / ${this._fmtB(d.rx_bytes)}</span></div>
          ${d.onvif_manufacturer?`<div class="info-row"><span class="info-label">Make</span><span><strong>${d.onvif_manufacturer}</strong></span></div>`:""}
          ${d.onvif_model?`<div class="info-row"><span class="info-label">Model</span><span><strong>${d.onvif_model}</strong></span></div>`:""}
          ${d.onvif_firmware?`<div class="info-row"><span class="info-label">Firmware</span><span>${d.onvif_firmware}</span></div>`:""}
          ${d.onvif_serial?`<div class="info-row"><span class="info-label">Serial</span><span class="mono">${d.onvif_serial}</span></div>`:""}
        </div>
        ${d.manual_category && this._actionMode ? `<div style="font-size:11px;margin:4px 0">Category set by hand. <button class="btn" data-clearcat="${d.mac}">Clear override</button></div>` : ""}
        ${d.suggested_category && !d.manual_category ? `<div style="font-size:11px;margin:4px 0">Quantify suggests <strong>${d.suggested_category.category}</strong> (${d.suggested_category.confidence})${this._actionMode ? ` <button class="btn btn-trust" data-setcat="${d.suggested_category.category}" data-mac="${d.mac}">Accept</button>` : ""}</div>` : ""}
        ${d.onvif && d.onvif.onvif ? `<div class="onvif-badge"><span class="badge ok">ONVIF Confirmed</span> ${_esc(d.onvif.manufacturer||"")} ${_esc(d.onvif.model||"")}${d.onvif.auth_required ? ' <span class="badge">login needed</span>' : ""}</div>` : ""}
        ${this._vulnBlock(d.vulns)}
        ${this._insightBlock(d)}
        ${d.ip_history && d.ip_history.length > 1 ? `
          <div class="ip-history">
            <div style="font-size:10px;font-weight:600;color:var(--secondary-text-color);margin-bottom:3px">IP History:</div>
            ${d.ip_history.map(h => `<div style="font-size:10px" class="mono">${h.ip} ${h.type === "current" ? '<span class="badge ok">current</span>' : `→ ${h.until || "?"} (${h.type})`}</div>`).join("")}
          </div>
        ` : ""}
        ${flags.length?`<div class="flags"><div class="flags-title">Flags:</div>${flags.map(f=>`<div class="flag-item">⚠ ${f}</div>`).join("")}</div>`:""}
        ${cats.length?`<div class="dpi"><div class="dpi-title">Traffic (DPI):</div><table class="dpi-table"><tr><th>Category</th><th>↓</th><th>↑</th></tr>${cats.map(c=>`<tr><td>${c.category}</td><td>${c.rx_mb}MB</td><td>${c.tx_mb}MB</td></tr>`).join("")}</table></div>`:""}
        <div id="scan-${mid}" class="scan-section">
          ${scanHtml || `<button class="btn btn-scan" data-scanmac="${d.mac}">🔍 Scan Ports</button>`}
        </div>
      </div>
      ${this._actionMode?`<div class="device-actions">
        ${this._actBtns(d.mac, d.category)}
        <div class="cat-assign">
          <span style="font-size:10px;color:var(--secondary-text-color);margin-right:4px">Set category:</span>
          ${this._catBtns(d.mac)}
        </div>
      </div>`:""}
    </div>`;
  }

  // Local-only subnet from the integration options (defaults to 192.168.2.0/24).
  _lp() { return (this._localnet && this._localnet.prefix) || "192.168.2"; }
  _lcidr() { return (this._localnet && this._localnet.subnet) || "192.168.2.0/24"; }

  _sparkline(series) {
    if (!series || !series.length) return "";
    const max = Math.max(...series, 1);
    const w = 3, h = 24;
    const bars = series.map((v, i) => `<rect x="${i * (w + 1)}" y="${h - Math.max(1, Math.round(h * v / max))}" width="${w}" height="${Math.max(1, Math.round(h * v / max))}" fill="currentColor" opacity="${i === series.length - 1 ? 1 : 0.55}"></rect>`).join("");
    return `<svg width="${series.length * (w + 1)}" height="${h}" role="img" aria-label="Traffic per hour, last 24 hours" style="color:var(--primary-color,#42a5f5);vertical-align:middle">${bars}</svg>`;
  }

  _insightBlock(d) {
    const parts = [];
    if (d.traffic_24h) {
      const total = d.traffic_24h.reduce((a, b) => a + b, 0);
      parts.push(`<div class="info-row"><span class="info-label">Last 24 h</span><span>${this._sparkline(d.traffic_24h)} ${this._fmtB(total)}${d.traffic_spike ? ' <span class="badge danger">spike</span>' : ""}</span></div>`);
    }
    if (d.blocked_by_rule_24h) parts.push(`<div class="info-row"><span class="info-label">Local-only</span><span><span class="badge ok">working</span> blocked ${d.blocked_by_rule_24h} internet attempt${d.blocked_by_rule_24h === 1 ? "" : "s"} today</span></div>`);
    if (d.security_events_24h) parts.push(`<div class="info-row"><span class="info-label">UniFi log</span><span><span class="badge warn">${d.security_events_24h} security event${d.security_events_24h === 1 ? "" : "s"}</span></span></div>`);
    const ph = d.phone_home;
    const cs = { holding: ["ok", "contained"], quiet: ["ok", "contained, no attempts seen"], leaking: ["danger", "NOT contained"] }[d.containment];
    if (cs || ph) {
      const span = ph && ph.window_minutes ? ` in ${ph.window_minutes < 120 ? ph.window_minutes + " min" : Math.round(ph.window_minutes / 60) + " h"}` : "";
      parts.push(`<div class="info-row"><span class="info-label">Internet</span><span>${cs ? `<span class="badge ${cs[0]}">${cs[1]}</span> ` : ""}${ph ? `${ph.attempts} attempt${ph.attempts === 1 ? "" : "s"}${span}${ph.allowed ? `, <strong>${ph.allowed} let through</strong>` : ", all blocked"}` : ""}</span></div>`);
      if (ph && Object.keys(ph.clouds || {}).length) parts.push(`<div class="info-row"><span class="info-label">Calls</span><span>${_esc(Object.keys(ph.clouds).join(", "))} cloud</span></div>`);
      if (ph && (ph.top_destinations || []).length) parts.push(`<div class="info-row"><span class="info-label">Tries</span><span class="mono" style="font-size:10px">${ph.top_destinations.slice(0, 4).map(t => `${_esc(t.host)}:${_esc(t.port ?? "-")}${t.region ? " (" + _esc(t.region) + ")" : ""} ×${_esc(t.count)}`).join("<br>")}</span></div>`);
      if (ph && ph.port_sweep) parts.push(`<div class="info-row"><span class="info-label">Probing</span><span><span class="badge warn">${_esc(ph.port_sweep.ports)} ports</span> on ${_esc(ph.port_sweep.host)}</span></div>`);
      if (ph && Object.keys(ph.dns_bypass || {}).length) parts.push(`<div class="info-row"><span class="info-label">DNS</span><span><span class="badge warn">own DNS</span> ${_esc(Object.keys(ph.dns_bypass).join(", "))}</span></div>`);
    } else if (d.is_camera) {
      parts.push(`<div class="info-row"><span class="info-label">Internet</span><span style="font-size:11px">Not visible: UniFi only logs blocked traffic. Put it on local-only to see what it tries to reach.</span></div>`);
    }
    const fp = d.unifi_fingerprint;
    if (fp) parts.push(`<div class="info-row"><span class="info-label">UniFi ID</span><span>category ${_esc(fp.dev_cat ?? "?")}${fp.os_name ? ", " + _esc(fp.os_name) : ""}${fp.camera ? ' <span class="badge camera">camera</span>' : ""}</span></div>`);
    return parts.length ? `<div class="device-info">${parts.join("")}</div>` : "";
  }

  _vulnBlock(v) {
    if (!v) return "";
    const label = { affected: ["danger", "affected"], likely: ["danger", "probably affected"], check: ["warn", "couldn't check"] };
    const fw = v.firmware_date ? `firmware built ${_esc(v.firmware_date)}${v.firmware_age_years != null ? ` (${v.firmware_age_years} years old)` : ""}` : "firmware date unknown";
    return `<div class="flags"><div class="flags-title">Firmware check${v.family ? ` · ${_esc(v.family)}` : ""}:</div>
      <div class="flag-item">${fw}</div>
      ${(v.findings || []).map(f => `<div class="flag-item"><span class="badge ${label[f.status][0]}">${label[f.status][1]}</span> <strong>${_esc(f.cve)}</strong>${f.kev ? " (exploited, CISA KEV)" : ""}: ${_esc(f.detail)}</div>`).join("")}
    </div>`;
  }

  _actBtns(mac, cat) {
    const localBtn = `<button class="btn btn-local" data-localassign="${cat||'iot'}" data-mac="${mac}">🔒Local Only</button>`;
    return `<button class="btn btn-trust" data-action="trust" data-mac="${mac}">✅Trust</button><button class="btn btn-ignore" data-action="ignore" data-mac="${mac}">👁Ignore</button>${localBtn}<button class="btn btn-quarantine" data-action="quarantine" data-mac="${mac}">🚫Block</button>`;
  }

  _catBtns(mac) {
    const cats = [
      ["camera","📹Cam"],["computer","💻PC"],["phone","📱Phone"],["esphome","🔌ESP"],
      ["led","💡Light"],["ha_device","🏠HA"],["smart_speaker","🔊Spkr"],["streaming","📺Stream"],
      ["gaming","🎮Game"],["printer","🖨Print"],["networking","🌐Net"],["crypto","⛏Crypto"],
      ["iot","🔧IoT"],["nas","💾NAS"],["tablet","📱Tab"],
    ];
    return cats.map(([k,l]) => `<button class="btn btn-cat" data-setcat="${k}" data-mac="${mac}">${l}</button>`).join("");
  }
  _fmtB(b) { if(!b)return"0"; if(b>1e9)return(b/1e9).toFixed(1)+"GB"; if(b>1e6)return(b/1e6).toFixed(1)+"MB"; if(b>1e3)return(b/1e3).toFixed(1)+"KB"; return b+"B"; }
}

// ── CSS ─────────────────────────────────────────────────────────────
const CSS = `
:host{display:block;height:100%;font-family:var(--ha-card-header-font-family,"Segoe UI",Roboto,sans-serif)}
*{box-sizing:border-box;margin:0;padding:0}
.shell{display:flex;height:100%;background:var(--primary-background-color,#1a1a2e);color:var(--primary-text-color,#e0e0e0)}
.sidebar{width:230px;min-width:230px;background:var(--card-background-color,#16213e);border-right:1px solid var(--divider-color,#2a2a4a);display:flex;flex-direction:column}
.brand{padding:16px;text-align:center;border-bottom:1px solid var(--divider-color,#2a2a4a)}
.brand-icon{font-size:32px}.brand-text{font-size:15px;font-weight:700;margin-top:4px;color:var(--primary-color,#0f9b8e)}.brand-ver{font-size:10px;color:var(--secondary-text-color,#888)}
.nav-items{flex:1;padding:8px 0;overflow-y:auto}
.nav-item{display:flex;align-items:center;padding:9px 14px;cursor:pointer;transition:background .15s;border-left:3px solid transparent}
.nav-item:hover{background:rgba(255,255,255,.05)}.nav-item.active{background:rgba(15,155,142,.15);border-left-color:var(--primary-color,#0f9b8e)}
.nav-item.sub{padding-left:22px;font-size:12px}.nav-icon{font-size:16px;margin-right:8px;width:22px;text-align:center}.nav-label{font-size:13px;flex:1}
.nav-count{background:rgba(255,255,255,.1);padding:1px 6px;border-radius:8px;font-size:10px;margin-left:4px}
.nav-divider{padding:10px 14px 4px;font-size:10px;text-transform:uppercase;letter-spacing:1px;color:var(--secondary-text-color,#666);border-top:1px solid var(--divider-color,#2a2a4a);margin-top:4px}
.action-toggle{padding:14px;border-top:1px solid var(--divider-color,#2a2a4a)}
.toggle-label{display:flex;align-items:center;cursor:pointer;gap:8px}.toggle-label input{display:none}
.toggle-switch{width:34px;height:18px;background:#444;border-radius:9px;position:relative;transition:background .2s}
.toggle-switch::after{content:"";width:14px;height:14px;background:#fff;border-radius:50%;position:absolute;top:2px;left:2px;transition:transform .2s}
.toggle-label input:checked+.toggle-switch{background:#e94560}.toggle-label input:checked+.toggle-switch::after{transform:translateX(16px)}
.toggle-text{font-size:11px;font-weight:600}.toggle-hint{font-size:10px;color:var(--secondary-text-color,#888);margin-top:3px;padding-left:42px}
.content{flex:1;padding:20px;overflow-y:auto}
h1{font-size:20px;font-weight:700;margin-bottom:6px}h1 .count{font-size:13px;background:var(--primary-color,#0f9b8e);color:#fff;padding:2px 7px;border-radius:9px;vertical-align:middle}
h2{font-size:15px;font-weight:600;margin-bottom:10px}.subtitle{color:var(--secondary-text-color,#888);font-size:12px;margin-bottom:14px}
.empty{padding:30px;text-align:center;color:var(--secondary-text-color,#888);font-size:13px}
.ro-banner{background:rgba(15,155,142,.1);border:1px solid var(--primary-color,#0f9b8e);border-radius:8px;padding:10px;margin-top:16px;font-size:12px;text-align:center}
.stat-grid{display:grid;grid-template-columns:repeat(auto-fill,minmax(120px,1fr));gap:10px;margin-bottom:16px}
.stat-card{background:var(--card-background-color,#16213e);border-radius:8px;padding:14px;text-align:center;border:1px solid var(--divider-color,#2a2a4a);transition:transform .15s,border-color .15s}
.stat-card.clickable{cursor:pointer}.stat-card.clickable:hover{transform:translateY(-2px);border-color:var(--primary-color,#0f9b8e)}
.btn-back{background:none;border:1px solid var(--divider-color,#2a2a4a);color:var(--primary-color,#0f9b8e);padding:6px 14px;border-radius:6px;cursor:pointer;font-size:12px;margin-bottom:12px;transition:background .15s}.btn-back:hover{background:rgba(15,155,142,.1)}
.stat-card.warn{border-color:#f0a500}.stat-card.danger{border-color:#e94560}
.stat-icon{font-size:22px}.stat-value{font-size:26px;font-weight:700;margin:3px 0}.stat-card.warn .stat-value{color:#f0a500}.stat-card.danger .stat-value{color:#e94560}
.stat-label{font-size:11px;color:var(--secondary-text-color,#888);text-transform:uppercase;letter-spacing:.5px}
.card{background:var(--card-background-color,#16213e);border-radius:8px;padding:16px;margin-bottom:14px;border:1px solid var(--divider-color,#2a2a4a)}
.card p{font-size:12px;line-height:1.5;color:var(--secondary-text-color,#ccc)}.danger-card{border-color:#e94560}.warn-card{border-color:#f0a500}
.cat-grid{display:grid;grid-template-columns:repeat(auto-fill,minmax(100px,1fr));gap:8px}
.cat-item{display:flex;flex-direction:column;align-items:center;padding:10px;background:rgba(255,255,255,.03);border-radius:6px;transition:transform .15s,border-color .15s;border:1px solid transparent}
.cat-item.clickable{cursor:pointer}.cat-item.clickable:hover{transform:translateY(-2px);border-color:var(--primary-color,#0f9b8e)}
.cat-icon{font-size:22px}.cat-count{font-size:18px;font-weight:700;margin:2px 0}.cat-label{font-size:10px;color:var(--secondary-text-color,#888);text-transform:uppercase}
.table-wrap{overflow-x:auto}
.data-table{width:100%;border-collapse:collapse;font-size:11px}
.data-table th{text-align:left;padding:7px 8px;background:rgba(255,255,255,.05);border-bottom:2px solid var(--divider-color,#2a2a4a);cursor:pointer;user-select:none;white-space:nowrap}
.data-table td{padding:6px 8px;border-bottom:1px solid var(--divider-color,#2a2a4a)}.data-table tbody tr:hover{background:rgba(255,255,255,.03)}
.row-suspicious{background:rgba(233,69,96,.08)!important}.row-camera{border-left:3px solid #f0a500}.row-danger td{color:#e94560}.row-warn td{color:#f0a500}
.info-table{width:100%}.info-table td{padding:5px 0;font-size:12px}.info-table td:first-child{color:var(--secondary-text-color,#888);width:100px}
.filter-input{width:100%;padding:7px 10px;margin-bottom:10px;border-radius:6px;border:1px solid var(--divider-color,#2a2a4a);background:var(--card-background-color,#16213e);color:var(--primary-text-color,#e0e0e0);font-size:12px;outline:none}
.filter-input:focus{border-color:var(--primary-color,#0f9b8e)}
.device-card{background:var(--card-background-color,#16213e);border-radius:8px;padding:14px;margin-bottom:10px;border:1px solid var(--divider-color,#2a2a4a)}
.device-suspicious{border-color:#e94560}.device-camera{border-left:4px solid #f0a500}
.device-header{display:flex;align-items:center;gap:6px;flex-wrap:wrap;margin-bottom:10px}
.device-num{font-weight:700;color:var(--secondary-text-color,#888);font-size:12px}.device-mac{font-size:13px;font-weight:600}
.device-body{display:grid;grid-template-columns:1fr 1fr;gap:12px}.device-info{display:flex;flex-direction:column;gap:3px}
.info-row{display:flex;font-size:11px}.info-label{color:var(--secondary-text-color,#888);width:60px;flex-shrink:0}
.flags{grid-column:1/-1}.flags-title{font-size:11px;font-weight:600;color:#f0a500;margin-bottom:3px}.flag-item{font-size:11px;padding:1px 0}
.dpi{grid-column:1/-1}.dpi-title{font-size:11px;font-weight:600;margin-bottom:3px}.dpi-table{width:100%;font-size:10px}.dpi-table th,.dpi-table td{padding:2px 5px}.dpi-table th{text-align:left}
.device-actions{margin-top:10px;display:flex;gap:6px;flex-wrap:wrap}
.id-tool{grid-column:1/-1;background:rgba(255,255,255,.03);border-radius:6px;padding:10px;margin-top:6px}
.id-title{font-size:11px;font-weight:600;margin-bottom:6px;color:var(--primary-color,#0f9b8e)}
.id-name{width:100%;padding:6px 8px;margin-bottom:8px;border-radius:4px;border:1px solid var(--divider-color,#2a2a4a);background:var(--primary-background-color,#1a1a2e);color:var(--primary-text-color,#e0e0e0);font-size:12px}
.id-buttons{display:flex;flex-wrap:wrap;gap:4px}
.btn{padding:5px 10px;border-radius:5px;border:none;cursor:pointer;font-size:11px;font-weight:600;transition:opacity .15s}.btn:hover{opacity:.85}
.btn-trust{background:#4caf50;color:#fff}.btn-ignore{background:#607d8b;color:#fff}.btn-local{background:#0f9b8e;color:#fff}.btn-quarantine{background:#e94560;color:#fff}
.cat-assign{display:flex;flex-wrap:wrap;gap:3px;margin-top:6px;padding-top:6px;border-top:1px solid var(--divider-color,#2a2a4a);align-items:center}
.btn-cat{background:rgba(255,255,255,.1);color:var(--primary-text-color,#e0e0e0);font-size:10px;padding:4px 8px}
.btn-cat:hover{background:rgba(15,155,142,.3)}
.conf{font-size:10px;color:var(--secondary-text-color,#888);font-style:italic}
.badge{display:inline-block;padding:1px 6px;border-radius:4px;font-size:10px;font-weight:600;text-transform:uppercase}
.badge.new{background:#0f9b8e33;color:#0f9b8e}.badge.trusted{background:#4caf5033;color:#4caf50}.badge.ignored{background:#9e9e9e33;color:#9e9e9e}
.badge.quarantined{background:#e9456033;color:#e94560}.badge.ok{background:#4caf5033;color:#4caf50}.badge.low{background:#f0a50033;color:#f0a500}
.badge.medium{background:#ff980033;color:#ff9800}.badge.high,.badge.danger{background:#e9456033;color:#e94560}.badge.camera{background:#f0a50033;color:#f0a500}
.badge.computer{background:#42a5f533;color:#42a5f5}.badge.phone{background:#ab47bc33;color:#ab47bc}.badge.esphome{background:#66bb6a33;color:#66bb6a}
.badge.led{background:#ffee5833;color:#fdd835}.badge.ha_device{background:#29b6f633;color:#29b6f6}.badge.smart_speaker{background:#ef535033;color:#ef5350}
.badge.streaming{background:#7e57c233;color:#7e57c2}.badge.gaming{background:#26a69a33;color:#26a69a}.badge.networking{background:#78909c33;color:#78909c}
.badge.crypto{background:#ff702033;color:#ff7020}.badge.iot{background:#8d6e6333;color:#8d6e63}.badge.nas{background:#5c6bc033;color:#5c6bc0}
.badge.printer{background:#a1887f33;color:#a1887f}.badge.tablet{background:#ce93d833;color:#ce93d8}.badge.unknown{background:#ffffff1a;color:#999}
.rec-item{padding:10px;margin-bottom:8px;border-radius:6px;border-left:4px solid var(--divider-color,#2a2a4a);background:rgba(255,255,255,.02)}
.rec-critical{border-left-color:#e94560;background:rgba(233,69,96,.05)}.rec-high{border-left-color:#ff9800;background:rgba(255,152,0,.05)}
.rec-medium{border-left-color:#f0a500;background:rgba(240,165,0,.03)}.rec-low{border-left-color:#4caf50}.rec-info{border-left-color:#42a5f5}
.rec-header{display:flex;gap:8px;align-items:center;margin-bottom:4px;flex-wrap:wrap}
.rec-priority{font-size:11px;font-weight:700}.rec-device{font-size:11px;color:var(--secondary-text-color,#888)}
.rec-name{font-size:11px;color:var(--secondary-text-color,#aaa)}.rec-title{font-size:13px;font-weight:600;margin-bottom:4px}
.rec-detail{font-size:11px;line-height:1.6;color:var(--secondary-text-color,#ccc)}.rec-actions{margin-top:6px;display:flex;gap:4px;flex-wrap:wrap}
.netmap-container{background:var(--card-background-color,#16213e);border-radius:10px;padding:16px;margin-bottom:16px;border:1px solid var(--divider-color,#2a2a4a);overflow-x:auto}
.netmap-svg{width:100%;max-width:800px;height:auto;display:block;margin:0 auto}
.ip-history{grid-column:1/-1;margin-top:4px;padding:4px 6px;background:rgba(255,255,255,.02);border-radius:4px}
.onvif-badge{grid-column:1/-1;font-size:11px;margin-top:4px}
.scan-section{grid-column:1/-1;margin-top:4px}
.scan-result{background:rgba(255,255,255,.03);border-radius:6px;padding:10px;border:1px solid var(--divider-color,#2a2a4a)}
.scan-header{display:flex;align-items:center;gap:6px;flex-wrap:wrap;margin-bottom:6px}
.scan-title{font-size:12px;font-weight:700;color:var(--primary-color,#0f9b8e)}
.scan-guess{font-size:12px;margin-bottom:8px;padding:6px 8px;background:rgba(15,155,142,.08);border-radius:4px;line-height:1.5}
.scan-ports{margin-bottom:6px}.scan-subtitle{font-size:11px;font-weight:600;margin-bottom:4px}
.scan-warnings{margin-top:6px}.scan-recs{margin-top:6px}
.scan-loading{font-size:11px;color:var(--primary-color,#0f9b8e);padding:8px;animation:pulse 1.5s infinite}
@keyframes pulse{0%,100%{opacity:1}50%{opacity:.5}}
.btn-scan{background:rgba(15,155,142,.15);color:var(--primary-color,#0f9b8e);border:1px solid var(--primary-color,#0f9b8e);padding:5px 12px;border-radius:5px;cursor:pointer;font-size:11px;font-weight:600;transition:background .15s}
.btn-scan:hover{background:rgba(15,155,142,.3)}
.btn-quantify{background:linear-gradient(135deg,#0f9b8e,#42a5f5);color:#fff;padding:10px 24px;border-radius:8px;border:none;cursor:pointer;font-size:14px;font-weight:600;transition:opacity .15s}
.btn-quantify:hover{opacity:.85}.btn-quantify:disabled{opacity:.5;cursor:default}
.btn-port-block{background:rgba(233,69,96,.15);color:#e94560;border:1px solid #e9456066;padding:2px 8px;border-radius:3px;cursor:pointer;font-size:10px;transition:background .15s}
.btn-port-block:hover{background:rgba(233,69,96,.3)}.btn-port-block:disabled{opacity:.5;cursor:default}
.ip-link{color:var(--primary-color,#0f9b8e);text-decoration:none}.ip-link:hover{text-decoration:underline}
.mono{font-family:"Consolas","Monaco",monospace;font-size:11px}
.badge.warn{background:#f0a50033;color:#f0a500}.btn:disabled{opacity:.5;cursor:default}
.ln-list{font-size:11px;padding-left:18px;margin-top:4px;line-height:1.6}
.ln-offer{margin-top:12px;padding-top:10px;border-top:1px solid var(--divider-color,#2a2a4a)}
.ln-check{display:flex;gap:6px;align-items:center;flex-wrap:wrap;font-size:12px;padding:3px 0;cursor:pointer}
.ln-alert{margin-top:6px;padding:8px;border-radius:6px;border:1px solid #e94560;background:rgba(233,69,96,.08);font-size:11px;line-height:1.5}
details summary{cursor:pointer;font-size:12px;margin:10px 0 6px}
.modal-back{position:fixed;inset:0;z-index:100;background:rgba(0,0,0,.6);display:flex;align-items:center;justify-content:center;padding:16px}
.modal{width:100%;max-width:460px;max-height:90vh;overflow-y:auto;background:var(--card-background-color,#16213e);color:var(--primary-text-color,#e0e0e0);border:1px solid var(--divider-color,#2a2a4a);border-radius:8px;padding:16px}
.modal p{font-size:12px;line-height:1.5;color:var(--secondary-text-color,#ccc);margin:8px 0}.modal ol{font-size:12px;padding-left:20px;line-height:1.7}
.modal-err{font-size:11px;color:#e94560}.modal-actions{display:flex;gap:6px;justify-content:flex-end;margin-top:12px}
@media(max-width:768px){.shell{flex-direction:column}.sidebar{width:100%;min-width:100%;flex-direction:row;border-right:none;border-bottom:1px solid var(--divider-color,#2a2a4a)}.brand{display:none}.nav-items{display:flex;overflow-x:auto;padding:0}.nav-item{padding:8px 12px;border-left:none;border-bottom:3px solid transparent;white-space:nowrap}.nav-item.active{border-bottom-color:var(--primary-color,#0f9b8e)}.nav-item.sub{padding-left:12px}.nav-divider{display:none}.action-toggle{padding:6px 10px;display:flex;align-items:center;gap:6px}.toggle-hint{display:none}.device-body{grid-template-columns:1fr}.stat-grid{grid-template-columns:repeat(3,1fr)}}
`;

// Guard against double-registration (HA can load the script multiple times).
if (!customElements.get("unifi-utopia-panel")) {
  customElements.define("unifi-utopia-panel", UniFiUtopiaPanel);
}
