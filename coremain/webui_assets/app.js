"use strict";

const apiBase = "/api/v1";
let currentConfigPath = "config.yaml";
let currentBackups = [];
let confirmResolver = null;
let queryLive = true;
let queryStreamCtrl = null;
let queryEntries = [];
let queryStats = null;
let queryExpandedId = null;
let queryFilterTimer = null;
const maxQueryRows = 200;

const $ = (id) => document.getElementById(id);

function toast(msg, kind) {
  const el = $("toast");
  el.textContent = msg;
  el.className = "toast " + (kind || "");
  clearTimeout(toast._timer);
  toast._timer = setTimeout(() => el.classList.add("hidden"), 4500);
}

function confirmDialog(title, text) {
  return new Promise((resolve) => {
    $("confirmTitle").textContent = title;
    $("confirmText").textContent = text;
    confirmResolver = resolve;
    $("confirmModal").classList.remove("hidden");
  });
}

function closeConfirm(result) {
  $("confirmModal").classList.add("hidden");
  if (confirmResolver) {
    const r = confirmResolver;
    confirmResolver = null;
    r(result);
  }
}

async function api(path, options) {
  const opts = Object.assign({ headers: {} }, options || {});
  const token = sessionStorage.getItem("mosdns_token") || "";
  if (token) opts.headers["Authorization"] = "Bearer " + token;
  if (opts.body && typeof opts.body === "object" && !(opts.body instanceof FormData)) {
    opts.headers["Content-Type"] = "application/json";
    opts.body = JSON.stringify(opts.body);
  }
  let resp;
  try {
    resp = await fetch(apiBase + path, opts);
  } catch (e) {
    throw new Error("网络请求失败: " + e.message);
  }
  let body = null;
  try { body = await resp.json(); } catch (_) { /* ignore */ }
  if (!resp.ok) {
    const msg = (body && body.error) || ("HTTP " + resp.status);
    const hint = (body && body.hint) ? "\n" + body.hint : "";
    if (resp.status === 401) $("authHint").textContent = "认证失败，请检查 Token 或 Basic Auth";
    throw new Error(msg + hint);
  }
  return body;
}

function esc(s) {
  return String(s == null ? "" : s).replace(/[&<>"']/g, (c) => ({
    "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;"
  }[c]));
}

function card(label, value) {
  return '<div class="card"><div class="label">' + esc(label) + '</div><div class="value">' + esc(value || "-") + '</div></div>';
}

async function loadStatus() {
  try {
    const s = await api("/status");
    $("statusGrid").innerHTML = [
      card("版本", s.version),
      card("启动时间", s.start_time),
      card("运行时长 (秒)", s.uptime_seconds),
      card("工作目录", s.work_dir),
      card("主配置文件", s.config_file),
      card("Web UI 写配置", s.webui && s.webui.allow_write_config ? "已开启" : "已关闭"),
      card("Web UI 认证", s.webui && s.webui.auth_enabled ? "已开启" : "未开启（仅本机）"),
      card("历史备份数", s.webui && s.webui.history_backups)
    ].join("");
    const l = s.listen || {};
    $("listenList").innerHTML = [
      '<div class="kv"><span>api.http</span><span>' + esc(l.api_http || "未启用") + '</span></div>',
      '<div class="kv"><span>webui.listen</span><span>' + esc(l.webui || "-") + '</span></div>'
    ].join("");
    const tbody = $("dnsServerTable").querySelector("tbody");
    const servers = l.dns_servers || [];
    tbody.innerHTML = servers.length
      ? servers.map((x) => "<tr><td>" + esc(x.tag) + "</td><td>" + esc(x.type) + "</td><td>" + esc(x.listen) + "</td></tr>").join("")
      : '<tr><td colspan="3" class="muted">未从主配置解析到 DNS 服务</td></tr>';
    $("configWriteWarn").classList.toggle("hidden", !(s.webui && s.webui.allow_write_config));
  } catch (e) {
    toast(e.message, "error");
  }
}

async function loadLogs() {
  const level = $("logLevel").value;
  const tail = $("logTail").value || "100";
  try {
    const res = await api("/logs?level=" + encodeURIComponent(level) + "&tail=" + encodeURIComponent(tail));
    const entries = res.entries || [];
    $("logRows").innerHTML = entries.length ? entries.map((e) =>
      '<div class="log-row"><span class="log-time">' + esc(e.time) + '</span>' +
      '<span class="lvl-' + esc(e.level) + '">' + esc(e.level) + '</span>' +
      '<span class="log-msg">' + esc(e.message) + '</span></div>'
    ).join("") : '<div class="log-row"><span class="log-msg muted">暂无日志</span></div>';
    $("logSummary").textContent = "匹配 " + res.total + " 条，显示最近 " + entries.length + " 条";
  } catch (e) {
    toast(e.message, "error");
  }
}

function renderBackups(backups) {
  currentBackups = backups || [];
  const tbody = $("backupTable").querySelector("tbody");
  tbody.innerHTML = currentBackups.length
    ? currentBackups.map((b) => "<tr><td>" + esc(b.revision) + "</td><td>" + esc(b.size) + " B</td><td>" + esc(b.mod_time) + "</td></tr>").join("")
    : '<tr><td colspan="3" class="muted">暂无备份</td></tr>';
  const sel = $("rollbackRev");
  sel.innerHTML = currentBackups.length
    ? currentBackups.map((b) => '<option value="' + esc(b.revision) + '">备份 #' + esc(b.revision) + " (" + esc(b.mod_time) + ")</option>").join("")
    : '<option value="">无可用备份</option>';
  $("rollbackBtn").disabled = currentBackups.length === 0;
}

async function loadConfig() {
  const path = $("configPath").value.trim();
  if (!path) { toast("请输入文件路径", "error"); return; }
  currentConfigPath = path;
  try {
    const res = await api("/config?path=" + encodeURIComponent(path));
    $("configContent").value = res.content || "";
    renderBackups(res.backups);
    $("configStatus").textContent = "已读取 " + res.path + " (" + res.size + " B)";
  } catch (e) {
    toast(e.message, "error");
  }
}

async function validateConfig() {
  const path = $("configPath").value.trim() || currentConfigPath;
  try {
    await api("/config", {
      method: "PUT",
      body: { path: path, content: $("configContent").value, validate_only: true }
    });
    $("configStatus").textContent = "校验通过（未写盘）";
    toast("配置语法校验通过", "ok");
  } catch (e) {
    $("configStatus").textContent = "校验失败";
    toast(e.message, "error");
  }
}

async function saveConfig() {
  const path = $("configPath").value.trim() || currentConfigPath;
  const ok = await confirmDialog(
    "确认保存配置",
    "文件: " + path + "\n将先进行 YAML/语法校验，然后原子替换写盘并保留历史备份。\n\n注意：保存不会热重载，需通过外部托管执行受控重启后生效。"
  );
  if (!ok) return;
  try {
    const res = await api("/config", {
      method: "PUT",
      body: { path: path, content: $("configContent").value }
    });
    renderBackups(res.backups);
    $("configStatus").textContent = "已保存 " + res.path + "，需受控重启生效";
    toast("保存成功，请受控重启 mosdns 生效", "ok");
  } catch (e) {
    toast(e.message, "error");
  }
}

async function rollbackConfig() {
  const rev = Number($("rollbackRev").value);
  if (!rev) return;
  const path = $("configPath").value.trim() || currentConfigPath;
  const ok = await confirmDialog(
    "确认回滚配置",
    "文件: " + path + "\n将把备份 #" + rev + " 写回磁盘（保留备份历史）。\n\n注意：回滚不会热重载，需通过外部托管执行受控重启后生效。"
  );
  if (!ok) return;
  try {
    await api("/config/rollback", { method: "POST", body: { path: path, revision: rev } });
    await loadConfig();
    toast("已回滚到备份 #" + rev + "，请受控重启 mosdns 生效", "ok");
  } catch (e) {
    toast(e.message, "error");
  }
}

async function runDNSQuery() {
  const body = {
    domain: $("dnsDomain").value.trim(),
    type: $("dnsType").value,
    timeout_ms: Number($("dnsTimeout").value) || 5000,
    plugin: $("dnsPlugin").value.trim(),
    upstream: $("dnsUpstream").value.trim(),
    upstream_tag: $("dnsUpstreamTag").value.trim()
  };
  const btn = $("dnsQueryBtn");
  btn.disabled = true;
  try {
    const r = await api("/dns-query", { method: "POST", body: body });
    const answers = (r.answers || []).length
      ? '<ul class="dns-answers">' + r.answers.map((a) => "<li>" + esc(a) + "</li>").join("") + "</ul>"
      : '<p class="muted">无 Answer 记录</p>';
    $("dnsResult").innerHTML =
      '<div><strong>' + esc(r.rcode) + "</strong> (" + esc(r.rcode_value) + ") · " +
      esc(r.elapsed_ms) + " ms · " + esc(r.domain) + " " + esc(r.qtype) +
      (r.plugin ? " · plugin=" + esc(r.plugin) : "") +
      (r.upstream ? " · upstream=" + esc(r.upstream) : "") + "</div>" + answers;
  } catch (e) {
    $("dnsResult").textContent = "查询失败: " + e.message;
    toast(e.message, "error");
  } finally {
    btn.disabled = false;
  }
}

function queryFilterParams() {
  const p = new URLSearchParams();
  const q = $("querySearch").value.trim();
  const t = $("queryType").value;
  const r = $("queryRcode").value;
  if (q) p.set("q", q);
  if (t) p.set("type", t);
  if (r) p.set("rcode", r);
  return p;
}

const rcodeNames = { 0: "NOERROR", 1: "FORMERR", 2: "SERVFAIL", 3: "NXDOMAIN", 4: "NOTIMP", 5: "REFUSED" };
const rcodeCodes = { NOERROR: 0, FORMERR: 1, SERVFAIL: 2, NXDOMAIN: 3, NOTIMP: 4, REFUSED: 5 };
const qtypeCodes = { A: 4, AAAA: 6 };
const qtypeByCode = { 4: "A", 6: "AAAA" };
const protocolLabels = { udp: "UDP", tcp: "TCP", doh: "DoH", dot: "DoT", doq: "DoQ" };

function rcodeInfo(e) {
  const name = String(e.rcode || "").toUpperCase();
  const known = rcodeCodes[name];
  if (known !== undefined) return { cell: String(known), name: name, detail: known + " (" + name + ")" };
  const v = e.rcode_value;
  const label = name || (v != null ? "RCODE" + v : "");
  return {
    cell: label || "-",
    name: label,
    detail: (v != null && name) ? (v + " (" + name + ")") : label
  };
}

function qtypeInfo(e) {
  const t = String(e.qtype || "");
  return qtypeCodes[t] !== undefined
    ? { cell: String(qtypeCodes[t]), title: t }
    : { cell: t, title: t };
}

function normalizeQTypeFilter(v) {
  const s = String(v || "").trim().toUpperCase();
  return qtypeByCode[s] || s;
}

function queryMatchesType(e, v) {
  const s = String(v || "").trim();
  if (!s) return true;
  const normalized = normalizeQTypeFilter(s);
  const t = String(e.qtype || "").toUpperCase();
  if (t === normalized) return true;
  if (/^\d+$/.test(s) && qtypeCodes[t] !== undefined) return String(qtypeCodes[t]) === s;
  return false;
}

function queryMatchesRcode(e, v) {
  const s = String(v || "").trim().toUpperCase();
  if (!s) return true;
  const info = rcodeInfo(e);
  if (s === info.name || s === info.cell) return true;
  if (/^\d+$/.test(s) && e.rcode_value != null && Number(e.rcode_value) === Number(s)) return true;
  const named = rcodeCodes[s];
  return named !== undefined && e.rcode_value != null && Number(e.rcode_value) === named;
}

function queryMatches(e) {
  const q = $("querySearch").value.trim().toLowerCase();
  const t = $("queryType").value;
  const r = $("queryRcode").value;
  if (!queryMatchesType(e, t)) return false;
  if (!queryMatchesRcode(e, r)) return false;
  if (q) {
    if (queryMatchesType(e, q) || queryMatchesRcode(e, q)) return true;
    const blob = [e.qname, e.client_ip, e.summary, e.upstream, e.upstream_addr, e.sequence, e.error || ""]
      .concat(e.answers || []).join(" ").toLowerCase();
    if (!blob.includes(q)) return false;
  }
  return true;
}

function pad2(n) { return String(n).padStart(2, "0"); }

function formatTimeShort(iso) {
  const s = String(iso || "");
  const m = s.match(/^(\d{4})-(\d{2})-(\d{2})[T ](\d{2}):(\d{2}):(\d{2})/);
  if (!m) return s;
  // Timestamps are recorded in UTC+8; compare "same day" in UTC+8 regardless
  // of the browser's local timezone.
  const now8 = new Date(Date.now() + 8 * 3600 * 1000);
  const sameDay = m[1] === String(now8.getUTCFullYear()) &&
    m[2] === pad2(now8.getUTCMonth() + 1) && m[3] === pad2(now8.getUTCDate());
  return sameDay
    ? (m[4] + ":" + m[5] + ":" + m[6])
    : (m[2] + "-" + m[3] + " " + m[4] + ":" + m[5] + ":" + m[6]);
}

function formatElapsed(ms) {
  const v = Number(ms);
  if (!isFinite(v) || v <= 0) return "0 ms";
  if (v < 1) return "<1 ms";
  return v.toFixed(1) + " ms";
}

function compactAnswer(rr) {
  const s = String(rr).replace(/\s+/g, " ").trim();
  return s.length > 80 ? s.slice(0, 80) + "..." : s;
}

function querySummaryText(e) {
  const parts = [];
  if (e.cache_hit) parts.push("缓存命中");
  if (e.upstream) parts.push("↑" + e.upstream);
  if (e.upstream_addr && e.upstream_addr !== e.upstream) parts.push("DNS:" + e.upstream_addr);
  const highlights = [];
  for (const rr of (e.answers || [])) {
    const f = String(rr).split(/\s+/);
    if (f.length < 5) continue;
    const typ = f[3];
    if (typ !== "A" && typ !== "AAAA" && typ !== "CNAME") continue;
    const item = typ + ":" + f[4].replace(/\.$/, "");
    if (!highlights.includes(item)) highlights.push(item);
    if (highlights.length >= 2) break;
  }
  if (highlights.length) return parts.concat(highlights).join(" · ");
  const raw = [];
  for (const rr of (e.answers || [])) {
    const item = compactAnswer(rr);
    if (!item) continue;
    raw.push(item);
    if (raw.length >= 2) break;
  }
  return parts.concat(raw).join(" · ") || e.summary || "";
}

function renderQueryStats(stats) {
  if (!stats) return;
  queryStats = stats;
  const hit = (stats.cache_hit_rate * 100).toFixed(1) + "%";
  $("queryStats").innerHTML = [
    card("总请求数", stats.total),
    card("缓存命中率", hit),
    card("平均耗时 (ms)", stats.avg_elapsed_ms),
    card("内存缓冲", stats.buffered + " / " + stats.max_entries)
  ].join("");
  $("queryDisabledHint").classList.toggle("hidden", !!stats.enabled);
}

function renderQueryTable() {
  const tbody = $("queryTable").querySelector("tbody");
  if (!queryEntries.length) {
    tbody.innerHTML = '<tr><td colspan="7" class="muted">暂无匹配的 DNS 请求</td></tr>';
    $("querySummary").textContent = "显示 0 条";
    return;
  }
  let html = "";
  for (const e of queryEntries) {
    const rc = rcodeInfo(e);
    const qt = qtypeInfo(e);
    const proto = protocolLabels[String(e.protocol || "").toLowerCase()] || (e.protocol || "-");
    const summary = querySummaryText(e);
    html += '<tr class="query-row' + (queryExpandedId === e.id ? " expanded" : "") + '" data-id="' + esc(e.id) + '">' +
      '<td title="' + esc(e.time) + '">' + esc(formatTimeShort(e.time)) + "</td>" +
      '<td><div class="query-client"><span class="query-client-ip">' + esc(e.client_ip || "-") +
        '</span><span class="protocol-tag">' + esc(proto) + "</span></div></td>" +
      '<td title="' + esc(e.qname || "-") + '">' + esc(e.qname || "-") + "</td>" +
      '<td title="' + esc(qt.title) + '">' + esc(qt.cell) + "</td>" +
      '<td class="query-rcode rcode-' + esc(rc.name) + '" title="' + esc(rc.name) + '">' + esc(rc.cell) + "</td>" +
      '<td class="query-elapsed">' + esc(formatElapsed(e.elapsed_ms)) + "</td>" +
      '<td class="query-summary-cell" title="' + esc(summary || e.summary) + '">' + esc(summary) + "</td></tr>";
    if (queryExpandedId === e.id) {
      const answers = (e.answers || []).length
        ? (e.answers || []).join("\n")
        : "(无 Answer 记录)";
      const chain = [
        e.sequence ? "sequence: " + e.sequence : "",
        e.upstream ? "上游 Tag: " + e.upstream : "",
        e.upstream_addr ? "上游 DNS: " + e.upstream_addr : "",
        "缓存命中: " + (e.cache_hit ? "是" : "否"),
        e.error ? "错误: " + e.error : ""
      ].filter(Boolean).join(" · ");
      const detail =
        "原始时间: " + e.time + "\n" +
        "客户端: " + (e.client_ip || "-") + " (" + proto + ")\n" +
        "完整域名: " + (e.qname || "-") + " · 类型: " + qt.title + "\n" +
        "状态: " + rc.detail + "\n" +
        "链路: " + chain + "\n" +
        "耗时拆解 (ms): 总 " + e.elapsed_ms +
        " = cache " + (e.timing ? e.timing.cache_ms : 0) +
        " + upstream " + (e.timing ? e.timing.upstream_ms : 0) +
        " + 其他 " + (e.timing ? e.timing.entry_ms : 0) + "\n\n" +
        "完整应答记录:\n" + answers;
      html += '<tr class="query-detail"><td colspan="7"><pre>' + esc(detail) + "</pre></td></tr>";
    }
  }
  tbody.innerHTML = html;
  $("querySummary").textContent = "显示 " + queryEntries.length + " 条（最多 " + maxQueryRows + " 条，点击行展开详情）";
}

async function loadQueries() {
  try {
    const p = queryFilterParams();
    p.set("source", "all");
    p.set("page", "1");
    p.set("page_size", String(maxQueryRows));
    const res = await api("/queries?" + p.toString());
    queryEntries = res.entries || [];
    renderQueryStats(res.stats);
    renderQueryTable();
  } catch (e) {
    toast(e.message, "error");
  }
}

function stopQueryStream() {
  if (queryStreamCtrl) {
    queryStreamCtrl.abort();
    queryStreamCtrl = null;
  }
}

function startQueryStream() {
  stopQueryStream();
  if (!queryLive) return;
  const ctrl = new AbortController();
  queryStreamCtrl = ctrl;
  const headers = {};
  const token = sessionStorage.getItem("mosdns_token") || "";
  if (token) headers["Authorization"] = "Bearer " + token;
  fetch(apiBase + "/queries/stream", { headers: headers, signal: ctrl.signal })
    .then(async (resp) => {
      if (!resp.ok || !resp.body) throw new Error("实时流连接失败 HTTP " + resp.status);
      const reader = resp.body.getReader();
      const decoder = new TextDecoder();
      let buf = "";
      while (true) {
        const { value, done } = await reader.read();
        if (done) break;
        buf += decoder.decode(value, { stream: true });
        let idx;
        while ((idx = buf.indexOf("\n\n")) >= 0) {
          const frame = buf.slice(0, idx);
          buf = buf.slice(idx + 2);
          let eventName = "message";
          let data = "";
          for (const line of frame.split("\n")) {
            if (line.startsWith("event:")) eventName = line.slice(6).trim();
            else if (line.startsWith("data:")) data += line.slice(5).trim();
          }
          if (!data) continue;
          try {
            const obj = JSON.parse(data);
            if (eventName === "stats") renderQueryStats(obj);
            else if (eventName === "query" && queryMatches(obj) && !queryEntries.some((e) => e.id === obj.id)) {
              queryEntries.unshift(obj);
              if (queryEntries.length > maxQueryRows) queryEntries.length = maxQueryRows;
              renderQueryTable();
            }
          } catch (_) { /* ignore malformed frame */ }
        }
      }
    })
    .catch((e) => {
      if (e.name !== "AbortError") toast("查询记录实时流断开: " + e.message, "error");
    });
}

function scheduleQueryRefresh() {
  clearTimeout(queryFilterTimer);
  queryFilterTimer = setTimeout(loadQueries, 200);
}

async function clearQueries() {
  const ok = await confirmDialog(
    "确认清空查询记录",
    "将清空内存与磁盘中的 DNS 请求记录与统计计数。此操作不可撤销。"
  );
  if (!ok) return;
  try {
    const stats = await api("/queries", { method: "DELETE" });
    queryEntries = [];
    queryExpandedId = null;
    renderQueryStats(stats);
    renderQueryTable();
    toast("查询记录已清空", "ok");
  } catch (e) {
    toast(e.message, "error");
  }
}

function bindEvents() {
  document.querySelectorAll(".tab").forEach((btn) => {
    btn.addEventListener("click", () => {
      document.querySelectorAll(".tab").forEach((b) => b.classList.remove("active"));
      document.querySelectorAll(".panel").forEach((p) => p.classList.remove("active"));
      btn.classList.add("active");
      $("tab-" + btn.dataset.tab).classList.add("active");
      if (btn.dataset.tab === "status") loadStatus();
      if (btn.dataset.tab === "logs") loadLogs();
      if (btn.dataset.tab === "queries") {
        loadQueries();
        startQueryStream();
      } else {
        stopQueryStream();
      }
    });
  });
  $("saveTokenBtn").addEventListener("click", () => {
    const tok = $("tokenInput").value.trim();
    if (tok) sessionStorage.setItem("mosdns_token", tok);
    else sessionStorage.removeItem("mosdns_token");
    $("authHint").textContent = tok ? "Token 已应用（仅当前会话）" : "已清除 Token";
    loadStatus();
  });
  $("refreshStatusBtn").addEventListener("click", loadStatus);
  $("refreshLogsBtn").addEventListener("click", loadLogs);
  $("logAuto").addEventListener("change", () => {
    clearInterval(bindEvents._logTimer);
    if ($("logAuto").checked) bindEvents._logTimer = setInterval(loadLogs, 5000);
  });
  $("loadConfigBtn").addEventListener("click", loadConfig);
  $("validateConfigBtn").addEventListener("click", validateConfig);
  $("saveConfigBtn").addEventListener("click", saveConfig);
  $("rollbackBtn").addEventListener("click", rollbackConfig);
  $("dnsQueryBtn").addEventListener("click", runDNSQuery);
  $("queryLive").addEventListener("change", () => {
    queryLive = $("queryLive").checked;
    if (queryLive) { loadQueries(); startQueryStream(); }
    else stopQueryStream();
  });
  $("querySearch").addEventListener("input", scheduleQueryRefresh);
  $("queryType").addEventListener("change", loadQueries);
  $("queryRcode").addEventListener("change", loadQueries);
  $("refreshQueriesBtn").addEventListener("click", loadQueries);
  $("clearQueriesBtn").addEventListener("click", clearQueries);
  $("queryTable").querySelector("tbody").addEventListener("click", (ev) => {
    const row = ev.target.closest("tr.query-row");
    if (!row) return;
    const id = Number(row.dataset.id);
    queryExpandedId = queryExpandedId === id ? null : id;
    renderQueryTable();
  });
  $("confirmCancelBtn").addEventListener("click", () => closeConfirm(false));
  $("confirmOkBtn").addEventListener("click", () => closeConfirm(true));
}

bindEvents();
loadStatus();
