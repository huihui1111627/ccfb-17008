/* DNS negative-cache simulator frontend — vanilla JS, no external dependencies. */
const $ = (sel, root = document) => root.querySelector(sel);
const $$ = (sel, root = document) => Array.from(root.querySelectorAll(sel));

const state = {
  scenarios: [],
  scenarioById: {},
  paths: [],
  policies: [],
  report: null,
  scenarioId: null,
  selectedPathId: null,
  at: 900,
  verifyTimer: null,
};

function escapeHtml(value) {
  if (value === null || value === undefined) return "";
  return String(value)
    .replaceAll("&", "&amp;")
    .replaceAll("<", "&lt;")
    .replaceAll(">", "&gt;")
    .replaceAll('"', "&quot;");
}

function fmtT(t) {
  if (t === null || t === undefined) return "—";
  const sign = t < 0 ? "-" : "";
  const x = Math.abs(Math.round(t));
  const h = Math.floor(x / 3600);
  const m = Math.floor((x % 3600) / 60);
  const s = x % 60;
  const mm = String(m).padStart(2, "0");
  const ss = String(s).padStart(2, "0");
  return `${sign}${h > 0 ? h + ":" : ""}${mm}:${ss} (t=${t}s)`;
}
function shortT(t) {
  if (t === null || t === undefined) return "—";
  return `${t}s`;
}
async function api(url, options = {}) {
  const opts = { headers: { "Content-Type": "application/json" }, ...options };
  if (opts.body && typeof opts.body !== "string") opts.body = JSON.stringify(opts.body);
  const res = await fetch(url, opts);
  const data = await res.json();
  if (!res.ok || data.error) throw new Error(data.error || `HTTP ${res.status}`);
  return data;
}
let loadingCount = 0;
function loading(on) {
  loadingCount += on ? 1 : -1;
  if (loadingCount < 0) loadingCount = 0;
  $("#loading").classList.toggle("hidden", loadingCount === 0);
}
async function withLoading(fn) {
  loading(true);
  try { return await fn(); } finally { loading(false); }
}

/* Tabs */
$$(".tab").forEach(btn => btn.addEventListener("click", () => {
  $$(".tab").forEach(b => b.classList.remove("active"));
  $$(".tab-panel").forEach(p => p.classList.remove("active"));
  btn.classList.add("active");
  $(`#tab-${btn.dataset.tab}`).classList.add("active");
  if (btn.dataset.tab === "verify") refreshVerifyStatus();
}));

/* ------------------------------------------------------------- initialization */
async function init() {
  const [scenarioData, pathData, env] = await Promise.all([
    api("/api/scenarios"), api("/api/paths"), api("/api/environment"),
  ]);
  state.scenarios = scenarioData.scenarios;
  state.scenarioById = Object.fromEntries(state.scenarios.map(s => [s.id, s]));
  state.paths = pathData.paths;
  state.policies = pathData.policies;
  renderTopStats(env.stats, pathData.paths.length, state.scenarios.length);
  populateScenarioSelects();
  renderEnvironment(env);
  const preferred = "chg-005-delete-add-45s";
  $("#scenarioSelect").value = preferred;
  $("#inferScenarioSelect").value = preferred;
  $("#remediateScenarioSelect").value = "chg-009-delete-add-180s";
  await loadScenario(preferred);
}

function renderTopStats(stats, pathCount, scenarioCount) {
  $("#topStats").innerHTML = [
    [stats.zone_count, "权威区域"],
    [stats.distinct_name_count, "域名"],
    [stats.record_count, "记录"],
    [pathCount, "解析路径"],
    [scenarioCount, "变更操作"],
  ].map(([v, l]) => `<div class="top-stat"><b>${v}</b><span>${l}</span></div>`).join("");
}

function populateScenarioSelects() {
  const groups = {};
  for (const s of state.scenarios) (groups[s.category] ||= []).push(s);
  const html = Object.entries(groups).map(([cat, items]) =>
    `<optgroup label="${escapeHtml(cat)}">${items.map(s => `<option value="${s.id}">${escapeHtml(s.title)}</option>`).join("")}</optgroup>`
  ).join("");
  $("#scenarioSelect").innerHTML = state.scenarios.map(s => `<option value="${s.id}">${escapeHtml(s.id)} · ${escapeHtml(s.title)}</option>`).join("");
  $("#inferScenarioSelect").innerHTML = html;
  $("#remediateScenarioSelect").innerHTML = html;
  $("#scenarioSelect").addEventListener("change", e => loadScenario(e.target.value));
  $("#reloadScenario").addEventListener("click", () => loadScenario($("#scenarioSelect").value, true));
  $("#inferScenarioSelect").addEventListener("change", e => { $("#scenarioSelect").value = e.target.value; });
  $("#remediateScenarioSelect").addEventListener("change", e => { $("#scenarioSelect").value = e.target.value; });
}

/* ------------------------------------------------------------- scenario report */
async function loadScenario(id, force = false) {
  state.scenarioId = id;
  $("#scenarioSelect").value = id;
  $("#inferScenarioSelect").value = id;
  try {
    state.report = await withLoading(() => api(`/api/scenarios/${id}/report${force ? `?t=${Date.now()}` : ""}`));
  } catch (e) {
    alert(`加载失败: ${e.message}`);
    return;
  }
  const s = state.report.scenario;
  $("#scenarioTitle").textContent = `${s.id} · ${s.title}`;
  $("#scenarioDesc").textContent = s.description;
  renderOps(s.ops);
  renderSummary();
  renderCompare();
  const affected = Object.entries(state.report.paths).find(([, p]) => p.dns.affected);
  const firstPid = state.report.worst_path_id || affected?.[0] || state.paths[0].id;
  const firstFail = state.report.paths[firstPid]?.dns?.first_failure;
  state.selectedPathId = firstPid;
  state.at = firstFail ?? Math.min(...s.ops.map(o => o.at)) + 300;
  renderTimeline();
  renderPathTable();
  renderPathSelect();
  $("#pathSelect").value = firstPid;
  $("#timeSlider").min = -s.warmup;
  $("#timeSlider").max = s.horizon;
  $("#timeSlider").value = state.at;
  $("#timeNumber").value = state.at;
  $("#timeNumber").min = -s.warmup;
  $("#timeNumber").max = s.horizon;
  await loadCacheState();
}

function renderOps(ops) {
  $("#scenarioOps").innerHTML = ops.map(op => {
    const cls = op.action.includes("delete") ? "delete" : op.action.includes("add") ? "add" : "replace";
    const val = op.value ? ` → ${escapeHtml(op.value)}` : "";
    return `<span class="op-chip ${cls}">t=${op.at}s · ${escapeHtml(op.action)} · ${escapeHtml(op.name)}${val}</span>`;
  }).join("");
}

function renderSummary() {
  const r = state.report;
  const paths = Object.values(r.paths);
  const affected = paths.filter(p => p.dns.affected).length;
  const queries = paths.reduce((n, p) => n + p.observations.length, 0);
  const perfect = r.prediction?.comparison?.perfect;
  const worst = r.worst_path_id ? r.paths[r.worst_path_id] : null;
  const worstRecovery = worst?.dns?.recovery;
  $("#summaryCards").innerHTML = [
    [r.path_count, "解析路径", ""],
    [affected, "出现解析失败", affected ? "bad" : "good"],
    [queries, "逐条真跑查询/探测", ""],
    [perfect ? "完全一致" : "存在差异", "预测 vs 实际", perfect ? "good" : "bad"],
    [worst ? worst.spec.label : "无", "最晚路径", worst ? "warn" : "good"],
    [worstRecovery === null || worstRecovery === undefined ? "—" : fmtT(worstRecovery), "最晚首次成功", worst ? "bad" : "good"],
  ].map(([b, span, cls]) => `<div class="stat ${cls}"><b>${escapeHtml(b)}</b><span>${span}</span></div>`).join("");
}

function renderCompare() {
  const c = state.report.prediction.comparison;
  $("#compareBadge").innerHTML = c.perfect
    ? `<span class="badge good">✓ ${c.compared_queries} 次查询预测与实际逐条一致</span>`
    : `<span class="badge bad">${c.mismatch_count} 条查询不一致 / ${c.summary_mismatch_count} 条汇总不一致</span>`;
}

/* Timeline SVG */
function timelineDomain() {
  const s = state.report.scenario;
  let lo = Math.min(...s.ops.map(o => o.at)) - 600;
  let hi = Math.max(...s.ops.map(o => o.at)) + 900;
  for (const p of Object.values(state.report.paths)) {
    hi = Math.max(hi, p.dns.recovery ?? (p.dns.last_failure !== null ? p.dns.last_failure + 1800 : hi));
  }
  return { lo: Math.max(-s.warmup, lo), hi: Math.min(s.horizon, hi + 900) };
}

function renderTimeline() {
  const { lo, hi } = timelineDomain();
  const W = 1240, left = 300, right = 40, top = 34, rowH = 38;
  const pids = state.paths.map(p => p.id).filter(id => state.report.paths[id]);
  const H = top + pids.length * rowH + 40;
  const x = t => left + ((t - lo) / Math.max(1, hi - lo)) * (W - left - right);
  const ticks = Array.from({ length: 9 }, (_, i) => lo + (hi - lo) * i / 8);
  let svg = `<svg class="timeline-svg" viewBox="0 0 ${W} ${H}" role="img">`;
  svg += ticks.map(t => `<line class="tl-grid" x1="${x(t)}" x2="${x(t)}" y1="${top - 8}" y2="${H - 24}"/>
    <text class="tl-axis" x="${x(t) + 3}" y="${H - 8}">${Math.round(t)}s</text>`).join("");
  state.report.scenario.ops.forEach(op => {
    svg += `<line class="tl-op" x1="${x(op.at)}" x2="${x(op.at)}" y1="${top - 8}" y2="${H - 24}">
      <title>${escapeHtml(op.action)} ${escapeHtml(op.name)} @${op.at}s</title></line>`;
    svg += `<text class="tl-axis" x="${x(op.at) + 4}" y="16" fill="#7c3aed">${escapeHtml(op.action)} @${op.at}s</text>`;
  });
  pids.forEach((pid, i) => {
    const p = state.report.paths[pid];
    const spec = p.spec;
    const y = top + i * rowH;
    const selected = pid === state.selectedPathId;
    svg += `<rect class="tl-row-bg ${selected ? "selected" : ""}" data-path="${pid}" x="8" y="${y}" width="${W - 16}" height="${rowH - 5}" rx="8"/>`;
    svg += `<text class="tl-label" data-path="${pid}" x="18" y="${y + 16}">${escapeHtml(spec.label)}</text>`;
    svg += `<text class="tl-axis" data-path="${pid}" x="18" y="${y + 30}">${escapeHtml(spec.region)} · ${spec.interval}s</text>`;
    const d = p.dns;
    if (d.affected && d.first_failure !== null) {
      const end = d.recovery ?? Math.min(hi, (d.last_failure ?? d.first_failure) + spec.interval * 2);
      svg += `<rect class="tl-fail" data-path="${pid}" x="${x(d.first_failure)}" y="${y + 7}" width="${Math.max(4, x(end) - x(d.first_failure))}" height="20">
        <title>${escapeHtml(spec.label)}: ${d.first_failure}→${d.recovery ?? "未恢复"}</title></rect>`;
      if (d.recovery !== null) svg += `<line class="tl-recover" x1="${x(d.recovery)}" x2="${x(d.recovery)}" y1="${y + 4}" y2="${y + 30}"/>`;
    }
    for (const o of p.observations) {
      if (o.qname !== state.report.scenario.target || o.time < lo || o.time > hi) continue;
      const cx = x(o.time), cy = y + 17;
      const cls = o.dns_ok ? "tl-dot-ok" : "tl-dot-bad";
      svg += `<circle class="${cls}" data-path="${pid}" data-time="${o.time}" cx="${cx}" cy="${cy}" r="3.2">
        <title>${o.time}s ${o.rcode_name} ${o.dns_ok ? "OK" : "FAIL"} ${o.blocker_level ? "阻塞:" + o.blocker_level : ""}</title></circle>`;
      if (o.served_stale) svg += `<circle class="tl-dot-stale" data-path="${pid}" data-time="${o.time}" cx="${cx}" cy="${cy}" r="6"/>`;
    }
  });
  svg += `</svg>`;
  $("#timeline").innerHTML = svg;
  $$("#timeline [data-path]").forEach(el => el.addEventListener("click", ev => {
    const pid = el.getAttribute("data-path");
    const t = el.getAttribute("data-time");
    selectPath(pid, t ? Number(t) : state.report.paths[pid].dns.first_failure);
  }));
}

function modeBlocker(observations) {
  const counts = {};
  for (const o of observations) if (o.blocker_level) counts[o.blocker_level] = (counts[o.blocker_level] || 0) + 1;
  return Object.entries(counts).sort((a, b) => b[1] - a[1])[0]?.[0] || "—";
}

function renderPathTable() {
  const predPaths = state.report.prediction.paths;
  const rows = state.paths.filter(p => state.report.paths[p.id]).map(cat => {
    const pid = cat.id;
    const p = state.report.paths[pid];
    const pred = predPaths[pid].dns;
    const act = p.dns;
    const summaryMatch = pred.first_failure === act.first_failure && pred.recovery === act.recovery;
    const blocker = modeBlocker(p.observations);
    return `<tr class="clickable ${pid === state.selectedPathId ? "selected" : ""}" data-path="${pid}">
      <td><b>${escapeHtml(cat.label)}</b><div class="muted small">${escapeHtml(cat.region)} · ${escapeHtml(cat.network)}</div></td>
      <td>${cat.interval}s<div class="muted small">phase ${cat.phase}</div></td>
      <td>${shortT(pred.first_failure)}</td>
      <td>${shortT(act.first_failure)}</td>
      <td>${shortT(pred.recovery)}</td>
      <td>${shortT(act.recovery)}</td>
      <td>${summaryMatch ? '<span class="pill ok">一致</span>' : '<span class="pill no">差异</span>'}</td>
      <td>${act.failed_query_count}</td>
      <td>${escapeHtml(blocker)}</td>
    </tr>`;
  }).join("");
  $("#pathTable tbody").innerHTML = rows;
  $$("#pathTable tbody tr").forEach(tr => tr.addEventListener("click", () => {
    const pid = tr.getAttribute("data-path");
    selectPath(pid, state.report.paths[pid].dns.first_failure ?? state.at);
  }));
}

function renderPathSelect() {
  $("#pathSelect").innerHTML = state.paths
    .filter(p => state.report.paths[p.id])
    .map(p => `<option value="${p.id}">${escapeHtml(p.label)}</option>`).join("");
  $("#pathSelect").value = state.selectedPathId;
  $("#pathSelect").onchange = () => selectPath($("#pathSelect").value, state.at);
  $("#timeSlider").oninput = e => { state.at = Number(e.target.value); $("#timeNumber").value = state.at; $("#timeLabel").textContent = state.at; };
  $("#timeSlider").onchange = () => loadCacheState();
  $("#timeNumber").onchange = e => {
    state.at = Number(e.target.value); $("#timeSlider").value = state.at; $("#timeLabel").textContent = state.at; loadCacheState();
  };
  $("#loadTrace").onclick = loadTrace;
}

async function selectPath(pid, at) {
  state.selectedPathId = pid;
  if (at !== null && at !== undefined && !Number.isNaN(Number(at))) state.at = Number(at);
  $("#pathSelect").value = pid;
  $("#timeSlider").value = state.at;
  $("#timeNumber").value = state.at;
  $("#timeLabel").textContent = state.at;
  renderTimeline();
  renderPathTable();
  await loadCacheState();
  $("#inspectorCard").scrollIntoView({ behavior: "smooth", block: "nearest" });
}

async function loadCacheState() {
  if (!state.scenarioId || !state.selectedPathId) return;
  $("#timeLabel").textContent = state.at;
  const data = await api(`/api/scenarios/${state.scenarioId}/state?path=${encodeURIComponent(state.selectedPathId)}&at=${state.at}`);
  renderCaches(data.caches);
}

function renderCaches(caches) {
  $("#cacheInspector").innerHTML = caches.map(level => {
    const entries = level.entries.length ? level.entries.map(e => {
      const cls = `entry ${e.kind} ${e.state}`;
      const answers = (e.answers || []).map(a => `<div>→ ${escapeHtml(a.data)} <span class="muted">TTL ${a.ttl}</span></div>`).join("");
      const purge = level.policy.purge?.methods?.[0] || "";
      return `<div class="${cls}">
        <div class="row-between"><b>${e.kind === "negative" ? "否定 / " + escapeHtml(e.rcode) : "正向"} · ${escapeHtml(e.scope)}</b><span class="state-${e.state}">${e.state}</span></div>
        <div class="entry-meta" style="margin-top:6px">
          <div>属主<br><b>${escapeHtml(e.owner)}</b></div>
          <div>写入/过期<br><b>${e.stored_at} → ${e.expires_at}</b></div>
          <div>权威 TTL<br><b>${e.authoritative_ttl}s</b></div>
          <div>clamp 后<br><b>${e.effective_ttl}s</b></div>
          <div>剩余<br><b>${e.remaining_ttl}s</b></div>
          <div>stale 至<br><b>${e.stale_until}</b></div>
        </div>
        ${e.soa ? `<div class="small muted">SOA: ${escapeHtml(e.soa.data || "")}</div>` : ""}
        ${answers}
      </div>`;
    }).join("") : `<p class="muted small body">该时刻没有条目（可能尚未查询、已过期或已被清除）。</p>`;
    const pol = level.policy;
    return `<section class="cache-level">
      <header><b>${escapeHtml(level.label)}</b><span>${escapeHtml(level.layer)} · 正向 clamp [${pol.positive_min_ttl}, ${pol.positive_max_ttl}] · 否定 [${pol.negative_min_ttl}, ${pol.negative_max_ttl}]${pol.negative_subtree ? " · 子树推广" : ""}</span></header>
      <div class="body">${entries}<div class="small muted">清除：${escapeHtml(pol.purge?.methods?.join(" / ") || "仅等待")}</div></div>
    </section>`;
  }).join("");
}

async function loadTrace() {
  const data = await withLoading(() => api(`/api/scenarios/${state.scenarioId}/trace?path=${encodeURIComponent(state.selectedPathId)}&at=${state.at}`));
  $("#tracePanel").classList.remove("hidden");
  const lines = (data.traces || []).map(e => {
    return [
      `${e.time ?? ""}s`, e.level_label || e.level_id || "", e.action || "",
      e.kind || "", e.rcode || "", e.base_negative_ttl !== undefined ? `baseNeg=${e.base_negative_ttl}` : "",
      e.effective_negative_ttl !== undefined ? `effNeg=${e.effective_negative_ttl}` : "",
      e.base_ttl !== undefined ? `base=${e.base_ttl} eff=${e.effective_ttl}` : "",
      e.expires_at !== undefined ? `exp=${e.expires_at}` : "", e.scope || "", e.via_ns || "", e.error || ""
    ].filter(Boolean).join(" | ");
  });
  $("#traceContent").textContent = lines.join("\n") || "该时刻没有追踪事件；请选择一个查询发生的时刻。";
}

/* ------------------------------------------------------------- inference */
$("#loadSampleInfer").addEventListener("click", () => runInfer(true).catch(e => alert(`反推失败：${e.message}`)));
$("#runInfer").addEventListener("click", () => {
  const txt = $("#inferRecords").value.trim();
  if (!txt) return runInfer(true).catch(e => alert(`反推失败：${e.message}`));
  try { JSON.parse(txt); } catch (e) { alert("记录不是合法 JSON"); return; }
  runInfer(false).catch(e => alert(`反推失败：${e.message}`));
});

async function runInfer(useSample) {
  const scenario_id = $("#inferScenarioSelect").value;
  let records;
  if (!useSample) records = JSON.parse($("#inferRecords").value);
  const data = await withLoading(() => api("/api/infer", { method: "POST", body: { scenario_id, records, use_sample: useSample || !records } }));
  if (data.sample_records?.length) $("#inferRecords").value = JSON.stringify(data.sample_records, null, 2);
  renderInfer(data);
}

function renderInfer(data) {
  const rollup = data.level_rollup.map(x => `<span class="pill ${x.best_confidence > .9 ? "no" : "muted"}">${escapeHtml(x.level_label)} · ${x.path_count} 路径 · 置信 ${x.best_confidence}${x.subtree ? " · 子树" : ""}</span>`).join(" ");
  const critical = (data.critical_by_path || []).map(s => `<tr>
    <td><b>${escapeHtml(s.path_label)}</b><div class="muted small">${escapeHtml(s.path_id)}</div></td>
    <td><span class="pill no">${escapeHtml(s.level_label)}</span><div class="muted small">${escapeHtml(s.layer)} · ${s.scope === "subtree" ? "子树推广" : "精确"}</div></td>
    <td>${s.records_explained}/${s.records_in_group}</td>
    <td>${s.latest_stored_at}s → <b>${s.latest_expires_at}s</b></td>
    <td>${shortT(s.observed_recovery)}</td>
  </tr>`).join("");
  const suspects = data.suspects.map((s, i) => `<div class="card suspect rank${i + 1}">
    <div class="row-between"><h3>#${i + 1} ${escapeHtml(s.level_label)} <span class="pill muted">${escapeHtml(s.layer)}</span></h3><span class="badge ${s.confidence > .9 ? "bad" : "warn"}">置信度 ${s.confidence}</span></div>
    <b>${escapeHtml(s.path_label)}</b> <span class="muted">${escapeHtml(s.region)} · ${escapeHtml(s.path_id)}</span>
    <div class="kv">
      <div>解释记录<b>${s.records_explained}/${s.records_in_group}</b></div>
      <div>估算写入<b>${s.earliest_stored_at}~${s.latest_stored_at}s</b></div>
      <div>最晚过期<b>${fmtT(s.latest_expires_at)}</b></div>
      <div>实际恢复<b>${fmtT(s.observed_recovery)}</b></div>
      <div>范围<b>${s.scope === "subtree" ? "整棵子树" : "精确 QNAME"}</b></div>
      <div>有效否定 TTL<b>${s.effective_ttl}s</b></div>
    </div>
    <ul>${s.reasons.map(r => `<li>${escapeHtml(r)}</li>`).join("")}</ul>
  </div>`).join("");
  $("#inferResult").innerHTML = `<div class="card"><h3>反推结论</h3><p class="muted">${escapeHtml(data.method)}</p><div class="ops">${rollup}</div>
    <h4>每条用户路径上最晚仍持有否定条目的缓存级</h4>
    <div class="table-wrap"><table><thead><tr><th>用户路径</th><th>最可能的最晚阻塞级</th><th>解释记录</th><th>估算有效期</th><th>实际恢复</th></tr></thead><tbody>${critical || '<tr><td colspan="5">无</td></tr>'}</tbody></table></div>
    <p class="small muted">共 ${data.record_count} 条记录，带路径分组：${JSON.stringify(data.labeled_path_groups)}</p></div>${suspects || '<div class="card">没有找到覆盖这些时间的否定缓存条目。</div>'}`;
}

/* ------------------------------------------------------------- safe plan */
$("#runSafePlan").addEventListener("click", runSafePlan);
async function runSafePlan() {
  try {
    const body = {
      target: $("#safeTarget").value,
      new_value: $("#safeNewValue").value,
      low_ttl: Number($("#safeLowTtl").value),
      low_negative: Number($("#safeLowNeg").value),
    };
    const data = await withLoading(() => api("/api/safe-plan", { method: "POST", body }));
  const lead = data.lead;
  $("#safeFormula").textContent = lead.formula;
  const v = data.verification;
  $("#safeResult").innerHTML = `
    <div class="card">
      <div class="row-between"><h2>计算结果与模拟验证</h2><span class="badge ${v.zero_nxdomain ? "good" : "bad"}">${v.zero_nxdomain ? `✓ ${v.target_queries} 次查询无 NXDOMAIN` : "仍有否定应答"}</span></div>
      <div class="stat-cards">
        <div class="stat warn"><b>${lead.advance_seconds}s / ${lead.advance_minutes} 分</b><span>需提前调小 TTL 并等待</span></div>
        <div class="stat"><b>${lead.post_add_wait_seconds}s</b><span>加新记录后重叠等待</span></div>
        <div class="stat"><b>${lead.old_positive_ttl}s</b><span>旧正向 TTL</span></div>
        <div class="stat"><b>${lead.old_negative_ttl}s</b><span>旧 SOA 否定 TTL</span></div>
        <div class="stat ${v.prediction_perfect ? "good" : "bad"}"><b>${v.prediction_perfect ? "一致" : v.prediction_mismatches}</b><span>安全剧本预测校验</span></div>
      </div>
    </div>
    <div class="card"><h3>安全操作步骤</h3>${data.steps.map(s => `<div class="step"><div class="time">t=${s.at}s</div><div>${escapeHtml(s.action)}</div></div>`).join("")}</div>
    <div class="card"><h3>最受限的 5 条路径</h3><div class="table-wrap"><table><thead><tr><th>路径</th><th>查询间隔</th><th>正向提前量</th><th>加记录后等待</th><th>若已被否定的额外等待</th></tr></thead><tbody>
      ${lead.limiting_paths.map(p => `<tr><td>${escapeHtml(p.label)}<div class="muted small">${escapeHtml(p.path_id)}</div></td><td>${p.interval}s</td><td>${p.positive_lead_s}s</td><td>${p.post_add_wait_s}s</td><td>${p.negative_lead_if_poisoned_s}s</td></tr>`).join("")}
    </tbody></table></div></div>`;
  } catch (e) {
    alert(`安全方案计算失败：${e.message}`);
  }
}

/* ------------------------------------------------------------- remediation */
$("#runRemediate").addEventListener("click", runRemediate);
const VARIANT_NAMES = {
  wait_only: ["不主动清除", "等待 TTL 自然过期"],
  endpoint: ["只清终端", "App + OS"],
  recursor_only: ["只清递归", "运营商/公共/企业递归"],
  shared: ["清共享层", "递归 + 转发器 + 路由器"],
  all: ["全量有序清除", "共享层 → OS → App"],
};
async function runRemediate() {
  try {
    const purge_at = $("#purgeAt").value ? Number($("#purgeAt").value) : null;
    const data = await withLoading(() => api("/api/remediate", { method: "POST", body: { scenario_id: $("#remediateScenarioSelect").value, purge_at } }));
    renderRemediate(data);
  } catch (e) {
    alert(`补救模拟失败：${e.message}`);
  }
}
function renderRemediate(data) {
  const cards = Object.entries(data.variants).map(([key, v]) => `<div class="variant ${key === "all" ? "rank1" : ""}">
    <h4>${VARIANT_NAMES[key][0]}</h4><div class="muted small">${VARIANT_NAMES[key][1]}</div>
    <div class="kv"><div>受影响路径<b>${v.affected_path_count}</b></div><div>恢复路径<b>${v.recovered_path_count}</b></div><div>最晚恢复<b>${shortT(v.worst_recovery)}</b></div><div>清除后耗时<b>${v.worst_seconds_after_purge}s</b></div></div>
  </div>`).join("");
  const baseRows = data.variants.wait_only.rows;
  const matrix = baseRows.filter(r => r.affected).map(base => {
    const cells = ["wait_only", "endpoint", "recursor_only", "shared", "all"].map(k => {
      const row = data.variants[k].rows.find(x => x.path_id === base.path_id);
      const cls = k === "wait_only" ? "" : row.improvement_seconds > 0 ? "ok" : row.recovery && row.recovery > base.recovery ? "no" : "muted";
      return `<td><span class="pill ${cls}">${shortT(row.recovery)}${k !== "wait_only" && row.improvement_seconds ? ` (-${row.improvement_seconds}s)` : ""}</span></td>`;
    }).join("");
    return `<tr><td>${escapeHtml(base.label)}<div class="muted small">${escapeHtml(base.region)}</div></td>${cells}</tr>`;
  }).join("");
  const catalog = data.catalog.map(c => `<tr><td>${escapeHtml(c.label)}</td><td>${c.layer}</td><td>[${c.negative_bounds.join(", ")}]</td><td>${c.negative_subtree ? "是" : "否"}</td><td>${c.purge?.control || "wait"}</td><td>${escapeHtml((c.purge?.methods || []).join("；"))}</td></tr>`).join("");
  $("#remediateResult").innerHTML = `
    <div class="card"><h3>清除时刻 t=${data.purge_at}s（权威恢复于 t=${data.restore_at}s）</h3><div class="variant-grid">${cards}</div>
      <ul>${data.recommendations.map(r => `<li>${escapeHtml(r)}</li>`).join("")}</ul>
    </div>
    <div class="card"><h3>各路径在不同补救组合下的首次成功时刻</h3><div class="table-wrap"><table><thead><tr><th>路径</th><th>等待</th><th>终端</th><th>递归</th><th>共享</th><th>全量</th></tr></thead><tbody>${matrix}</tbody></table></div>
      <p class="muted small">红色/变长表示只清下游但上游仍有 NXDOMAIN，终端重新缓存甚至被 min-TTL 策略延长；必须先清真正持有的共享阻塞点，或全链路有序清除。</p>
    </div>
    <div class="card"><h3>可主动清除的缓存级别与方法</h3><div class="table-wrap"><table><thead><tr><th>组件画像</th><th>层级</th><th>否定 TTL 上下限</th><th>子树推广</th><th>控制方式</th><th>清除方法</th></tr></thead><tbody>${catalog}</tbody></table></div></div>`;
}

/* ------------------------------------------------------------- verification */
$("#startVerify").addEventListener("click", async () => {
  await api("/api/verify/start", { method: "POST" });
  pollVerify();
});
function pollVerify() {
  if (state.verifyTimer) clearInterval(state.verifyTimer);
  const tick = async () => {
    const s = await api("/api/verify");
    $("#verifyProgress").textContent = s.status === "running" ? `正在真跑 ${s.completed}/${s.total}：${s.current || ""}` : s.status === "done" ? "验证完成" : s.status === "error" ? `错误：${s.error}` : "空闲";
    if (s.status === "done") {
      clearInterval(state.verifyTimer); state.verifyTimer = null; renderVerify(s.report);
    }
  };
  tick();
  state.verifyTimer = setInterval(tick, 1500);
}
async function refreshVerifyStatus() {
  const s = await api("/api/verify");
  if (s.status === "running") pollVerify();
  else if (s.status === "done") renderVerify(s.report);
  $("#verifyProgress").textContent = s.status === "running" ? `正在真跑 ${s.completed}/${s.total}` : s.status === "done" ? "验证完成" : "";
}
function renderVerify(r) {
  if (!r) return;
  $("#verifySummary").innerHTML = [
    [r.all_perfect ? "全部通过" : "存在差异", "预测/实际一致性", r.all_perfect ? "good" : "bad"],
    [`${r.perfect_count}/${r.total}`, "完全一致剧本", r.all_perfect ? "good" : "bad"],
    [`${r.elapsed_seconds}s`, "真跑耗时", ""],
    [r.wire_roundtrip_ok ? "通过" : "失败", "DNS 报文 roundtrip", r.wire_roundtrip_ok ? "good" : "bad"],
    [r.environment.zone_count, "区域", ""],
    [r.environment.record_count, "记录", ""],
  ].map(([b, s, c]) => `<div class="stat ${c}"><b>${b}</b><span>${s}</span></div>`).join("");
  $("#verifyTable tbody").innerHTML = r.rows.map(x => `<tr>
    <td><b>${escapeHtml(x.title)}</b><div class="muted small">${escapeHtml(x.scenario_id)}</div></td>
    <td>${escapeHtml(x.category)}</td><td>${x.compared_queries}</td>
    <td>${x.mismatch_count + x.summary_mismatch_count}</td><td>${x.affected_paths}/${x.path_count}</td>
    <td>${shortT(x.worst_recovery)}</td><td>${x.nxdomain_responses}</td>
    <td>${x.perfect ? '<span class="pill ok">PASS</span>' : '<span class="pill no">FAIL</span>'}</td>
  </tr>`).join("");
}

/* ------------------------------------------------------------- environment */
function renderEnvironment(env) {
  $("#envStats").innerHTML = [
    [env.stats.zone_count, "区域"], [env.stats.distinct_name_count, "不同域名"], [env.stats.record_count, "记录"],
    [env.stats.tlds.join(" "), "TLD"], [env.stats.negative_ttls.join("/"), "SOA 否定 TTL 集合"],
  ].map(([b, s]) => `<div class="stat"><b>${escapeHtml(b)}</b><span>${escapeHtml(s)}</span></div>`).join("");
  $("#zoneList").innerHTML = env.zones.slice(0, 12).map(z => `<div class="zone"><b>${escapeHtml(z.name)}</b>
    <div class="small muted">SOA TTL ${z.soa_ttl} · MIN ${z.minimum} · 否定缓存 TTL <b>${z.negative_ttl}</b> · ${z.record_count} records</div></div>`).join("");
}
$("#wireCheck").addEventListener("click", async () => {
  const data = await withLoading(() => api("/api/wire-check"));
  $("#wireResult").classList.remove("hidden");
  $("#wireResult").textContent = JSON.stringify(data, null, 2);
});

init().catch(err => {
  console.error(err);
  alert(`初始化失败: ${err.message}`);
});
