/* APTGuard 前端逻辑 v1.1.0 */
const $ = (s, r = document) => r.querySelector(s);
const $$ = (s, r = document) => Array.from(r.querySelectorAll(s));

const SEV_CN = {critical: "严重", high: "高危", medium: "中危", low: "低危"};
const SEV_COLOR = {critical: "#ff4d5e", high: "#ff9f43", medium: "#4ea8ff", low: "#9aa7b8"};
const CAT_COLORS = ["#38bdf8", "#a78bfa", "#fbbf24", "#60a5fa", "#ff4d5e"];
const PAGE_TITLES = {
  topo: "拓扑总览", flows: "会话分析", dns: "DNS与域名", alerts: "告警与IOC",
  system: "系统取证", chains: "攻击链关联", attack: "ATT&CK 映射", family: "家族知识库",
  iocs: "情报IOC", respond: "处置方案",
};

let state = {
  tab: "topo", overview: null, topo: null, findings: [], attack: [], chains: [], iocMeta: null,
  sevFilter: "", intelSites: null, detailNode: null,
  topoChart: null, histChart: null, familyOpen: {},
  topoSig: null, detailToken: 0, sysPollTimer: null,
};

/* ---------------- 基础工具 ---------------- */
function esc(s) {
  return String(s == null ? "" : s).replace(/[&<>"']/g,
    c => ({"&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;"}[c]));
}
function fmtTs(ts) {
  if (!ts) return "-";
  return new Date(ts * 1000).toLocaleString("zh-CN", {hour12: false});
}
function fmtBytes(b) {
  b = Number(b) || 0;
  const u = ["B", "KB", "MB", "GB", "TB"];
  let i = 0;
  while (b >= 1024 && i < 4) { b /= 1024; i++; }
  return (i ? b.toFixed(1) : b) + u[i];
}
function toast(msg, ok) {
  const t = $("#toast");
  t.textContent = msg;
  t.style.borderColor = ok === false ? "var(--red)" : "var(--accent)";
  t.style.display = "block";
  clearTimeout(t._timer);
  t._timer = setTimeout(() => t.style.display = "none", 3200);
}
async function api(path, opts) {
  opts = opts || {};
  // 统一为所有写请求注入 CSRF token(JSON body / FormData / 空body),
  // 配合后端 before_request 守卫, 避免跨站触发抓包/导入/清IOC等操作
  const token = state.overview && state.overview.csrf_token;
  const method = (opts.method || "GET").toUpperCase();
  if (token && method !== "GET" && method !== "HEAD") {
    if (opts.body instanceof FormData) {
      if (!opts.body.has("token")) opts.body.append("token", token);
    } else if (typeof opts.body === "string") {
      try {
        const o = JSON.parse(opts.body);
        if (o && typeof o === "object" && !o.token) {
          o.token = token;
          opts.body = JSON.stringify(o);
        }
      } catch (e) { /* 非JSON body 不处理 */ }
    } else if (opts.body == null) {
      opts.body = JSON.stringify({token});
      opts.headers = Object.assign({"Content-Type": "application/json"}, opts.headers || {});
    }
  }
  const r = await fetch(path, opts);
  if (!r.ok) throw new Error(path + " -> " + r.status);
  const ct = r.headers.get("content-type") || "";
  return ct.includes("json") ? r.json() : r.text();
}
function copyText(text) {
  navigator.clipboard.writeText(text).then(() => toast("已复制"))
    .catch(() => {
      const ta = document.createElement("textarea");
      ta.value = text; document.body.appendChild(ta);
      ta.select(); document.execCommand("copy"); ta.remove(); toast("已复制");
    });
}

/* ---------------- 情报跳转 ---------------- */
async function loadIntelSites() {
  if (state.intelSites) return;
  try { state.intelSites = await api("/api/intel/sites"); } catch (e) { state.intelSites = {}; }
}
function intelRow(intel) {
  if (!state.intelSites) loadIntelSites();
  if (!intel) return "";
  const parts = [];
  const add = (type, values) => {
    if (!values || !values.length || !state.intelSites) return;
    const v = String(values[0]).trim();
    if (!v || v === "本机" || v === "无") return;
    const sites = (state.intelSites[type] || []).slice(0, 5);
    if (!sites.length) return;
    parts.push('<span class="lbl">' + (type === "ip" ? "IP情报" : type === "domain" ? "域名情报" :
      type === "hash" ? "哈希情报" : "文件情报") + ':</span>' +
      sites.map(s => '<a href="' + esc(s.url.replace("{v}", encodeURIComponent(v))) +
        '" target="_blank" rel="noopener">' + esc(s.name) + "</a>").join("") +
      ' <a href="#" class="intel-lookup" data-type="' + esc(type) + '" data-value="' + esc(v) +
      '" style="color:#7ee787">在线查询</a>');
  };
  add("ip", intel.ips);
  add("domain", intel.domains);
  add("hash", intel.hashes);
  add("process", intel.process);
  if (!parts.length) return "";
  return '<div class="intel-row">' + parts.join('<br style="display:none">') + "</div>";
}

/* ---------------- 一键处置 ---------------- */
function actBtn(action, params, label, desc, red) {
  const pj = esc(JSON.stringify(params || {}));
  return '<button class="act-btn' + (red ? " red" : "") + '" data-action="' + esc(action) +
    '" data-params="' + pj + '" data-desc="' + esc(desc || "") + '">' + esc(label) + "</button>";
}
document.addEventListener("click", e => {
  // 家族徽章(事件委托, 避免inline JS上下文的转义问题)
  const fam = e.target.closest("[data-family]");
  if (fam) { showFamily(fam.dataset.family); return; }
  const lk = e.target.closest(".intel-lookup");
  if (lk) {
    e.preventDefault();
    const type = lk.dataset.type, value = lk.dataset.value;
    toast("查询中…");
    api("/api/intel/lookup", {
      method: "POST", headers: {"Content-Type": "application/json"},
      body: JSON.stringify({type, value}),
    })
      .then(r => {
        if (r.blocked) { toast("已拦截: " + r.error, false); return; }
        if (r.data) {
          const d = r.data;
          const sum = d.malicious != null
            ? ("恶意 " + d.malicious + "/" + d.total + " · 标签 " + (d.tags || []).slice(0, 4).join(","))
            : ("情报命中 " + (d.pulse_count != null ? d.pulse_count + " 条" : JSON.stringify(d).slice(0, 60)));
          toast((r.cached ? "[缓存] " : "") + sum, d.malicious === 0);
        } else { toast(r.error || "无情报结果", false); }
      }).catch(err => toast("查询失败: " + err, false));
    return;
  }
  const el = e.target.closest("[data-action]");
  if (!el) return;
  e.stopPropagation();
  let params = {};
  try { params = JSON.parse(el.dataset.params || "{}"); } catch (err) {}
  confirmExecute(el.dataset.action, params, el.dataset.desc || "");
});
function confirmExecute(action, params, desc) {
  const meta = {
    block_ip_out: "防火墙封禁出站IP", block_ip_in: "防火墙封禁入站IP",
    kill_pid: "结束进程树", del_reg_value: "删除注册表键值",
    quarantine_file: "隔离文件(移入 APTGuard_Quarantine)",
    remove_startup_file: "隔离启动项文件", task_disable: "禁用计划任务",
    task_delete: "禁用并删除计划任务", service_disable: "停止并禁用服务",
    service_delete: "停止并删除服务", del_ifeo: "删除IFEO Debugger劫持",
    wmi_remove_consumer: "删除WMI事件消费者", wmi_remove_filter: "删除WMI事件过滤器",
    wmi_remove_bindings: "删除WMI订阅绑定", del_host_line: "清理hosts行(自动备份)",
    del_user: "禁用并删除账户", remove_group_member: "移出特权组",
    clear_autologon: "清除自动登录口令", restore_winlogon: "还原Winlogon默认值",
    lsa_remove_package: "移除LSA异常包",
  };
  const rows = Object.entries(params || {}).map(([k, v]) =>
    "<tr><td style='color:#8ba0bc;width:80px'>" + esc(k) + "</td><td>" + esc(String(v)) + "</td></tr>").join("");
  showModal("确认一键处置",
    '<div class="m-body">即将执行: <b style="color:var(--accent)">' + esc(meta[action] || action) + "</b>" +
    (desc ? '<div class="m-desc">' + esc(desc) + "</div>" : "") +
    (rows ? '<table>' + rows + "</table>" : "") +
    '<p style="margin:10px 0 0;color:var(--warn)">请确认目标条目为恶意/非业务功能。操作会写入处置日志; 若删除失败会自动降级禁用(保留证据)。</p>');
  $("#modalOk").onclick = async () => {
    hideModal();
    try {
      const r = await api("/api/respond/execute", {
        method: "POST", headers: {"Content-Type": "application/json"},
        body: JSON.stringify({action, params, confirm: true,
                              token: state.overview && state.overview.csrf_token}),
      });
      toast((r.ok ? "✔ 处置成功: " : "✘ 处置失败: ") + r.output, r.ok);
      if (state.tab === "system") setTimeout(renderSystem, 1200);
      if (state.tab === "alerts") setTimeout(renderFindings, 1200);
      if (state.tab === "respond") setTimeout(renderActionLog, 800);
      refreshOverview();
    } catch (err) { toast("执行失败: " + err, false); }
  };
}
function showModal(title, bodyHtml, okLabel) {
  $("#modalTitle").textContent = title;
  $("#modalBody").innerHTML = '<div class="m-body">' + bodyHtml + "</div>";
  $("#modalOk").textContent = okLabel || "确认执行";
  $("#modalBack").classList.remove("hidden");
}
function hideModal() { $("#modalBack").classList.add("hidden"); }
$("#modalCancel").onclick = hideModal;
$("#modalBack").addEventListener("click", e => { if (e.target.id === "modalBack") hideModal(); });

/* ---------------- 页签 ---------------- */
$$("#nav .nav-item").forEach(t => t.onclick = () => switchTab(t.dataset.tab));
function switchTab(name) {
  state.tab = name;
  $$("#nav .nav-item").forEach(t => t.classList.toggle("active", t.dataset.tab === name));
  $$(".page").forEach(p => p.classList.toggle("active", p.id === "tab-" + name));
  $("#pageTitle").textContent = PAGE_TITLES[name] || name;
  const renderers = {
    topo: renderTopo, flows: renderFlows, dns: renderDns, alerts: renderFindings,
    system: renderSystem, chains: renderChains, attack: renderAttack, family: renderFamilies,
    iocs: renderIocs, respond: renderRespond,
  };
  if (renderers[name]) renderers[name]();
}
function showFamily(fid) {
  $("#familySearch").value = fid;  // 先设筛选, 再切页(switchTab内会渲染一次)
  switchTab("family");
  // 家族库数据可能尚未加载, 加载完成后再渲染一次确保筛选生效
  api("/api/families").then(d => {
    state.families = d.rows;
    paintFamilies();
  }).catch(() => {});
}

/* ---------------- 头部: 状态与控制 ---------------- */
async function refreshOverview() {
  try {
    state.overview = await api("/api/overview");
    renderStatus();
    renderStatCards();
    if (state.tab === "alerts") refreshFindingsBadge();
  } catch (e) { /* 服务未就绪 */ }
}
function renderStatus() {
  const o = state.overview;
  const cap = o.capture || {};
  const dot = $(".dot"), txt = $("#statusText");
  let cls = "dot", text = "";
  if (cap.import_job && cap.import_job.running) {
    text = "导入pcap中: " + cap.import_job.done + " 报文";
    cls = "dot on";
  } else if (cap.running) {
    text = "抓包中 · " + (cap.iface || "");
    cls = "dot on";
  } else {
    text = "已停止" + (o.demo ? " · 演示数据" : "");
  }
  if (cap.scapy_ok === false) { text = "scapy不可用"; cls = "dot err"; }
  dot.className = cls;
  txt.textContent = text;
  $("#sideStatus").innerHTML =
    "主机: " + esc((o.host && o.host.name) || "-") +
    "<br>会话 " + (o.stats ? o.stats.flows : 0) + " · 风险评分 " +
    (o.risk ? o.risk.score : 0) +
    (o.system_time ? "<br>取证: " + fmtTs(o.system_time).slice(5, 16) : "");
  if (state.tab === "system") {
    const s = $("#sysStatus");
    if (s) s.textContent = o.system_running ? "取证采集中…" :
      (o.system_time ? "上次采集: " + fmtTs(o.system_time) : "尚未采集");
  }
}
function renderStatCards() {
  const o = state.overview;
  const st = o.stats || {}, f = o.findings || {}, risk = o.risk || {};
  $("#statCards").innerHTML =
    card("综合评级", risk.level_cn || "-", risk.level === "critical" ? "crit" : risk.level === "high" ? "high" : "") +
    card("风险评分", risk.score != null ? risk.score : "-") +
    card("会话数", st.flows != null ? st.flows : "-") +
    card("总流量", st.bytes_h || "0B") +
    card("报文数", st.packets != null ? st.packets : "-") +
    card("严重 / 高危", (f.critical || 0) + " / " + (f.high || 0), (f.critical || 0) ? "crit" : "") +
    card("中危 / 低危", (f.medium || 0) + " / " + (f.low || 0));
  function card(t, v, cls) {
    return '<div class="card ' + (cls || "") + '"><div class="t">' + t +
      '</div><div class="v">' + esc(v) + "</div></div>";
  }
}
async function refreshFindingsBadge() {
  api("/api/findings").then(d => {
    state.findings = d.rows;
    const badge = $("#alertBadge");
    badge.textContent = d.rows.length;
    badge.classList.toggle("hidden", !d.rows.length);
    // 告警页激活时同步重绘列表, 避免徽章数字与列表内容不一致
    if (state.tab === "alerts") paintFindings();
  }).catch(() => {});
}

$("#btnStart").onclick = async () => {
  const r = await api("/api/capture/start", {
    method: "POST", headers: {"Content-Type": "application/json"},
    body: JSON.stringify({iface: $("#ifaceSel").value || null}),
  });
  toast(r.ok ? "抓包已启动" : "启动失败: " + r.msg, r.ok);
  refreshOverview();
};
$("#btnStop").onclick = async () => {
  await api("/api/capture/stop", {method: "POST"});
  toast("抓包已停止");
  refreshOverview();
};
$("#pcapFile").onchange = async e => {
  const fh = e.target.files[0];
  if (!fh) return;
  const fd = new FormData();
  fd.append("file", fh);
  toast("上传解析中…");
  try {
    const r = await api("/api/pcap/import", {method: "POST", body: fd});
    toast(r.ok ? "pcap解析中, 完成后自动刷新" : "导入失败: " + r.msg, r.ok);
  } catch (err) { toast("导入失败: " + err, false); }
  e.target.value = "";
  refreshOverview();
};
$("#btnCollect").onclick = async () => {
  const r = await api("/api/system/refresh", {method: "POST"});
  toast(r.ok ? "取证采集已启动(约10-60秒)…" : r.msg, r.ok);
  refreshOverview();
};
$("#btnReport").onclick = () => window.open("/api/report", "_blank");
async function loadIfaces() {
  const sel = $("#ifaceSel");
  try {
    const o = await api("/api/overview");
    const ifs = (o.capture && o.capture.ifaces) || [];
    sel.innerHTML = '<option value="">网卡: 自动</option>' +
      ifs.map(i => '<option value="' + esc(i.name) + '">' +
        esc(i.name.slice(0, 26)) + (i.ip ? " (" + esc(i.ip) + ")" : "") + "</option>").join("");
  } catch (e) {}
}

/* ---------------- 拓扑 ---------------- */
function initCharts() {
  state.topoChart = echarts.init($("#topoChart"));
  state.histChart = echarts.init($("#histChart"));
  window.addEventListener("resize", () => {
    state.topoChart && state.topoChart.resize();
    state.histChart && state.histChart.resize();
  });
  state.topoChart.on("click", p => {
    if (p.dataType === "node") showNodeDetail(p.data);
    else if (p.dataType === "edge") showLinkDetail(p.data);
  });
}
async function renderTopo() {
  if (!state.topoChart) initCharts();
  await loadIntelSites();
  try {
    const topo = await api("/api/topology");
    // 数据签名不变时不重绘, 避免打断用户的拖拽/缩放/筛选交互
    const sig = topo.nodes.length + ":" + topo.links.length + ":" +
      topo.nodes.reduce((a, n) => a + (n.bytes || 0), 0) + ":" +
      topo.nodes.filter(n => n.alert).length + ":" +
      topo.links.filter(l => l.alert).length;
    if (sig !== state.topoSig) {
      state.topo = topo;
      state.topoSig = sig;
      drawTopo();
    } else {
      state.topo = topo;  // 仍更新数据供点击详情使用
    }
    const tl = await api("/api/timeline");
    drawHist(tl.rows);
    // 自动刷新不再重放旧节点详情(避免覆盖用户正在看的内容)
  } catch (e) {}
}
function filteredTopo() {
  const t = state.topo;
  if (!t) return t;
  const onlyAlert = $("#fOnlyAlert").checked;
  const hideDns = $("#fHideDns").checked;
  let nodes = t.nodes, links = t.links;
  if (hideDns) {
    const ids = new Set(nodes.filter(n => n.nodeType === "domain").map(n => n.id));
    nodes = nodes.filter(n => !ids.has(n.id));
    links = links.filter(l => !ids.has(l.source) && !ids.has(l.target));
  }
  if (onlyAlert) {
    const alertIds = new Set(["local"]);
    links.forEach(l => { if (l.alert) { alertIds.add(l.source); alertIds.add(l.target); } });
    nodes.forEach(n => { if (n.alert) alertIds.add(n.id); });
    nodes = nodes.filter(n => alertIds.has(n.id));
    links = links.filter(l => alertIds.has(l.source) && alertIds.has(l.target));
  }
  // 后端返回的 categories 是 [{"name":...}] 对象数组, 统一为字符串数组
  const categories = (t.categories || []).map(c => typeof c === "string" ? c : c.name);
  return {nodes, links, categories};
}
function drawTopo() {
  const t = filteredTopo();
  if (!t) return;
  state.topoChart.setOption({
    backgroundColor: "transparent",
    tooltip: {
      formatter: p => {
        if (p.dataType === "edge") {
          const d = p.data;
          return esc(d.name || "") + "<br>流量: " + fmtBytes(d.bytes || 0) +
            (d.packets ? "<br>报文: " + d.packets : "");
        }
        const d = p.data;
        let s = "<b>" + esc(d.name) + "</b> [" + t.categories[d.category || 0] + "]";
        if (d.nodeType === "ip") {
          s += "<br>流量: " + fmtBytes(d.bytes) + " · " + d.packets + "包 · " + d.flows + "会话";
          if (d.hostname) s += "<br>域名: " + esc(d.hostname);
          if (d.process && d.process.length) s += "<br>进程: " + esc(d.process.join(", "));
          if (d.ports && d.ports.length) s += "<br>端口: " + esc(d.ports.join(", "));
        }
        if (d.nodeType === "process") s += "<br>流量: " + fmtBytes(d.bytes) + " · " + d.flows + "会话";
        if (d.ips) s += "<br>" + esc(d.ips.join(", "));
        if (d.tags && d.tags.length) s += '<br><span style="color:#ff8c96">标签: ' + esc(d.tags.join(", ")) + "</span>";
        if (d.flags && d.flags.length) s += '<br><span style="color:#ff8c96">特征: ' + esc(d.flags.join(", ")) + "</span>";
        return s;
      },
    },
    legend: {data: t.categories, textStyle: {color: "#8ba0bc"}, top: 8},
    series: [{
      type: "graph", layout: "force", roam: true, draggable: true,
      categories: t.categories.map((n, i) => ({name: n, itemStyle: {color: CAT_COLORS[i]}})),
      data: t.nodes,
      links: t.links.map(l => Object.assign({}, l, {
        lineStyle: Object.assign({color: l.alert ? "#ff4d5e" : "source", curveness: 0.18},
          l.lineStyle || {}),
        label: l.alert ? {show: true, color: "#ff8c96", fontSize: 10,
                          formatter: p => p.data.name || ""} : undefined,
      })),
      force: {repulsion: 240, edgeLength: [45, 160], gravity: 0.06},
      label: {
        show: true, color: "#dbe4f0", fontSize: 10,
        formatter: p => (p.data.name && p.data.name.length > 20)
          ? p.data.name.slice(0, 19) + "…" : p.data.name,
      },
      labelLayout: {hideOverlap: true},
      lineStyle: {color: "source", curveness: 0.18},
      emphasis: {focus: "adjacency", label: {show: true}},
    }],
  }, true);
}
async function drawHist(rows) {
  state.histChart.setOption({
    backgroundColor: "transparent",
    grid: {left: 46, right: 16, top: 14, bottom: 22},
    xAxis: {type: "category", data: rows.map(r => r.time), axisLabel: {color: "#7f95ad", fontSize: 10}, axisLine: {lineStyle: {color: "#223252"}}},
    yAxis: {type: "value", axisLabel: {color: "#7f95ad", fontSize: 10}, splitLine: {lineStyle: {color: "#182640"}}},
    tooltip: {trigger: "axis"},
    series: [{type: "bar", data: rows.map(r => r.pkts), itemStyle: {color: "#38bdf8"}, barWidth: "60%"}],
  }, true);
}
async function showNodeDetail(node, quiet) {
  state.detailNode = node;
  const token = ++state.detailToken;  // 竞态保护: 仅最后一次请求可写DOM
  const box = $("#topoDetail");
  if (!quiet) box.innerHTML = "<h3>" + esc(node.name) + "</h3><div class='sec muted'>加载详情…</div>";
  let rows = [];
  try { rows = (await api("/api/flows?limit=50&q=" + encodeURIComponent(node.name))).rows; }
  catch (e) {}
  if (token !== state.detailToken) return;  // 已有更新的点击, 丢弃旧响应
  await loadIntelSites();  // 确保情报站点已加载(首次点击也有跳转链接)
  if (token !== state.detailToken) return;
  const f = node.flags || node.tags || [];
  const intel = node.nodeType === "ip" ? {ips: [node.name], domains: node.hostname ? [node.hostname] : []} :
    node.nodeType === "domain" ? {domains: [node.name]} : null;
  box.innerHTML =
    "<h3>" + esc(node.name) + ' <span class="muted">[' +
    esc(((state.topo ? state.topo.categories : [])[node.category || 0] || {}).name || "") + "]</span></h3>" +
    (f.length ? '<div class="sec"><b>威胁标签</b><span class="tag ioc">' + esc(f.join(", ")) + "</span></div>" : "") +
    sec("流量", node.bytes ? fmtBytes(node.bytes) + " · " + (node.packets || 0) + " 报文 · " + (node.flows || 0) + " 会话" : "") +
    sec("域名", esc(node.hostname || "")) +
    sec("关联进程", esc((node.process || []).join(", "))) +
    sec("端口", esc((node.ports || []).join(", "))) +
    sec("关联会话", rows.length ?
      rows.slice(0, 12).map(r =>
        esc(r.src_ip + ":" + r.src_port + " → " + r.dst_ip + ":" + r.dst_port) +
        " <span class='muted'>(" + esc(r.proto) + " " + esc(r.bytes_h) + " " + esc(r.process || "") + ")</span>"
      ).join("<br>") : "<span class='muted'>无</span>") +
    (intel ? '<div class="sec"><b>情报平台跳转</b>' + intelRow(intel) + "</div>" : "") +
    (node.ioc ? '<div class="sec"><span class="tag ioc">IOC命中</span> 该节点在威胁情报名单中</div>' : "");
  function sec(k, v) { return v ? '<div class="sec"><b>' + k + "</b>" + (v || "-") + "</div>" : ""; }
}
function showLinkDetail(edge) {
  $("#topoDetail").innerHTML = "<h3>连接关系</h3>" +
    '<div class="sec"><b>关系</b>' + esc(edge.source) + " → " + esc(edge.target) + "</div>" +
    '<div class="sec"><b>说明</b>' + esc(edge.name || "-") + "</div>" +
    '<div class="sec"><b>流量</b>' + fmtBytes(edge.bytes || 0) + " · " + (edge.packets || 0) + " 报文</div>";
}
function onTopoFilterChange() {
  drawTopo();
  // 清理被筛掉节点的详情面板(避免显示不可见节点的残留信息)
  const t = filteredTopo();
  if (state.detailNode && !(t.nodes || []).some(n => n.id === state.detailNode.id)) {
    state.detailNode = null;
    state.detailToken++;  // 使在途的详情请求失效
    $("#topoDetail").innerHTML = '<div class="muted pad">节点已被筛选隐藏, 请重新选择</div>';
  }
}
$("#fOnlyAlert").onchange = onTopoFilterChange;
$("#fHideDns").onchange = onTopoFilterChange;

/* ---------------- 会话 ---------------- */
async function renderFlows() {
  const q = $("#flowSearch").value.trim();
  const proto = $("#flowProto").value;
  const tag = $("#flowTag").value;
  const url = "/api/flows?limit=1200&q=" + encodeURIComponent(q) +
    (proto ? "&proto=" + proto : "") + (tag ? "&tag=" + encodeURIComponent(tag) : "");
  try {
    const d = await api(url);
    state.flows = d.rows;
    $("#flowCount").textContent = "共 " + d.total + " 条(按流量排序, 最多显示1200)";
    const tb = $("#flowTable tbody");
    tb.innerHTML = d.rows.map((r, i) =>
      "<tr data-i=\"" + i + "\"><td>" + esc(r.proto) + "</td><td>" + esc(r.src_ip + ":" + r.src_port) +
      "</td><td><b>" + esc(r.dst_ip + ":" + r.dst_port) + "</b></td><td class='muted'>" + esc(r.service || "") +
      "</td><td class='muted'>" + esc(r.hostname || "") + "</td><td>" + esc(r.process || "") +
      "</td><td>" + esc(r.bytes_h) + "</td><td>" + r.packets + "</td><td>" + tagsHtml(r) + "</td></tr>"
    ).join("");
    $$("tr[data-i]", tb).forEach(tr => tr.onclick = () => showFlowDetail(state.flows[+tr.dataset.i]));
  } catch (e) {}
}
function tagsHtml(r) {
  return (r.tags || []).map(t =>
    '<span class="tag ' + (t === "IOC" ? "ioc" : t === "心跳" ? "beacon" : t === "横向相关" ? "lat" : "exfil") +
    '">' + esc(t) + "</span>").join("");
}
async function showFlowDetail(r) {
  await loadIntelSites();  // 确保首次点击也有情报跳转链接
  $("#flowDetail").innerHTML =
    '<div class="finding high" style="border-left-color:#38bdf8"><div class="head"><span class="title">' +
    esc(r.src_ip + ":" + r.src_port + " → " + r.dst_ip + ":" + r.dst_port) + "</span>" + tagsHtml(r) + "</div>" +
    '<div class="desc">协议: ' + esc(r.proto) + " · 流量: " + esc(r.bytes_h) + " / " + r.packets +
    " 包 · 进程: " + esc(r.process || "未知") + (r.pid ? " (PID " + r.pid + ")" : "") +
    " · SYN:" + r.syn + " FIN:" + r.fin + " RST:" + r.rst +
    " · 时间: " + fmtTs(r.first) + " ~ " + fmtTs(r.last) + "</div>" +
    (r.deltas && r.deltas.length ?
      '<div><b style="font-size:12px;color:#8ba0bc">间隔序列(秒): </b>' + esc(r.deltas.slice(0, 30).join(", ")) + "</div>" : "") +
    '<div class="intel-row"><span class="lbl">目标IP情报:</span>' +
    intelRow({ips: [r.dst_ip], domains: r.hostname ? [r.hostname] : []}).replace('<div class="intel-row">', "").replace("</div>", "") +
    "</div>";
}
let flowTimer = null;
$("#flowSearch").oninput = () => { clearTimeout(flowTimer); flowTimer = setTimeout(renderFlows, 400); };
$("#flowProto").onchange = renderFlows;
$("#flowTag").onchange = renderFlows;

/* ---------------- DNS ---------------- */
async function renderDns() {
  try {
    const d = await api("/api/dns");
    const tb = $("#dnsTable tbody");
    tb.innerHTML = d.rows.map(r =>
      "<tr><td>" + esc(r.name) + "</td><td>" + r.count + "</td><td>" +
      (r.nxdomain ? '<span class="flag">' + r.nxdomain + "</span>" : "0") + "</td><td>" +
      esc(Object.keys(r.types).join(",")) + "</td><td>" + r.max_label_len + "</td><td>" +
      r.max_entropy + "</td><td class='muted'>" + esc((r.ips || []).join(", ")) +
      '</td><td>' + (r.flags || []).map(f => '<span class="flag">' + esc(f) + "</span>").join(" ") + "</td></tr>"
    ).join("");
  } catch (e) {}
}

/* ---------------- 告警 ---------------- */
$$("#sevFilter .chip").forEach(c => c.onclick = () => {
  $$("#sevFilter .chip").forEach(x => x.classList.remove("active"));
  c.classList.add("active");
  state.sevFilter = c.dataset.sev;
  paintFindings();
});
async function renderFindings() {
  await loadIntelSites();
  try {
    const d = await api("/api/findings");
    state.findings = d.rows;
    state.attack = d.attack;
    const badge = $("#alertBadge");
    badge.textContent = d.rows.length;
    badge.classList.toggle("hidden", !d.rows.length);
    const risk = d.risk;
    $("#riskBar").innerHTML = "综合评级: <span style='color:" +
      (SEV_COLOR[risk.level] || "#38bdf8") + "'>" + esc(risk.level_cn) +
      "</span> · 评分 " + risk.score + " · 严重 " + risk.counts.critical +
      " / 高危 " + risk.counts.high + " / 中危 " + risk.counts.medium + " / 低危 " + risk.counts.low;
    paintFindings();
  } catch (e) {}
}
function paintFindings() {
  const rows = state.findings.filter(f => !state.sevFilter || f.severity === state.sevFilter);
  const box = $("#findingList");
  box.innerHTML = rows.map(f => {
    // severity 白名单校验, 防止异常值拼入 class/文本
    const sev = SEV_CN[f.severity] ? f.severity : "low";
    return '<div class="finding ' + sev + '">' +
    '<div class="head"><span class="sevtag ' + sev + '">' + SEV_CN[sev] + "</span>" +
    '<span class="title">' + esc(f.title) + "</span>" +
    (f.attack.id ? '<span class="ack">' + esc(f.attack.id) + " " + esc(f.attack.name) + "</span>" : "") +
    (f.families || []).map(h =>
      '<span class="famchip" data-family="' + esc(h.id) + '" style="background:rgba(255,255,255,.06);color:' +
      esc(famColor(h.category)) + '" title="' + esc(h.evidence || h.reason) + '">🦠 ' +
      esc(h.name) + (h.score ? ' <span class="muted">(' + esc(h.score) + ')</span>' : '') +
      "</span>").join("") +
    '<span class="src">' + (f.source === "system" ? "系统取证" : "流量分析") + " · " + fmtTs(f.time) + "</span></div>" +
    (f.description ? '<div class="desc">' + esc(f.description) + "</div>" : "") +
    (f.evidence && f.evidence.length ? "<ul>" + f.evidence.slice(0, 8).map(e => "<li>" + esc(e) + "</li>").join("") + "</ul>" : "") +
    ((f.intel && f.intel.enrichment && f.intel.enrichment.length) ?
      '<div class="rec" style="color:#9fb4cf">◈ 溯源依据: ' +
      f.intel.enrichment.slice(0, 4).map(x =>
        esc(x.indicator || "") + " [" + esc(x.source || "builtin") +
        (x.family ? " · " + esc(x.family) : "") +
        (x.confidence ? " · 置信" + esc(x.confidence) : "") + "]").join("; ") + "</div>" : "") +
    (f.recommendation ? '<div class="rec">▶ 处置建议: ' + esc(f.recommendation) + "</div>" : "") +
    (f.actions && f.actions.length ?
      '<div style="margin:7px 0 3px"><span class="muted">一键处置: </span>' +
      f.actions.map(a => actBtn(a.type, a.params, actionLabel(a.type), a.desc || "", true)).join("") + "</div>" : "") +
    (f.commands || []).map(c => "<code>" + esc(c) + "</code>").join("") +
    '<div class="intel-row">' + intelRow(f.intel) + "</div>" +
    "</div>";
  }).join("") || '<div class="muted pad">暂无告警</div>';
}
function famColor(cat) {
  return { "APT组织": "#ff8c96", "C2框架": "#ffc44d", "远控RAT": "#fde047",
    "凭据窃取": "#c4b5fd", "勒索软件": "#ff8c96", "Webshell": "#7cc4ff",
    "挖矿": "#4ade80", "下载器": "#f472b6", "信息窃取": "#c4b5fd" }[cat] || "#7cc4ff";
}
const ACTION_LABELS = {
  block_ip_out: "封禁出站IP", block_ip_in: "封禁入站IP", kill_pid: "结束进程",
  del_reg_value: "删除键值", quarantine_file: "隔离文件", remove_startup_file: "隔离文件",
  task_disable: "禁用任务", task_delete: "删除任务", service_disable: "禁用服务",
  service_delete: "删除服务", del_ifeo: "删除劫持", wmi_remove_consumer: "删消费者",
  wmi_remove_filter: "删过滤器", wmi_remove_bindings: "删订阅绑定", del_host_line: "清理hosts",
  del_user: "删除账户", remove_group_member: "移出组", clear_autologon: "清除口令",
  restore_winlogon: "还原默认", lsa_remove_package: "移除LSA包",
};
function actionLabel(t) { return ACTION_LABELS[t] || t; }

/* ---------------- 系统取证 ---------------- */
async function renderSystem() {
  try {
    const sys = await api("/api/system");
    state.system = sys;
    const view = $("#systemView");
    if (!sys.supported) {
      view.innerHTML = '<div class="finding low"><div class="head"><span class="title">取证采集不可用</span></div>' +
        '<div class="desc">' + esc(sys.note || "请在Windows终端以管理员运行") + "</div></div>";
      return;
    }
    const au = sys.autostart || {}, ev = sys.events || {}, sec = sys.security || {};
    const box = (title, bodyHtml, count) =>
      '<div class="sysbox"><h3 onclick="this.nextElementSibling.classList.toggle(\'closed\')">' +
      esc(title) + (count != null ? ' <span class="muted">(' + count + ")</span>" : "") + "</h3>" +
      '<div class="body">' + (bodyHtml || '<div class="kv"><span class="muted">无数据</span></div>') + "</div></div>";
    const kv = (k, v, flag, ops) =>
      '<div class="kv"><span class="k">' + esc(k) + '</span><span class="v ' + (flag ? "flag" : "") + '">' +
      esc(v == null ? "" : v) + "</span>" + (ops ? '<span class="ops">' + ops + "</span>" : "") + "</div>";

    const sum = arr => (arr || []).reduce((a, b) => a + (b.count || 0), 0);
    const card = (t, v) => '<div class="card"><div class="t">' + esc(t) + '</div><div class="v">' + esc(v) + "</div></div>";

    let html =
      '<div class="cards">' +
      card("主机", (sys.host || {}).name || "-") +
      card("进程数", (sys.processes || []).length) +
      card("Run键启动项", (au.run_keys || []).length) +
      card("计划任务", (au.scheduled_tasks || []).length) +
      card("服务安装", (ev.service_installs || []).length) +
      card("登录失败", sum(ev.failed_logons)) +
      "</div>" +
      (sys.note ? '<div class="muted" style="margin:6px 0">' + esc(sys.note) + "</div>" : "") +
      ((ev.errors || []).length ? '<div class="muted flag" style="margin:6px 0">' + esc(ev.errors.join(" | ")) + "</div>" : "") +
      '<div class="sysgrid">';

    html += box("进程", (sys.processes || []).slice(0, 200).map(p =>
      kv(p.pid, (p.tag ? "⚠ " + p.tag + " | " : "") + p.name + (p.path ? " · " + p.path : ""), p.tag,
        actBtn("kill_pid", {pid: p.pid}, "结束", "结束进程 " + p.name, true) +
        (p.path ? actBtn("quarantine_file", {path: p.path}, "隔离", "隔离 " + p.path) : "")
      )).join(""), (sys.processes || []).length);

    html += box("网络连接(采集时快照)", (sys.connections || []).slice(0, 120).map(c =>
      kv(c.proto, c.laddr + ":" + c.lport + " → " + c.raddr + ":" + c.rport + " " + (c.state || "") +
        " [" + (c.name || c.pid) + "]", c.rport === 445 || c.rport === 3389,
        (c.raddr && c.raddr !== "0.0.0.0" && c.raddr !== "*" && c.raddr !== "::") ?
          actBtn("block_ip_out", {ip: c.raddr}, "封禁", "封禁 " + c.raddr, true) : "")).join(""),
      (sys.connections || []).length);

    html += box("注册表自启动 Run/RunOnce", (au.run_keys || []).map(r =>
      kv(r.hive + "\\" + r.name, r.data,
        /temp|appdata|programdata|public|powershell|wscript|cscript|mshta/i.test(r.data || ""),
        actBtn("del_reg_value", {key: r.path, name: r.name}, "删除键值", "删除 " + r.path + " 的 " + r.name, true) +
        actBtn("quarantine_file", {path: r.data}, "隔离文件", "隔离启动项指向文件")
      )).join(""), (au.run_keys || []).length);

    html += box("Winlogon / 自动登录 / LSA / IFEO / 服务DLL", [
      Object.entries(au.winlogon || {}).map(([k, v]) => {
        const low = String(v || "").toLowerCase().trim();
        let residue = low;
        if (k === "Shell") residue = low.replace("explorer.exe", "");
        else residue = low.replace("c:\\windows\\system32\\userinit.exe,", "").replace("userinit.exe,", "");
        const abnormal = residue.replace(/[, ]/g, "").length > 0;
        return kv("Winlogon " + k, v, abnormal,
          abnormal ? actBtn("restore_winlogon", {field: k}, "还原默认", "还原 Winlogon " + k, true) : "");
      }).join(""),
      Object.entries(au.autologon || {}).map(([k, v]) =>
        kv("自动登录 " + k, v, k === "DefaultPassword",
          k === "DefaultPassword" ? actBtn("clear_autologon", {}, "清除", "清除明文口令", true) : "")).join(""),
      Object.entries(au.lsa || {}).map(([k, v]) => {
        const KNOWN = {security_packages: ["kerberos", "msv1_0", "schannel", "wdigest", "tspkg", "pku2u", "livessp"],
                       notification_packages: ["scecli", "rassauth", "gpapi", "dimsntfy"]};
        const arr = Array.isArray(v) ? v : [v];
        const extras = arr.filter(x => !(KNOWN[k] || []).includes(String(x).toLowerCase()));
        return kv("LSA " + k, arr.join(", "), extras.length > 0,
          extras.map(pkg => actBtn("lsa_remove_package", {field: k, pkg: pkg},
            "移除 " + pkg, "从LSA移除非默认包 " + pkg, true)).join(" "));
      }).join(""),
      (au.ifeo || []).map(i =>
        kv("IFEO " + i.key, i.data, true,
          actBtn("del_ifeo", {key: i.key}, "删除Debugger", "删除 " + i.key + " 的劫持", true))).join(""),
      (au.service_dlls || []).slice(0, 40).map(s =>
        kv("ServiceDll " + s.key, s.data, /temp|appdata|programdata|public/i.test(s.data || ""),
          actBtn("service_disable", {name: s.key}, "禁用服务", "停止并禁用 " + s.key, true))).join(""),
    ].join(""), (au.ifeo || []).length + (au.service_dlls || []).length);

    html += box("计划任务", (au.scheduled_tasks || []).slice(0, 100).map(t =>
      kv(t.name, t.action + " [" + t.status + "]",
        /temp|appdata|programdata|public|powershell|wscript|cscript|mshta/i.test(t.action || ""),
        actBtn("task_delete", {name: t.name}, "删除任务", "禁用并删除 " + t.name, true) +
        actBtn("task_disable", {name: t.name}, "仅禁用", "禁用 " + t.name))).join(""),
      (au.scheduled_tasks || []).length);

    html += box("WMI 事件订阅", (au.wmi_subscriptions || []).map(w =>
      kv(w.consumer || w.filter, w.command || w.script || w.filter, true,
        actBtn("wmi_remove_bindings", {}, "删绑定", "删除全部订阅绑定", true) +
        (w.consumer ? actBtn("wmi_remove_consumer", {cls: w.consumer.split(":")[0], name: w.consumer},
          "删消费者", "删除 " + w.consumer, true) : "") +
        (w.filter ? actBtn("wmi_remove_filter", {name: w.filter.split(":")[0]},
          "删过滤器", "删除 " + w.filter.slice(0, 30), true) : ""))).join(""),
      (au.wmi_subscriptions || []).length);

    html += box("启动文件夹", (au.startup_folders || []).map(f2 =>
      kv(f2.location, f2.path, /temp|appdata|programdata|public|vbs|js|ps1|bat|exe/i.test(f2.path || ""),
        actBtn("remove_startup_file", {path: f2.path}, "隔离", "隔离 " + f2.path, true))).join(""),
      (au.startup_folders || []).length);

    html += box("安全事件摘要", [
      (ev.logon_summary || []).map(l =>
        kv(l.type, l.count + "次 · 最近 " + l.last + " · 来源: " + (l.ips || []).join(", "))).join(""),
      (ev.failed_logons || []).map(l =>
        kv("失败登录", l.src_ip + " → " + l.user + " ×" + l.count, l.count >= 20,
          (l.src_ip !== "本机" ? actBtn("block_ip_in", {ip: l.src_ip}, "封禁来源", "封禁 " + l.src_ip, true) : ""))).join(""),
      (ev.service_installs || []).map(s =>
        kv("服务安装 " + s.name, s.path, true,
          actBtn("service_delete", {name: s.name}, "删除服务", "删除 " + s.name, true))).join(""),
      (ev.new_users || []).map(u =>
        kv("新建账户", u.user + " (" + u.time + ")", u.user.endsWith("$"),
          actBtn("del_user", {name: u.user}, "删除账户", "禁用并删除 " + u.user, true))).join(""),
      (ev.group_adds || []).map(g =>
        kv("组变更", g.member + " → " + g.group + " (" + g.time + ")", true,
          actBtn("remove_group_member", {group: g.group, member: g.member}, "移出组", g.member + " 移出 " + g.group, true))).join(""),
      (ev.audit_clears || []).map(a => kv("审计清除(1102)", a.time, true)).join(""),
      (ev.rdp_logons || []).map(r =>
        kv("RDP登录", r.src_ip + " → " + r.user + " (" + r.time + ")",
          false, actBtn("block_ip_in", {ip: r.src_ip}, "封禁来源", "封禁 " + r.src_ip))).join(""),
      (ev.powershell || []).slice(0, 5).map(p => kv("PS脚本块", p.text, true)).join(""),
    ].join(""), (ev.failed_logons || []).length);

    html += box("安全配置", [
      ((sec.hosts || {}).suspicious || []).map(h =>
        kv("hosts可疑项", h, true,
          actBtn("del_host_line", {line: h}, "清理该行", "移除 hosts 行(自动备份)", true))).join(""),
      (sec.firewall || []).map(f2 =>
        kv(f2.profile, f2.state, f2.state && f2.state.toUpperCase().includes("DISABLE"))).join(""),
      kv("本地用户", (sec.users || []).join(", "),
        false, (sec.users || []).filter(u => u.endsWith("$")).map(u =>
          actBtn("del_user", {name: u}, "删除 " + u, "删除隐藏账户 " + u, true)).join(" ")),
      (sec.prefetch || []).slice(0, 30).map(p => kv("Prefetch", p)).join(""),
    ].join(""), (sec.firewall || []).length);

    view.innerHTML = html + "</div>";
  } catch (e) {}
}
$("#btnRefreshSys").onclick = async () => {
  try {
    const r = await api("/api/system/refresh", {method: "POST"});
    toast(r.ok ? "取证采集已启动…" : r.msg, r.ok);
    if (!r.ok) return;  // 采集中/演示模式拒绝时不启动轮询
  } catch (e) { toast("启动采集失败: " + e, false); return; }
  if (state.sysPollTimer) clearInterval(state.sysPollTimer);  // 防止连续点击累积定时器
  state.sysPollTimer = setInterval(async () => {
    try {
      const o = await api("/api/overview");
      renderStatus();
      if (!o.system_running) {
        clearInterval(state.sysPollTimer);
        state.sysPollTimer = null;
        renderSystem();
      }
    } catch (e) {
      // 网络抖动: 停止轮询避免无限重试, 用户可再次点击重新采集
      clearInterval(state.sysPollTimer);
      state.sysPollTimer = null;
    }
  }, 3000);
};

/* ---------------- ATT&CK ---------------- */
async function renderChains() {
  const view = $("#chainView");
  view.innerHTML = '<div class="muted pad">关联中…</div>';
  try {
    const d = await api("/api/chains");
    state.chains = d.rows || [];
    if (!state.chains.length) {
      view.innerHTML = '<div class="muted pad">未发现多阶段攻击链。单条告警请查看"告警与IOC"页。</div>';
      return;
    }
    const confColor = {"高": "#ff4d5e", "中": "#ff9f43", "低": "#4ea8ff"};
    view.innerHTML = state.chains.map((c, i) => {
      const stages = (c.stages || []).map(s => '<span class="ack">' + esc(s) + '</span>').join(' → ');
      const rows = (c.findings || []).map(f => {
        const sev = SEV_CN[f.severity] ? f.severity : "low";
        return '<li><span class="sevtag ' + sev + '">' + esc(SEV_CN[sev]) +
          '</span> ' + esc(f.title) + ' <span class="muted">' + esc(fmtTs(f.time)) + '</span></li>';
      }).join('');
      const ents = (c.entities || []).slice(0, 12).map(e => esc(e[1])).join(', ');
      return '<div class="finding ' + (c.confidence === '高' ? 'critical' : c.confidence === '中' ? 'high' : 'medium') + '" style="margin-bottom:10px">' +
        '<div class="head"><span class="title">攻击链 #' + (i + 1) + ': ' + stages + '</span>' +
        '<span class="ack" style="color:' + (confColor[c.confidence] || '#888') + '">置信度 ' + esc(c.confidence) +
        ' · 评分 ' + esc(c.score) + '</span></div>' +
        '<ul>' + rows + '</ul>' +
        (ents ? '<div class="desc">关联实体: ' + ents + '</div>' : '') +
        '</div>';
    }).join('');
  } catch (e) { view.innerHTML = '<div class="muted pad">关联失败: ' + esc(String(e)) + '</div>'; }
}
$("#btnRefreshChains").onclick = renderChains;

async function renderAttack() {
  try {
    const d = await api("/api/attack");
    $("#attackTable tbody").innerHTML = d.rows.map(a =>
      "<tr><td><b>" + esc(a.id) + "</b></td><td>" + esc(a.name) + "</td><td>" + esc(a.tactic) +
      "</td><td>" + a.count + "</td><td class='muted'>" + esc(a.titles.join("\n")) + "</td></tr>"
    ).join("") || '<tr><td colspan="5" class="muted">暂无ATT&CK映射命中</td></tr>';
  } catch (e) {}
}

/* ---------------- 家族库 ---------------- */
async function renderFamilies() {
  try {
    const d = await api("/api/families");
    state.families = d.rows;
    paintFamilies();
  } catch (e) {}
}
function paintFamilies() {
  const q = ($("#familySearch").value || "").trim().toLowerCase();
  const rows = (state.families || []).filter(f => {
    if (!q) return true;
    return (f.name + " " + f.id + " " + f.category + " " + (f.aliases || []).join(" ") +
      f.summary).toLowerCase().includes(q);
  });
  const sorted = rows.slice().sort((a, b) => (b.hit_titles ? b.hit_titles.length : 0) -
    (a.hit_titles ? a.hit_titles.length : 0));
  $("#familyGrid").innerHTML = sorted.map((f, idx) => {
    const open = state.familyOpen[f.id];
    return '<div class="fam' + (f.hit_titles && f.hit_titles.length ? " hit" : "") +
      '" style="border-left-color:' + esc(f.color) + '" onclick="toggleFam(\'' + esc(f.id) + '\')">' +
      "<h4>" + esc(f.name) + '<span class="cat" style="background:' + esc(f.color) + '">' +
      esc(f.category) + "</span>" +
      (f.hit_titles && f.hit_titles.length ? '<span class="hits">✔ 当前命中 ' + f.hit_titles.length + " 条告警</span>" : "") +
      "</h4>" +
      '<div class="sum">' + esc(f.summary) + "</div>" +
      (open ?
        '<div class="fam-detail">' +
        (f.aliases ? "<div><b>别名</b>" + esc(Array.isArray(f.aliases) ? f.aliases.join(" / ") : f.aliases) + "</div>" : "") +
        "<div><b>常见持久化</b>" + esc(f.persistence || "-") + "</div>" +
        (f.ports && f.ports.length ? "<div><b>常见端口</b>" + esc(f.ports.join(", ")) + "</div>" : "") +
        "<div><b>关联ATT&CK</b>" + esc((f.ttps || []).join(" / ")) + "</div>" +
        '<div style="color:#7ee787;margin-top:4px"><b>处置要点</b>' + esc(f.advice || "-") + "</div>" +
        (f.hit_titles && f.hit_titles.length ? '<div style="color:var(--accent)"><b>本机命中</b>' +
          esc(f.hit_titles.join("; ")) + "</div>" : "") +
        "</div>" :
        '<div class="meta">点击展开详情 · ' + esc((f.ttps || []).slice(0, 3).join(" / ")) + "</div>") +
      "</div>";
  }).join("") || '<div class="muted pad">无匹配家族</div>';
}
function toggleFam(fid) {
  state.familyOpen[fid] = !state.familyOpen[fid];
  paintFamilies();
}
$("#familySearch").oninput = paintFamilies;

/* ---------------- IOC ---------------- */
async function renderIocs() {
  try {
    const d = await api("/api/iocs/full");
    state.iocMeta = d;
    const vals = key => (d[key] || []).map(x => typeof x === 'string' ? x : x.value);
    $("#iocIps").value = vals('ips').join("\n");
    $("#iocDomains").value = vals('domains').join("\n");
    $("#iocProcs").value = vals('process_names').join("\n");
    $("#iocHashes").value = vals('file_hashes').join("\n");
  } catch (e) {}
}
// 把文本行映射回IOC对象, 保留已存在的元信息(置信度/来源/家族/过期), 新行用默认值
function iocLines(text, key) {
  const old = {};
  for (const x of ((state.iocMeta && state.iocMeta[key]) || [])) {
    old[(typeof x === 'string' ? x : x.value).toLowerCase()] = x;
  }
  return text.split("\n").map(s => s.trim()).filter(Boolean).map(v => {
    const m = old[v.toLowerCase()];
    return (m && typeof m === 'object') ? m : v;
  });
}
$("#btnSaveIocs").onclick = async () => {
  const body = {
    ips: iocLines($("#iocIps").value, 'ips'),
    domains: iocLines($("#iocDomains").value, 'domains'),
    process_names: iocLines($("#iocProcs").value, 'process_names'),
    file_hashes: iocLines($("#iocHashes").value, 'file_hashes'),
  };
  const r = await api("/api/iocs", {
    method: "POST", headers: {"Content-Type": "application/json"},
    body: JSON.stringify(body),
  });
  $("#iocMsg").textContent = r.ok ? "已保存并生效" : "保存失败";
  toast($("#iocMsg").textContent, r.ok);
};
$("#btnImportIocs").onclick = () => $("#iocFeedFile").click();
$("#iocFeedFile").onchange = async e => {
  const f = e.target.files[0];
  if (!f) return;
  const fd = new FormData();
  fd.append("file", f);
  try {
    const r = await api("/api/iocs/import", {method: "POST", body: fd});
    $("#iocMsg").textContent = "已导入 " + r.count + " 条IOC (" + r.format + ")";
    toast($("#iocMsg").textContent, r.ok);
    renderIocs();
  } catch (err) { toast("导入失败: " + err, false); }
  e.target.value = "";
};

/* ---------------- 处置 ---------------- */
async function renderRespond() {
  try { $("#respScript").textContent = await api("/api/respond?fmt=bat"); } catch (e) {}
  renderActionLog();
}
async function renderActionLog() {
  try {
    const d = await api("/api/actionlog");
    $("#actionLogTable tbody").innerHTML = d.rows.slice(0, 50).map(r =>
      "<tr><td class='muted'>" + esc((r.time_h || "").slice(5, 14)) + "</td><td>" +
      esc(ACTION_LABELS[r.action] || r.action) +
      " <span class='muted'>" + esc(JSON.stringify(r.params || {}).slice(0, 60)) + "</span></td><td>" +
      (r.ok ? '<span style="color:#7ee787">✔</span> ' : '<span class="flag">✘</span> ') +
      esc(String(r.output || "").slice(0, 60)) + "</td></tr>"
    ).join("") || '<tr><td colspan="3" class="muted">暂无处置记录</td></tr>';
  } catch (e) {}
}
$("#btnCopyResp").onclick = () => copyText($("#respScript").textContent);

/* ---------------- 启动 ---------------- */
loadIfaces();
loadIntelSites();
refreshOverview();
refreshFindingsBadge();   // 导航徽章初始加载
switchTab("topo");
setInterval(refreshOverview, 5000);
setInterval(() => { if (state.tab === "topo" && !document.hidden) renderTopo(); }, 10000);
setInterval(() => {
  if (document.hidden) return;
  if (state.tab === "flows") renderFlows();
  else if (state.tab === "alerts") refreshFindingsBadge();
}, 15000);
