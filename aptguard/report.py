# -*- coding: utf-8 -*-
"""HTML 分析报告生成(单文件自包含, 可离线打开)"""
import json

from .config import WEB_DIR
from .analyzer import attack_summary
from .threat import risk_summary, SEV_CN, generate_response_script
from .util import fmt_ts, human_bytes

_SEV_COLOR = {"critical": "#ff4d5e", "high": "#ff9f43", "medium": "#4ea8ff",
              "low": "#9aa7b8"}


def _persist_lineage_summary(state, system, dns_rows):
    """报告用: 从持久化项提取溯源摘要(谁创建/用途/联网目标/关联)"""
    try:
        from .lineage import enrich_system
        enriched = enrich_system(system, dns_rows, state.config.iocs())
        out = []
        au = enriched.get("autostart") or {}
        groups = [("开机启动项", au.get("run_keys") or []),
                  ("计划任务", au.get("scheduled_tasks") or []),
                  ("系统服务", (enriched.get("events") or {}).get("service_installs") or []),
                  ("WMI订阅", au.get("wmi_subscriptions") or [])]
        for cat, items in groups:
            for it in items:
                lin = it.get("lineage") or {}
                if not lin:
                    continue
                out.append({
                    "category": cat,
                    "name": str(it.get("name") or it.get("key") or "")[:60],
                    "creator": lin.get("creator", ""),
                    "purpose": (lin.get("purpose") or [])[:2],
                    "network": (lin.get("network") or [])[:3],
                    "correlation": (lin.get("correlation") or [])[:2],
                    "risk": lin.get("risk", "low"),
                    "summary": lin.get("summary", ""),
                })
        return out
    except Exception:
        return []


def build_report(state):
    findings = state.all_findings()
    risk = risk_summary(findings)
    flows = state.table.list_flows(limit=300, reverse_ip_cb=state.dns.reverse)
    dns_rows = state.dns.stats(limit=100)
    from .analyzer import dns_flags
    whitelist = state.config.get("whitelist_domains", [])
    for rec in dns_rows:
        rec["flags"] = dns_flags(rec, state.config, whitelist)
    topo = state.topology()
    attack = attack_summary(findings)
    system = state.system or {}
    # 通俗研判层: 给告警附非技术用户可读的"大白话+要不要管"
    from . import explain as _explain
    for f in findings:
        f["explain"] = _explain.explain_finding(f)

    overview = state.table.stats_summary()
    cap = state.engine.status()

    # 可视化聚合(与主界面 /api/visual 同源)
    from collections import Counter, defaultdict
    tactic_sev = defaultdict(Counter)
    for f in findings:
        att = f.get("attack") or {}
        for part in str(att.get("tactic") or "未映射").split("/"):
            tactic_sev[part.strip()][f["severity"]] += 1
    sev_src = {"network": Counter(), "system": Counter()}
    for f in findings:
        sev_src[f.get("source", "network")][f["severity"]] += 1
    buckets = defaultdict(Counter)
    for f in findings:
        try:
            b = int(float(f.get("time", 0)) // 300) * 300
            buckets[b][f["severity"]] += 1
        except Exception:
            pass
    proto_ct = Counter()
    with state.table.lock:
        for fl in state.table.flows.values():
            proto_ct[fl["proto"]] += 1
    visual = {
        "tactic": {k: dict(v) for k, v in tactic_sev.items()},
        "sev_src": {k: dict(v) for k, v in sev_src.items()},
        "buckets": [{"t": t, **dict(v)} for t, v in sorted(buckets.items())],
        "protocols": [{"name": k, "value": v} for k, v in proto_ct.most_common(10)],
    }

    data = {
        "visual": visual,
        "risk": risk,
        "overview": overview,
        "capture": {"running": cap["running"], "iface": cap["iface"],
                    "started_at": fmt_ts(cap["started_at"]) if cap["started_at"] else "-"},
        "findings": findings,
        "topo": {"nodes": topo["nodes"], "links": topo["links"],
                 "categories": [c["name"] for c in topo["categories"]]},
        "flows": flows,
        "dns": dns_rows,
        "attack": attack,
        "system": {
            "supported": system.get("supported", False),
            "host": system.get("host", {}),
            "collected_at": system.get("collected_at_h", "-"),
            "counts": {
                "processes": len(system.get("processes") or []),
                "run_keys": len((system.get("autostart") or {}).get("run_keys") or []),
                "tasks": len((system.get("autostart") or {}).get("scheduled_tasks") or []),
                "services": len((system.get("events") or {}).get("service_installs") or []),
                "failed_logons": sum(x.get("count", 0) for x in (system.get("events") or {}).get("failed_logons") or []),
            },
        },
        # 持久化项溯源摘要(谁创建/用途/联网目标/关联性)
        "lineage": _persist_lineage_summary(state, system, dns_rows),
        "respond": generate_response_script(findings, "bat"),
        "generated": fmt_ts(__import__("time").time()),
    }

    echarts_js = ""
    try:
        echarts_js = (WEB_DIR / "echarts.min.js").read_text("utf-8")
    except Exception:
        pass

    # </ 防闭合script; U+2028/2029 防Win7老版JS引擎把JSON字符串当换行
    payload = (json.dumps(data, ensure_ascii=False, default=str)
               .replace("</", "<\\/")
               .replace("\u2028", "\\u2028")
               .replace("\u2029", "\\u2029"))

    tpl = _TEMPLATE.replace("__ECHARTS__", echarts_js).replace("__DATA__", payload)
    return tpl


_TEMPLATE = r"""<!doctype html>
<html lang="zh-CN">
<head>
<meta charset="utf-8">
<title>APTGuard APT分析报告</title>
<style>
  body{margin:0;background:#0b1220;color:#dbe4f0;font-family:"Microsoft YaHei","Segoe UI",sans-serif;font-size:13px}
  .wrap{max-width:1200px;margin:0 auto;padding:24px}
  h1{font-size:22px;margin:8px 0 4px}
  h2{font-size:16px;border-left:4px solid #38bdf8;padding-left:10px;margin:28px 0 12px}
  .sub{color:#7f95ad}
  .cards{display:flex;gap:12px;flex-wrap:wrap;margin:16px 0}
  .card{background:#121c31;border:1px solid #223252;border-radius:10px;padding:14px 18px;min-width:140px}
  .card .v{font-size:22px;font-weight:700;margin-top:6px}
  .risk{padding:14px 18px;border-radius:10px;font-size:16px;font-weight:700}
  table{width:100%;border-collapse:collapse;background:#101a2e;border-radius:8px;overflow:hidden}
  th,td{padding:7px 10px;border-bottom:1px solid #1d2c4a;text-align:left;vertical-align:top;word-break:break-all}
  th{background:#16233d;color:#9fb4cf;position:sticky;top:0}
  tr:hover td{background:#182744}
  .sev{display:inline-block;padding:1px 8px;border-radius:10px;font-size:12px;color:#0b1220;font-weight:700}
  .evid{color:#8fa4bd;font-size:12px;white-space:pre-wrap}
  pre{background:#101a2e;border:1px solid #223252;border-radius:8px;padding:12px;white-space:pre-wrap;word-break:break-all}
  #topo{width:100%;height:520px;background:#0e1729;border:1px solid #223252;border-radius:10px}
  .vizgrid{display:flex;gap:12px;flex-wrap:wrap;margin:12px 0}
  .vizcard{flex:1;min-width:320px;background:#0e1729;border:1px solid #223252;border-radius:10px;padding:10px 12px}
  .vizcard h3{margin:0 0 6px;font-size:13px;color:#9fb4cf}
  .vchart{width:100%;height:240px}
  .muted{color:#7f95ad}
</style>
<script>__ECHARTS__</script>
</head>
<body>
<div class="wrap">
  <h1>🛡 APTGuard — 终端APT分析与处置报告</h1>
  <div class="sub">生成时间: <span id="genTime"></span> · 抓包接口: <span id="capIface"></span> · 主机: <span id="hostName"></span></div>

  <div class="cards" id="riskCard"></div>
  <div class="cards" id="statCards"></div>

  <h2>一、通信关系拓扑</h2>
  <div id="topo"></div>
  <div class="sub" style="margin-top:6px">节点大小=流量规模; 红色=告警关联; 虚线=DNS查询/解析; 点击节点/连线可查看tooltip。</div>

  <h2>二、态势可视化</h2>
  <div class="vizgrid">
    <div class="vizcard"><h3>ATT&amp;CK 战术热力矩阵</h3><div id="rTactic" class="vchart"></div></div>
    <div class="vizcard"><h3>告警趋势(按严重度)</h3><div id="rTrend" class="vchart"></div></div>
    <div class="vizcard"><h3>协议分布</h3><div id="rProto" class="vchart"></div></div>
  </div>

  <h2>三、告警与威胁研判(<span id="fCount"></span>)</h2>
  <table id="fTable"><thead><tr><th style="width:60px">等级</th><th style="width:110px">ATT&amp;CK</th><th style="width:230px">告警</th><th>证据与建议</th></tr></thead><tbody></tbody></table>

  <h2>四、ATT&amp;CK 映射</h2>
  <table id="aTable"><thead><tr><th style="width:110px">技术ID</th><th style="width:230px">技术名称</th><th style="width:130px">战术</th><th style="width:70px">命中</th><th>相关告警</th></tr></thead><tbody></tbody></table>

  <h2>五、重点网络会话(Top 300)</h2>
  <table id="tTable"><thead><tr><th>协议</th><th>来源</th><th>目的</th><th>域名</th><th>进程</th><th>流量</th><th>报文</th><th>标签</th></tr></thead><tbody></tbody></table>

  <h2>六、DNS 请求分析(Top 100)</h2>
  <table id="dTable"><thead><tr><th>域名</th><th>请求</th><th>NXDOMAIN</th><th>解析IP</th><th>特征</th></tr></thead><tbody></tbody></table>

  <h2>七、持久化项溯源研判(谁创建/用途/联网目标)</h2>
  <div class="sub" style="margin-bottom:8px">下列说明基于本机日志与流量自动关联; 境外≠恶意, 请结合业务核实。</div>
  <table id="lineageTable"><thead><tr><th style="width:90px">类型</th><th style="width:170px">项目</th><th style="width:130px">创建者</th><th>用途 / 联网目标 / 关联线索</th></tr></thead><tbody></tbody></table>

  <h2>八、系统取证摘要</h2>
  <table id="sTable"></table>
  <div class="sub" id="sysNote"></div>

  <h2>九、处置命令清单(bat 预览)</h2>
  <pre id="respond"></pre>
  <div class="sub">※ 请先逐条人工确认, 在管理员环境下执行。</div>
</div>
<script>
var DATA = __DATA__;
document.getElementById('genTime').textContent = DATA.generated;
document.getElementById('capIface').textContent = DATA.capture.iface || '未抓包(离线导入)';
document.getElementById('hostName').textContent = DATA.system.host.name || '-';

function esc(s){return String(s==null?'':s).replace(/[&<>"']/g,function(c){return {'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]})}
function sevTag(s){var cn={critical:'严重',high:'高危',medium:'中危',low:'低危'}[s]||esc(s);return '<span class="sev" style="background:'+( {critical:'#ff4d5e',high:'#ff9f43',medium:'#4ea8ff',low:'#9aa7b8'}[s]||'#888')+'">'+cn+'</span>'}

// 风险卡片
var rc=document.getElementById('riskCard');
rc.innerHTML='<div class="risk" style="background:#16233d;border:1px solid '+( {critical:'#ff4d5e',high:'#ff9f43',medium:'#4ea8ff',low:'#38bdf8'}[DATA.risk.level]||'#38bdf8')+'">综合评级: '+DATA.risk.level_cn+' (评分 '+DATA.risk.score+')</div>';
var c=DATA.risk.counts;
document.getElementById('statCards').innerHTML =
  card('会话数',DATA.overview.flows)+card('总流量',DATA.overview.bytes_h)+card('严重告警',c.critical||0)+
  card('高危',c.high||0)+card('中危',c.medium||0)+card('低危',c.low||0)+card('进程数',DATA.system.counts.processes);
function card(t,v){return '<div class="card"><div class="muted">'+t+'</div><div class="v">'+v+'</div></div>'}

// 拓扑
var chart=echarts.init(document.getElementById('topo'));
chart.setOption({
  backgroundColor:'#0e1729',tooltip:{},
  legend:{data:DATA.topo.categories,textStyle:{color:'#9fb4cf'},top:8},
  series:[{type:'graph',layout:'force',roam:true,draggable:true,
    categories:DATA.topo.categories.map(function(n,i){return {name:n,itemStyle:{color:['#38bdf8','#a78bfa','#fbbf24','#60a5fa','#ff4d5e'][i]}}}),
    data:DATA.topo.nodes.map(function(n){return Object.assign({},n,{category:n.category})}),
    links:DATA.topo.links,
    force:{repulsion:160,edgeLength:[40,140],gravity:0.08},
    label:{show:true,color:'#dbe4f0',fontSize:10,formatter:function(p){return p.data.name&&p.data.name.length>18?p.data.name.slice(0,17)+'…':p.data.name}},
    lineStyle:{color:'source',curveness:0.18},
    emphasis:{focus:'adjacency'}}]
});
window.addEventListener('resize',function(){chart.resize()});

// 告警表
document.getElementById('fCount').textContent = DATA.findings.length+' 条';
var fb=document.querySelector('#fTable tbody');
fb.innerHTML = DATA.findings.map(function(f){
  var ev=(f.evidence||[]).slice(0,6).map(function(e){return esc(e)}).join('\n');
  var fam = (f.families||[]).length ? '<div style="margin-top:5px">'
    + f.families.map(function(h){return '<span class="ack">🦠 '+esc(h.name)+'</span>'}).join(' ')
    + '</div>' : '';
  var intel = '';
  var it = f.intel||{};
  Object.keys({ips:1,domains:1,hashes:1}).forEach(function(k){
    (it[k]||[]).slice(0,3).forEach(function(v){
      var base = k==='ips' ? 'https://www.virustotal.com/gui/ip-address/'
        : (k==='domains' ? 'https://www.virustotal.com/gui/domain/'
        : 'https://www.virustotal.com/gui/file/');
      intel += '<a href="'+base+encodeURIComponent(v)+'" target="_blank" rel="noopener" style="color:#7cc4ff;margin-right:8px">'
        + (k==='ips'?'VT·IP: ':k==='domains'?'VT·域名: ':'VT·哈希: ') + esc(v) + '</a>';
    });
  });
  if(intel) intel = '<div style="margin-top:6px">'+intel+'</div>';
  var trace = '';
  var enr = it.enrichment||[];
  if(enr.length) trace = '<div style="margin-top:6px;color:#9fb4cf;font-size:12px">◈ 溯源依据: '
    + enr.slice(0,4).map(function(x){return esc(x.indicator||'')+' ['+esc(x.source||'builtin')
      +(x.family?' · '+esc(x.family):'')+(x.confidence?' · 置信'+esc(x.confidence):'')+']';}).join('; ')+'</div>';
  var att = f.attack||{};
  var plain = (f.explain&&f.explain.plain) ? '<div style="margin:5px 0;padding:6px 9px;background:#122b3d;border-left:3px solid #38bdf8;border-radius:4px;color:#b9d9f0">🗣 '+esc(f.explain.plain)+'<br><b style="color:#7ee787">要不要管:</b> '+esc(f.explain.action_hint||'')+'</div>' : '';
  return '<tr><td>'+sevTag(f.severity)+'</td><td>'+esc(att.id||'')+'<br><span class="muted">'+esc(att.name||'')+'</span></td><td><b>'+esc(f.title)+'</b>'+fam+'<br><span class="evid">'+esc(f.description)+'</span></td><td>'+plain+'<div class="evid">'+ev+'</div>'+intel+trace+'<div style="margin-top:6px;color:#7ee787;font-size:12px">建议: '+esc(f.recommendation)+'</div></td></tr>';
}).join('') || '<tr><td colspan=4 class="muted">未发现告警</td></tr>';

// ===== 态势可视化 =====
(function(){
  var V=DATA.visual||{};
  var SEVS=['critical','high','medium','low'];
  var CN={critical:'严重',high:'高危',medium:'中危',low:'低危'};
  var HEX={critical:'#ff4d5e',high:'#ff9f43',medium:'#4ea8ff',low:'#9aa7b8'};
  // 战术热力
  var tm=V.tactic||{}, tactics=Object.keys(tm), hdata=[];
  tactics.forEach(function(t,yi){SEVS.forEach(function(s,xi){hdata.push([xi,yi,tm[t][s]||0]);});});
  echarts.init(document.getElementById('rTactic')).setOption({
    backgroundColor:'transparent', tooltip:{position:'top',formatter:function(p){
      return esc(tactics[p.value[1]])+' · '+CN[SEVS[p.value[0]]]+': <b>'+p.value[2]+'</b>';}},
    grid:{left:100,right:12,top:8,bottom:24},
    xAxis:{type:'category',data:SEVS.map(function(s){return CN[s];}),axisLabel:{color:'#8fa4bd',fontSize:10}},
    yAxis:{type:'category',data:tactics,axisLabel:{color:'#8fa4bd',fontSize:10}},
    visualMap:{min:0,max:Math.max(3,Math.max.apply(null,hdata.map(function(d){return d[2];}))),
      orient:'horizontal',left:'center',bottom:0,inRange:{color:['#16233d','#1e5a8f','#38bdf8','#ff9f43','#ff4d5e']},
      textStyle:{color:'#8fa4bd',fontSize:10}},
    series:[{type:'heatmap',data:hdata,label:{show:true,color:'#fff',fontSize:10}}]
  });
  // 告警趋势
  var bk=V.buckets||[];
  echarts.init(document.getElementById('rTrend')).setOption({
    backgroundColor:'transparent', tooltip:{trigger:'axis'},
    legend:{top:0,textStyle:{color:'#8fa4bd',fontSize:10},data:SEVS.map(function(s){return CN[s];})},
    grid:{left:38,right:10,top:24,bottom:20},
    xAxis:{type:'category',data:bk.map(function(r){return new Date(r.t*1000).toISOString().slice(5,16).replace('T',' ');}),axisLabel:{color:'#8fa4bd',fontSize:10}},
    yAxis:{type:'value',axisLabel:{color:'#8fa4bd',fontSize:10},splitLine:{lineStyle:{color:'#1d2c4a'}}},
    series:SEVS.map(function(s){return {name:CN[s],type:'bar',stack:'a',data:bk.map(function(r){return r[s]||0;}),itemStyle:{color:HEX[s]}};})
  });
  // 协议分布
  echarts.init(document.getElementById('rProto')).setOption({
    backgroundColor:'transparent',tooltip:{trigger:'item'},
    series:[{type:'pie',radius:['25%','70%'],roseType:'area',label:{color:'#8fa4bd',fontSize:10,formatter:'{b}\n{c}'},data:V.protocols||[]}]
  });
})();

// ATT&CK
var ab=document.querySelector('#aTable tbody');
ab.innerHTML = DATA.attack.map(function(a){
  return '<tr><td>'+esc(a.id)+'</td><td>'+esc(a.name)+'</td><td>'+esc(a.tactic)+'</td><td>'+a.count+'</td><td class="evid">'+esc(a.titles.join('\n'))+'</td></tr>';
}).join('') || '<tr><td colspan=5 class="muted">无映射</td></tr>';

// 会话表
var tb=document.querySelector('#tTable tbody');
tb.innerHTML = DATA.flows.map(function(r){
  return '<tr><td>'+esc(r.proto)+'</td><td>'+esc(r.src_ip+':'+r.src_port)+'</td><td>'+esc(r.dst_ip+':'+r.dst_port)+(r.service?' ('+esc(r.service)+')':'')+'</td><td class="muted">'+esc(r.hostname)+'</td><td>'+esc(r.process)+'</td><td>'+esc(r.bytes_h)+'</td><td>'+r.packets+'</td><td>'+esc((r.tags||[]).join(','))+'</td></tr>';
}).join('');

// DNS 表
var db=document.querySelector('#dTable tbody');
db.innerHTML = DATA.dns.map(function(r){
  return '<tr><td>'+esc(r.name)+'</td><td>'+r.count+'</td><td>'+r.nxdomain+'</td><td class="muted">'+esc((r.ips||[]).join(', '))+'</td><td>'+esc((r.flags||[]).join(','))+'</td></tr>';
}).join('');

// 持久化项溯源研判
var lb=document.querySelector('#lineageTable tbody');
lb.innerHTML = (DATA.lineage||[]).map(function(l){
  var net=(l.network||[]).map(function(n){
    return '<div style="margin:2px 0">🌐 '+esc(n.domain)+' → '+esc((n.ips||[]).join(',')||'未解析')+
      ' <span style="color:'+(n.ioc?'#ff4d5e':n.region==='境外'?'#ff9f43':'#7ee787')+'">'+esc(n.note||'')+'</span></div>';
  }).join('');
  var corr=(l.correlation||[]).length?'<div style="color:#ffc44d">🔗 '+esc(l.correlation.join('；'))+'</div>':'';
  return '<tr><td>'+esc(l.category)+'</td><td><b>'+esc(l.name)+'</b></td><td>'+esc(l.creator||'')+'</td>'+
    '<td><div>'+esc((l.purpose||[]).join('、'))+'</div>'+net+corr+
    (l.summary?'<div class="muted" style="margin-top:4px">'+esc(l.summary)+'</div>':'')+'</td></tr>';
}).join('') || '<tr><td colspan="4" class="muted">未采集到持久化项</td></tr>';

// 系统摘要
var sc=DATA.system.counts;
document.getElementById('sTable').innerHTML =
 '<tr><td>采集时间</td><td>'+esc(DATA.system.collected_at)+'</td></tr>'+
 '<tr><td>主机</td><td>'+esc(JSON.stringify(DATA.system.host))+'</td></tr>'+
 '<tr><td>进程/自启动Run键/计划任务/服务安装</td><td>'+sc.processes+' / '+sc.run_keys+' / '+sc.tasks+' / '+sc.services+'</td></tr>'+
 '<tr><td>登录失败(近期)</td><td>'+sc.failed_logons+' 次</td></tr>';
document.getElementById('sysNote').textContent = DATA.system.supported? '':'(本报告未包含完整取证数据, 请在Windows终端执行【采集系统取证】)';

// 处置
document.getElementById('respond').textContent = DATA.respond;
</script>
</body>
</html>
"""
