# -*- coding: utf-8 -*-
"""多维关联分析: 把网络流/DNS/系统取证的孤立告警串成攻击链, 输出高置信度事件簇。

方法论:
  1) 实体图: 主机-进程-连接-IP-域名-文件-注册表键 的关联(数据来自现有表, 不新增采集)
  2) 时间窗聚类: 仅关联时间接近的告警(window 秒)
  3) 共享实体聚类: 同 IP/域名/进程 的告警聚成簇
  4) 攻击链匹配: 按 TTP 阶段覆盖度判定(侦察→投递→执行→持久化→C2→外传)
  5) 评分: 单告警权重 × 关联数 × 阶段覆盖 × 情报加成

输出供前端"攻击链"页签展示, 不依赖外部情报即可运行。
"""
from collections import defaultdict

# ATT&CK 战术阶段顺序(用于攻击链阶段覆盖判定)
KILL_CHAIN = [
    ("侦查/发现", {"T1046", "T1087"}),
    ("执行", {"T1059.001", "T1059.007", "T1203", "T1204.002"}),
    ("持久化", {"T1547.001", "T1547.004", "T1547.005", "T1543.003",
              "T1053.005", "T1546.005", "T1546.012", "T1505.003", "T1136.001"}),
    ("凭据访问", {"T1110", "T1003.001", "T1552.001"}),
    ("横向移动", {"T1021.001", "T1021.002", "T1021.003", "T1021.006"}),
    ("指挥控制", {"T1071", "T1071.001", "T1071.004", "T1568.002"}),
    ("外传", {"T1041", "T1105"}),
    ("防御规避", {"T1070.001", "T1070", "T1036", "T1562.001"}),
]

SEV_WEIGHT = {"critical": 10, "high": 6, "medium": 3, "low": 1}


def _finding_entities(f):
    """提取告警涉及的实体(IP/域名/进程/hash), 用于共享实体聚类。"""
    intel = f.get("intel") or {}
    ents = set()
    for k in ("ips", "domains", "hashes", "process"):
        for v in intel.get(k) or []:
            if v:
                ents.add((k, str(v).lower()))
    # 从证据里抽 IP(粗提取, 仅用于关联, 不影响研判)
    import re
    for e in f.get("evidence") or []:
        for ip in re.findall(r"\b(?:\d{1,3}\.){3}\d{1,3}\b", str(e)):
            ents.add(("ips", ip))
    return ents


def _stages(findings):
    """返回命中的攻击链阶段集合。"""
    ids = {f.get("attack", {}).get("id", "") for f in findings}
    hit = set()
    for name, tids in KILL_CHAIN:
        if ids & tids:
            hit.add(name)
    return hit


def _entities_overlap(a, b):
    return bool(a & b)


def _event_time(f):
    """优先用证据中的事件时间(YYYY-MM-DD HH:MM:SS), 回退到 finding 生成时间。
    所有告警的 finding.time 都是分析时刻, 直接用于聚类会退化为'同批次'聚类。"""
    import re
    for e in (f.get("evidence") or [])[:3]:
        m = re.search(r"\d{4}-\d{2}-\d{2}\s+\d{2}:\d{2}:\d{2}", str(e))
        if m:
            try:
                import time
                return time.mktime(time.strptime(m.group(0), "%Y-%m-%d %H:%M:%S"))
            except Exception:
                pass
    return float(f.get("time") or 0)


def cluster(findings, window=300):
    """时间窗 + 共享实体 聚类。返回告警下标簇列表(每簇至少2条且有关联)。"""
    if not findings:
        return []
    times = [_event_time(f) for f in findings]
    ents = [_finding_entities(f) for f in findings]
    parent = list(range(len(findings)))

    def find(x):
        while parent[x] != x:
            parent[x] = parent[parent[x]]
            x = parent[x]
        return x

    def union(a, b):
        ra, rb = find(a), find(b)
        if ra != rb:
            parent[rb] = ra

    # 找出时间接近且共享实体的告警对, 用并查集聚簇
    order = sorted(range(len(findings)), key=lambda i: times[i])
    for pos, i in enumerate(order):
        for j in order[pos + 1:]:
            if times[j] - times[i] > window:
                break  # 时间已超窗, 后续更远直接停
            if not _entities_overlap(ents[i], ents[j]):
                continue
            union(i, j)
    groups = defaultdict(list)
    for i in range(len(findings)):
        groups[find(i)].append(i)
    clusters = [v for v in groups.values() if len(v) >= 2]

    # 补充: 同一时间窗内出现密集高危告警且覆盖多攻击阶段时, 即便无共享实体,
    # 也视为一次并发入侵事件(如同主机同时出现持久化+凭据+执行痕迹)。
    # 限制: 仅 cluster 内未被覆盖的告警, 且要求严重/高危占多数, 避免把批量同类告警误聚。
    covered = set()
    for c in clusters:
        covered.update(c)
    uncovered = sorted(i for i in range(len(findings)) if i not in covered)
    if len(uncovered) >= 3:
        severe = [i for i in uncovered
                  if findings[i].get("severity") in ("critical", "high")]
        if len(severe) >= 3 and len(_stages([findings[i] for i in uncovered])) >= 3:
            # 分段: 每 8 条一组, 避免一条链吞掉全部告警失去可读性
            for start in range(0, len(uncovered), 8):
                part = uncovered[start:start + 8]
                if len(part) >= 3 and len(_stages([findings[i] for i in part])) >= 2:
                    clusters.append(part)
    return clusters


def _score_cluster(items, has_intel):
    """攻击链综合评分: 基础分 + 关联加成 + 阶段覆盖加成 + 情报加成。"""
    base = sum(SEV_WEIGHT.get(f["severity"], 1) for f in items)
    link_bonus = (len(items) - 1) * 4
    stages = _stages(items)
    stage_bonus = max(0, len(stages) - 1) * 6
    intel_bonus = 8 if has_intel else 0
    return base + link_bonus + stage_bonus + intel_bonus


def build_chains(findings, config=None, window=300):
    """主入口: 返回攻击链列表(按评分降序), 每条链含告警/阶段/评分/置信度。"""
    clusters = cluster(findings, window=window)
    chains = []
    for idxs in clusters:
        items = [findings[i] for i in idxs]
        stages = _stages(items)
        if len(stages) < 2:
            continue  # 单阶段不构成链, 避免把批量IOC告警误当攻击链
        # 情报加成: 链上任一告警命中带情报来源的IOC
        has_intel = False
        if config is not None:
            try:
                meta = config.iocs_full()
                vals = {d["value"].lower() for k in ("ips", "domains", "hashes", "process_names")
                        for d in meta.get(k, []) if d.get("source") != "manual"}
                for f in items:
                    intel = f.get("intel") or {}
                    if any(str(v).lower() in vals
                           for k in ("ips", "domains", "hashes", "process")
                           for v in (intel.get(k) or [])):
                        has_intel = True
                        break
            except Exception:
                pass
        score = _score_cluster(items, has_intel)
        # 置信度: 分数映射为低/中/高
        confidence = "高" if score >= 40 else ("中" if score >= 20 else "低")
        chains.append({
            "id": "chain_" + str(abs(hash(tuple(sorted(idxs)))))[:8],
            "score": score, "confidence": confidence,
            "stages": [s for s, tids in KILL_CHAIN if s in stages],
            "findings": [{"id": f["id"], "title": f["title"],
                          "severity": f["severity"], "time": f.get("time")}
                         for f in items],
            "entities": sorted({e for f in items for e in _finding_entities(f)}),
        })
    chains.sort(key=lambda c: -c["score"])
    return chains
