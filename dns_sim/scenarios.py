"""Dozens of reproducible record-change operation sequences."""
from __future__ import annotations

from typing import List, Optional

from .model import ChangeOp, Scenario
from .seed import build_environment, zone_name

NEW_IP = "203.0.113.53"
NEW_IP_2 = "198.51.100.53"


def old_a(name: str) -> str:
    env = build_environment()
    recs = env.lookup(name, "A").records
    if not recs:
        raise KeyError(name)
    return recs[0].value


def zname(i: int, service: str = "www") -> str:
    return f"{service}.{zone_name(i)}"


def _delete_add(index: int, gap: int, target: Optional[str] = None) -> Scenario:
    target = target or "www.apexdemo.cn"
    old = old_a(target)
    cut = 600
    return Scenario(
        id=f"chg-{index:03d}-delete-add-{gap}s",
        title=f"先删后加，空窗 {gap} 秒",
        category="先删后加",
        description=f"在 t={cut}s 删除 {target} 的 A 记录，{gap} 秒后加入新地址。空窗内到达权威的查询会缓存 NXDOMAIN。",
        target=target,
        old_value=old,
        desired_value=NEW_IP,
        ops=[
            ChangeOp(cut, "delete", target, value=old, note="运维先删除旧 A"),
            ChangeOp(cut + gap, "add", target, value=NEW_IP, ttl=300, note="再加新 A"),
        ],
        tags=["classic", f"gap-{gap}s"],
    )


def _add_delete(index: int, overlap: int) -> Scenario:
    target = zname(index % 12 + 1, "api")
    old = old_a(target)
    cut = 600
    return Scenario(
        id=f"chg-{index:03d}-add-delete-overlap-{overlap}s",
        title=f"先加后删，双记录重叠 {overlap // 60} 分钟",
        category="先加后删",
        description="先向同一 RRSet 增加新地址，保持旧地址服务，重叠足够时间后只删除旧地址。名称始终存在，不应产生 NXDOMAIN。",
        target=target,
        old_value=old,
        desired_value=NEW_IP,
        ops=[
            ChangeOp(cut, "add", target, value=NEW_IP, ttl=300),
            ChangeOp(cut + overlap, "delete", target, value=old),
        ],
        tags=["safe-order", "overlap"],
    )


def _repoint(index: int, hard: bool) -> Scenario:
    target = zname(index % 20 + 1, ["www", "api", "app", "cdn"][index % 4])
    old = old_a(target)
    cut = 600
    mode = "旧入口同时下线" if hard else "旧入口继续服务"
    return Scenario(
        id=f"chg-{index:03d}-repoint-{'hard' if hard else 'graceful'}",
        title=f"改指向：{mode}",
        category="改指向",
        description=(
            "原子替换 A 记录。DNS 层面不会 NXDOMAIN，但各级缓存可能继续返回旧地址；"
            + ("若旧地址在切换时停止服务，用户会把陈旧解析视为打不开。" if hard else "旧地址继续服务时只有收敛延迟，没有解析失败。")
        ),
        target=target,
        old_value=old,
        desired_value=NEW_IP_2,
        old_backend_down_at=cut if hard else None,
        ops=[ChangeOp(cut, "replace", target, old_value=None, value=NEW_IP_2, ttl=300)],
        tags=["repoint", "hard-cut" if hard else "graceful"],
    )


def _ttl_safe(index: int, lead: int, order: str) -> Scenario:
    target = zname(index % 16 + 1, "www")
    old = old_a(target)
    tune_at = 0
    cut = lead
    gap = 45
    if order == "add-delete":
        ops = [
            ChangeOp(tune_at, "set_ttl", target, ttl=30, note="提前调小正向 TTL"),
            ChangeOp(tune_at, "set_negative_ttl", _zone(target), ttl=30, note="提前调小 SOA MINIMUM/否定 TTL"),
            ChangeOp(cut, "add", target, value=NEW_IP, ttl=30),
            ChangeOp(cut + 600, "delete", target, value=old),
        ]
        title = f"提前 {lead // 60} 分钟降 TTL + 先加后删"
        desc = "先降低记录和 SOA 否定缓存时间，等待超过旧 TTL 后双记录发布，再删除旧值。模拟验证全程无 NXDOMAIN。"
    else:
        ops = [
            ChangeOp(tune_at, "set_ttl", target, ttl=30),
            ChangeOp(tune_at, "set_negative_ttl", _zone(target), ttl=10),
            ChangeOp(cut, "delete", target, value=old),
            ChangeOp(cut + gap, "add", target, value=NEW_IP, ttl=30),
        ]
        title = f"提前 {lead // 60} 分钟降 TTL + 短空窗变更"
        desc = "旧缓存到期后才变更；即使出现短空窗，新产生的否定应答也只保留很短时间。"
    return Scenario(
        id=f"chg-{index:03d}-ttl-{order}-lead-{lead}s",
        title=title,
        category="安全时机",
        description=desc,
        target=target,
        old_value=old,
        desired_value=NEW_IP,
        ops=ops,
        tags=["safe-plan", f"lead-{lead}"],
    )


def _zone(name: str) -> str:
    parts = name.rstrip(".").split(".")
    return ".".join(parts[-2:]) + "."


def _neg_ttl_case(index: int, zone_index: int, gap: int) -> Scenario:
    target = f"www.{zone_name(zone_index)}"
    old = old_a(target)
    cut = 600
    env = build_environment()
    neg = env.zone_for(target).negative_ttl
    return Scenario(
        id=f"chg-{index:03d}-negative-ttl-{neg}s-gap-{gap}s",
        title=f"区域否定 TTL={neg}s · 空窗 {gap}s",
        category="否定 TTL 对照",
        description="使用不同 SOA MINIMUM/TTL 区域，观察权威否定 TTL 与各级 clamp 后形成的恢复长尾。",
        target=target,
        old_value=old,
        desired_value=NEW_IP,
        ops=[ChangeOp(cut, "delete", target, value=old), ChangeOp(cut + gap, "add", target, value=NEW_IP, ttl=120)],
        tags=["negative-ttl", f"soa-{neg}"],
    )


def build_scenarios() -> List[Scenario]:
    scenarios: List[Scenario] = []
    idx = 1

    # 1) Delete then add, including the incident-like 45 second gap.
    for gap in [0, 5, 15, 30, 45, 60, 90, 120, 180, 300, 600]:
        scenarios.append(_delete_add(idx, gap))
        idx += 1

    # A couple of extra delete/add cases on other zones.
    for zi, gap in [(3, 45), (7, 90), (11, 60)]:
        target = zname(zi, "api")
        s = _delete_add(idx, gap, target=target)
        s.title = f"其他区域先删后加 · 空窗 {gap}s"
        scenarios.append(s)
        idx += 1

    # 2) Add before delete.
    for overlap in [300, 600, 900, 1800, 3600, 7200]:
        scenarios.append(_add_delete(idx, overlap))
        idx += 1

    # 3) Repoint variants.
    for hard in [False, True]:
        for _ in range(4):
            scenarios.append(_repoint(idx, hard))
            idx += 1

    # 4) TTL lead-time / safe sequencing.
    for lead in [1800, 3600, 7200]:
        scenarios.append(_ttl_safe(idx, lead, "add-delete"))
        idx += 1
    for lead in [1800, 3600, 7200]:
        scenarios.append(_ttl_safe(idx, lead, "delete-add"))
        idx += 1

    # 5) Negative TTL matrix.
    for n, zi in enumerate([0, 1, 2, 3, 4, 5]):
        scenarios.append(_neg_ttl_case(idx, zi, [30, 45, 60][n % 3]))
        idx += 1

    # 6) Subtree promotion demonstration.
    target = "blockme.apexdemo.cn"
    old = old_a(target)
    scenarios.append(
        Scenario(
            id=f"chg-{idx:03d}-subtree-promotion",
            title="子树推广：删除 host 后查询其下级新名称",
            category="子树否定",
            description="运营商 B/D 画像会把 host 的 NXDOMAIN 推广到整个下级子树；即使随后创建 child.host，也会被缓存否定挡住。",
            target=target,
            old_value=old,
            desired_value=NEW_IP,
            probe_names=[f"child.{target}"],
            ops=[
                ChangeOp(600, "delete", target, value=old),
                ChangeOp(720, "add", f"child.{target}", value=NEW_IP, ttl=60),
                ChangeOp(900, "add", target, value=NEW_IP, ttl=60),
            ],
            tags=["subtree", "probe"],
        )
    )
    idx += 1
    scenarios.append(
        Scenario(
            id=f"chg-{idx:03d}-subtree-control",
            title="子树推广对照组：仅精确 QNAME 否定",
            category="子树否定",
            description="常规运营商只缓存精确 QNAME；child.host 自身的权威状态可在其查询时重新获取。",
            target=target,
            old_value=old,
            desired_value=NEW_IP,
            probe_names=[f"child.{target}"],
            path_ids=["p01_telecom_win_chrome", "p09_public_standard_win", "p18_no_negative_resolver"],
            ops=[
                ChangeOp(600, "delete", target, value=old),
                ChangeOp(720, "add", f"child.{target}", value=NEW_IP, ttl=60),
                ChangeOp(900, "add", target, value=NEW_IP, ttl=60),
            ],
            tags=["subtree", "control"],
        )
    )
    idx += 1

    return scenarios


SCENARIOS: List[Scenario] = build_scenarios()
SCENARIO_BY_ID = {s.id: s for s in SCENARIOS}
