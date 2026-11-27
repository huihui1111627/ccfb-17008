"""World model for the lab.

Topology: 48 zones in 4 hosting providers -> authoritative servers, 6 ISP /
enterprise recursive resolvers with different cache policies, and 16 user
paths (OS cache -> app cache -> [forwarder] -> ISP resolver -> authority).

Everything is deterministic: each path queries at a schedule of offsets and the
whole simulation is replayed from t=0 for every change operation.
"""
from __future__ import annotations

import copy
from dataclasses import dataclass, field
from typing import Dict, List, Optional, Sequence, Tuple

from . import wire
from .authority import Authority
from .cache import Cache, CachePolicy, build_response_from_entry
from .zone import Zone, Soa, build_zone
from .wire import TYPE_A, TYPE_AAAA, TYPE_CNAME, TYPE_NS, TYPE_SOA


# ---------------------------------------------------------------------------
# Cache profiles (behaviours observed in the wild on 2015-2026 equipment)
# ---------------------------------------------------------------------------


def default_policies() -> Dict[str, CachePolicy]:
    return {
        # Recursive resolvers -------------------------------------------------
        "bind": CachePolicy(  # BIND 9 / Knot: standards-ish, stale answers optional
            name="BIND 9 递归解析器", pos_min=0, pos_max=86400,
            neg_min=0, neg_max=10800, serve_stale=True, max_stale=86400,
            refresh_latency=2.0, stale_answer_ttl=30),
        "unbound": CachePolicy(  # Unbound: clamp neg TTL, aggressive-nsec-like behaviour
            name="Unbound（运营商）", pos_min=0, pos_max=86400,
            neg_min=60, neg_max=3600, aggressive_neg=True,
            serve_stale=True, max_stale=43200, refresh_latency=1.5,
            stale_answer_ttl=30),
        "powerdns": CachePolicy(  # PowerDNS Recursor: aggressive, 1h neg cap
            name="PowerDNS Recursor", pos_min=0, pos_max=86400,
            neg_min=0, neg_max=3600, aggressive_neg=True, serve_stale=False),
        "isp-cheap": CachePolicy(  # CPE/ISP box: fixed 2h positive & 1h negative
            name="廉价 ISP / 家庭路由一体机", pos_fixed=7200, neg_fixed=3600,
            aggressive_neg=True, serve_stale=True, max_stale=86400,
            refresh_latency=8.0, stale_answer_ttl=60),
        "mobile-carrier": CachePolicy(  # mobile operator: long fixed negative TTL
            name="移动运营商解析器（长负缓存）", pos_min=60, pos_max=7200,
            neg_min=300, neg_max=14400, aggressive_neg=False,
            serve_stale=True, max_stale=3600, refresh_latency=20.0,
            stale_answer_ttl=120),
        "windows-dc": CachePolicy(  # Windows DNS server / AD DC
            name="Windows DNS 服务器", pos_min=0, pos_max=86400,
            neg_min=0, neg_max=900, aggressive_neg=False, serve_stale=False),
        "forwarder": CachePolicy(  # enterprise recursive forwarder (dnsmasq-ish)
            name="企业转发器（dnsmasq）", pos_min=0, pos_max=86400,
            neg_min=0, neg_max=3600, aggressive_neg=True, serve_stale=False),
    }


# ---------------------------------------------------------------------------
# Clients: OS cache + application cache
# ---------------------------------------------------------------------------


@dataclass
class EndpointProfile:
    key: str
    name: str
    os_policy: CachePolicy
    app_policy: CachePolicy


def endpoint_profiles() -> Dict[str, EndpointProfile]:
    return {
        "win": EndpointProfile(
            "win", "Windows 10/11 浏览器",
            CachePolicy("Windows DNS 客户端缓存", pos_min=0, pos_max=86400,
                        neg_min=0, neg_max=900, aggressive_neg=False, serve_stale=False),
            CachePolicy("浏览器 HTTP/DNS 缓存", pos_min=0, pos_max=86400,
                        neg_min=0, neg_max=900, aggressive_neg=False, serve_stale=True,
                        max_stale=0, stale_answer_ttl=30),
        ),
        "mac": EndpointProfile(
            "mac", "macOS 浏览器",
            CachePolicy("macOS mDNSResponder", pos_min=0, pos_max=86400,
                        neg_min=0, neg_max=3600, aggressive_neg=False, serve_stale=False),
            CachePolicy("Safari/Chrome 应用缓存", pos_min=0, pos_max=86400,
                        neg_min=300, neg_max=3600, aggressive_neg=False, serve_stale=True,
                        max_stale=600, stale_answer_ttl=30),
        ),
        "android": EndpointProfile(
            "android", "Android 手机 App",
            CachePolicy("Android Netd 系统缓存", pos_min=0, pos_max=86400,
                        neg_min=60, neg_max=3600, aggressive_neg=True, serve_stale=False),
            CachePolicy("App 内嵌 HTTP 客户端缓存", pos_min=0, pos_max=86400,
                        neg_min=600, neg_max=14400, aggressive_neg=True, serve_stale=False),
        ),
        "ios": EndpointProfile(
            "ios", "iOS 手机 App",
            CachePolicy("iOS mDNSResponder", pos_min=0, pos_max=86400,
                        neg_min=60, neg_max=3600, aggressive_neg=True, serve_stale=False),
            CachePolicy("App 内嵌 HTTP 客户端缓存", pos_min=30, pos_max=86400,
                        neg_min=3600, neg_max=86400, aggressive_neg=False, serve_stale=False),
        ),
        "linux": EndpointProfile(
            "linux", "Linux systemd-resolved",
            CachePolicy("systemd-resolved 缓存", pos_min=0, pos_max=86400,
                        neg_min=0, neg_max=3600, aggressive_neg=False, serve_stale=False),
            CachePolicy("命令行 curl（无应用缓存）", pos_min=0, pos_max=0,
                        neg_min=0, neg_max=0, aggressive_neg=False, serve_stale=False),
        ),
        "iot": EndpointProfile(
            "iot", "嵌入式 Linux 设备",
            CachePolicy("设备内置 DNS 缓存", pos_min=300, pos_max=86400,
                        neg_min=3600, neg_max=86400, aggressive_neg=True, serve_stale=False),
            CachePolicy("设备应用层缓存", pos_min=0, pos_max=86400,
                        neg_min=3600, neg_max=86400, aggressive_neg=True, serve_stale=False),
        ),
    }


# ---------------------------------------------------------------------------
# World
# ---------------------------------------------------------------------------


@dataclass
class ResolverProfile:
    key: str
    name: str
    # Ordered chain of caching stages, outermost first.  Each entry is
    # (display label, policy key).  A single-stage resolver is a plain
    # recursive resolver; two stages model forwarder -> upstream resolver.
    stages: List[Tuple[str, str]] = field(default_factory=list)
    # If set, the innermost stage forwards to this other resolver instead of
    # iterating from the root itself.
    upstream: Optional[str] = None
    operator: str = ""


@dataclass
class PathProfile:
    key: str
    name: str
    endpoint_key: str
    resolver_key: str
    note: str = ""


@dataclass
class QuerySchedule:
    """When this user path issues a query, and for what."""
    name: str
    qtype: int
    offsets: List[float]    # seconds after t=0 / after the last change event
    interval: float = 45.0  # periodic background query interval (app refresh)
    until: float = 5400.0


class World:
    def __init__(self):
        self.zones: Dict[str, Zone] = {}
        self.initial_zones: Dict[str, Zone] = {}
        self.authorities: Dict[str, Authority] = {}
        self.resolvers: Dict[str, ResolverProfile] = {}
        self.paths: Dict[str, PathProfile] = {}
        self.policies: Dict[str, CachePolicy] = default_policies()
        self.endpoints: Dict[str, EndpointProfile] = endpoint_profiles()

    def clone(self) -> "World":
        w = World.__new__(World)
        w.zones = copy.deepcopy(self.zones)
        w.initial_zones = self.initial_zones  # shared read-only snapshot
        w.authorities = {}
        for sid, a in self.authorities.items():
            w.authorities[sid] = Authority(sid, [w.zones[z.apex] for z in a.zones.values()],
                                           ip=a.ip, flavor=a.flavor)
            w.authorities[sid].soa_ttl_override = a.soa_ttl_override
            w.authorities[sid].answer_rate = a.answer_rate
        w.resolvers = self.resolvers
        w.paths = self.paths
        w.policies = self.policies
        w.endpoints = self.endpoints
        return w

    def zone(self, apex: str) -> Zone:
        return self.zones[wire.normalize_name(apex)]

    def authority_for(self, qname: str) -> Optional[Authority]:
        for a in self.authorities.values():
            z = a.zone_for(qname)
            if z:
                return a
        return None


# ---------------------------------------------------------------------------
# Generator: build the whole lab deterministically
# ---------------------------------------------------------------------------

PROVIDERS = [
    # key, name, apex root names, negative TTL, authority id flavour
    ("provA", "云厂商 A（自建权威）", ["a-cloud.example", "a-shop.example"], 300),
    ("provB", "云厂商 B（托管 DNSSEC）", ["b-media.example", "b-api.example"], 900),
    ("provC", "自建机房（老面板）", ["c-news.example", "c-gov.example"], 1800),
    ("provD", "低价 CDN / 共享 DNS", ["d-game.example", "d-live.example"], 3600),
    ("provE", "海外托管（跨洲延迟）", ["e-cdn.example", "e-ai.example"], 600),
    ("provF", "企业内网自有权威", ["f-intra.example"], 60),
]

ZONE_LEAF_TEMPLATES = [
    # suffix, record types, note
    ("www", "A", None),
    ("api", "A", None),
    ("static", "A", None),
    ("login", "A", None),
    ("pay", "A", None),
    ("m", "A", None),
    ("app", "A", None),
    ("img", "A", None),
    ("video", "A", None),
    ("cdn", "A", None),
    ("admin", "A", None),
    ("download", "A", None),
]


def _ip_for(idx: int, sub: int) -> str:
    return f"10.{idx % 200}.{sub % 250 + 1}.{idx % 250}"


def build_lab(seed: int = 7) -> World:
    """Constructs 48 zones / 100+ names / 6 resolvers / 16 user paths.

    Deterministic: no RNG, everything indexed.
    """
    w = World()
    zone_index = 0
    # 6 providers x 8 product zones each = 48 zones, each with 12 subdomains = 576 names
    for pi, (pkey, pname, roots, negttl) in enumerate(PROVIDERS):
        auth = Authority(f"auth-{pkey}", [], ip=f"10.0.{pi}.1")
        auth.soa_ttl_override = 3600 if pi % 2 == 0 else None
        for root in roots:
            for vi in range(4):
                if zone_index >= 48:
                    break
                apex = f"{root.split('.')[0]}-{vi+1}.{root.split('.', 1)[1]}"
                zone_index += 1
                # Some zones use the same negative TTL as the provider, some differ.
                z_neg = negttl if vi % 2 == 0 else negttl * 2
                records = []
                # apex NS
                ns1 = f"ns1.{apex}"
                ns2 = f"ns2.{apex}"
                records.append((apex, "NS", ns1, 3600))
                records.append((apex, "NS", ns2, 3600))
                # apex A (so apex resolves)
                records.append((apex, "A", _ip_for(zone_index, 0), 300))
                for li, (leaf, rtype, _) in enumerate(ZONE_LEAF_TEMPLATES):
                    fq = f"{leaf}.{apex}"
                    if rtype == "A":
                        records.append((fq, "A", _ip_for(zone_index, li + 1), 300 if li % 3 else 600))
                        if li % 4 == 0:
                            records.append((fq, "AAAA", f"2001:db8:{zone_index:x}:{li:x}::1", 600))
                # one CNAME chain zone variant
                if vi == 2:
                    records.append((f"go.{apex}", "CNAME", f"www.{apex}", 300))
                w.zones[apex] = build_zone(apex, records, negative_ttl=z_neg,
                                          default_ttl=300, nameservers=[ns1, ns2])
                auth.zones[apex] = w.zones[apex]
            if zone_index >= 48:
                break
        w.authorities[auth.server_id] = auth

    # Fill to exactly 48 with extra zones on provider A if needed.
    base_roots = ["lab-a.example", "lab-b.example", "lab-c.example", "lab-d.example"]
    while len(w.zones) < 48:
        i = len(w.zones) + 1
        apex = f"extra-{i}.{base_roots[i % len(base_roots)]}"
        records = [(apex, "NS", f"ns1.{apex}", 3600), (apex, "NS", f"ns2.{apex}", 3600),
                   (apex, "A", _ip_for(i, 0), 300)]
        for li, (leaf, rtype, _) in enumerate(ZONE_LEAF_TEMPLATES[:6]):
            records.append((f"{leaf}.{apex}", "A", _ip_for(i, li + 1), 300))
        w.zones[apex] = build_zone(apex, records, negative_ttl=1200, default_ttl=300)
        w.authorities["auth-provA"].zones[apex] = w.zones[apex]

    w.initial_zones = copy.deepcopy(w.zones)

    # Resolvers ----------------------------------------------------------
    w.resolvers = {
        "ispA": ResolverProfile("ispA", "运营商 A 递归解析器", operator="电信",
                                stages=[("运营商 A 递归缓存", "unbound")]),
        "ispB": ResolverProfile("ispB", "运营商 B 递归解析器", operator="联通",
                                stages=[("运营商 B 递归缓存", "bind")]),
        "ispC": ResolverProfile("ispC", "廉价家庭宽带解析器", operator="长城宽带",
                                stages=[("廉价宽带递归缓存", "isp-cheap")]),
        "mobile": ResolverProfile("mobile", "移动网络解析器", operator="移动",
                                  stages=[("移动网络递归缓存", "mobile-carrier")]),
        "corp": ResolverProfile("corp", "企业内网转发器", operator="公司 IT",
                                stages=[("企业转发器缓存", "forwarder")],
                                upstream="ispA"),
        "pub": ResolverProfile("pub", "公共 DNS（PowerDNS）", operator="公共",
                               stages=[("公共 DNS 递归缓存", "powerdns")]),
        "dc": ResolverProfile("dc", "企业内网 Windows DNS", operator="公司 IT",
                              stages=[("Windows DNS 服务器缓存", "windows-dc"),
                                      ("dnsmasq 转发器缓存", "forwarder")],
                              upstream="ispA"),
    }

    # User paths ---------------------------------------------------------
    combos = [
        ("win-ispA", "win", "ispA", "Windows 浏览器 + 运营商 A"),
        ("win-ispB", "win", "ispB", "Windows 浏览器 + 运营商 B"),
        ("mac-ispA", "mac", "ispA", "macOS 浏览器 + 运营商 A"),
        ("mac-ispB", "mac", "ispB", "macOS 浏览器 + 运营商 B"),
        ("mac-ispC", "mac", "ispC", "macOS + 廉价宽带"),
        ("win-ispC", "win", "ispC", "Windows + 廉价宽带"),
        ("android-ispA", "android", "ispA", "Android App + 运营商 A"),
        ("android-ispB", "android", "ispB", "Android App + 运营商 B"),
        ("android-mobile", "android", "mobile", "Android App + 移动网络"),
        ("ios-mobile", "ios", "mobile", "iOS App + 移动网络"),
        ("ios-ispA", "ios", "ispA", "iOS App + 运营商 A"),
        ("ios-ispC", "ios", "ispC", "iOS App + 廉价宽带"),
        ("linux-pub", "linux", "pub", "Linux curl + 公共 DNS"),
        ("linux-corp", "linux", "corp", "Linux 内网 + 公司转发器"),
        ("win-corp", "win", "corp", "Windows 内网 + 公司转发器"),
        ("iot-corp", "iot", "corp", "IoT 设备 + 公司转发器"),
        ("ios-pub", "ios", "pub", "iOS App + 公共 DNS"),
        ("android-pub", "android", "pub", "Android App + 公共 DNS"),
        ("win-dc", "win", "dc", "Windows 内网 + Windows DNS 服务器"),
        ("linux-dc", "linux", "dc", "Linux 内网 + Windows DNS 服务器"),
    ]
    for key, epkey, reskey, note in combos:
        w.paths[key] = PathProfile(key, note, epkey, reskey, note)
    return w


# ---------------------------------------------------------------------------
# Scenario generation: 48 change operations across the lab
# ---------------------------------------------------------------------------


@dataclass
class Scenario:
    key: str
    title: str
    zone: str
    qname: str
    qtype: str
    ops: List["ChangeOp"]
    category: str = ""
    description: str = ""
    expected: str = ""
    baseline: str = ""     # original rdata at scenario start
    new_rdata: str = ""    # replacement rdata, for plan generation
    # A second, neighbouring name that keeps being queried during the incident.
    # It is what makes an NXDOMAIN for a common ancestor visible: those queries
    # populate (and then hit) the ancestor negative entry.
    bystander_qname: str = ""


def _all_zone_names(w: World):
    """(zone apex, leaf name, current A rdata) for every A record in the lab."""
    out = []
    for apex in sorted(w.zones):
        z = w.zones[apex]
        for owner in sorted(z.records):
            rrs = z.records[owner]
            if TYPE_A in rrs:
                out.append((apex, owner, sorted(rrs[TYPE_A])[0]))
    return out


def generate_scenarios(w: World) -> List[Scenario]:
    from .zone import ChangeOp

    names = _all_zone_names(w)
    scenarios: List[Scenario] = []

    def q(i):
        apex, owner, ip = names[(i * 11 + 5) % len(names)]
        return apex, owner, ip

    def new_ip(i, salt=0):
        return f"10.{(i + 37) % 200}.{(salt + 7) % 250 + 1}.{(i * 3 + 11) % 250}"

    # 1) 先删后加 — the incident prototype -----------------------------
    for i in range(8):
        apex, owner, ip = q(i)
        scenarios.append(Scenario(
            f"del-then-add-{i+1:02d}", f"先删后加：{owner}", apex, owner, "A",
            [ChangeOp(0, "del", apex, owner, "A", ip),
             ChangeOp(62, "add", apex, owner, "A", ip)],
            "先删后加（事故原型）",
            "00:00 删除，01:02 加回同一条记录。窗口内到达权威的查询得到 NXDOMAIN。",
            "所有在 62 秒窗口内缓存到 NXDOMAIN 的路径，至少卡满否定 TTL。",
            ip, ip))

    # 2) 先删后加并更换 IP --------------------------------------------
    for i in range(8, 14):
        apex, owner, ip = q(i)
        nip = new_ip(i)
        scenarios.append(Scenario(
            f"del-then-add-newip-{i-7:02d}", f"先删后加（换 IP）：{owner}", apex, owner, "A",
            [ChangeOp(0, "del", apex, owner, "A", ip),
             ChangeOp(45, "add", apex, owner, "A", nip)],
            "先删后加（换 IP）",
            "删除 45 秒后加回，但指向新 IP。",
            "NXDOMAIN 缓存时间与 IP 都变了，会出现失败与旧 IP 并存的局面。",
            ip, nip))

    # 3) 先加后删（安全方向，但记录回滚） -----------------------------
    for i in range(14, 20):
        apex, owner, ip = q(i)
        nip = new_ip(i, 3)
        scenarios.append(Scenario(
            f"add-then-del-{i-13:02d}", f"先加后删：{owner}", apex, owner, "A",
            [ChangeOp(0, "add", apex, owner, "A", nip),
             ChangeOp(90, "del", apex, owner, "A", nip),
             ChangeOp(91, "add", apex, owner, "A", ip)],
            "先加后删",
            "先添加新 IP（同时存在），90 秒后删除新 IP 并回滚到旧 IP。",
            "旧记录一直存在，理论上没有任何窗口会 NXDOMAIN。",
            ip, nip))

    # 4) 改指向（set 无窗口） -----------------------------------------
    for i in range(20, 26):
        apex, owner, ip = q(i)
        scenarios.append(Scenario(
            f"retarget-{i-19:02d}", f"直接改指向：{owner}", apex, owner, "A",
            [ChangeOp(0, "set", apex, owner, "A", new_ip(i))],
            "改指向",
            "直接把 A 记录改成新 IP，不存在删除窗口。",
            "不会 NXDOMAIN；旧 IP 在新旧缓存过期前仍然被使用。",
            ip, new_ip(i)))

    # 5) 降 TTL 改指向（安全计划） ------------------------------------
    for i in range(26, 32):
        apex, owner, ip = q(i)
        scenarios.append(Scenario(
            f"retarget-lower-ttl-{i-25:02d}", f"降 TTL 后改指向：{owner}", apex, owner, "A",
            [ChangeOp(0, "set_ttl", apex, owner, "A", value=30),
             ChangeOp(180, "set", apex, owner, "A", new_ip(i))],
            "改指向（安全计划）",
            "先降 TTL 到 30s，等 3 分钟让旧缓存过期，再改指向。",
            "改指向后最多 30 秒旧 IP 才会彻底消失；不会失败。",
            ip, new_ip(i)))

    # 6) 单独删除后恢复 -----------------------------------------------
    for i in range(32, 38):
        apex, owner, ip = q(i)
        scenarios.append(Scenario(
            f"delete-only-{i-31:02d}", f"删除后 1 小时恢复：{owner}", apex, owner, "A",
            [ChangeOp(0, "del", apex, owner, "A", ip),
             ChangeOp(3600, "add", apex, owner, "A", ip)],
            "删除后恢复",
            "记录删除一小时后重新加回。",
            "恢复流量后，各级否定缓存仍会继续返回 NXDOMAIN。",
            ip, ip))

    # 7) 区域否定 TTL 过大 --------------------------------------------
    for i in range(38, 41):
        apex, owner, ip = q(i)
        scenarios.append(Scenario(
            f"negttl-big-{i-37:02d}", f"否定 TTL 过大后先删后加：{owner}", apex, owner, "A",
            [ChangeOp(0, "set_negative_ttl", apex, value=86400),
             ChangeOp(15, "del", apex, owner, "A", ip),
             ChangeOp(75, "add", apex, owner, "A", ip)],
            "区域配置",
            "把区域 SOA MINIMUM 调成 24 小时，然后再走先删后加。",
            "NXDOMAIN 在部分缓存里会保留一整天。",
            ip, ip))

    # 8) 子域名推广波及 -----------------------------------------------
    # The ancestor `api.<zone>` is taken away together with its subtree, then
    # only one child is put back.  At the authority the ancestor is now an
    # empty non-terminal; standard resolvers answer the child normally, but
    # resolvers that turn "subtree absent" into a negative for the whole
    # subtree keep failing on the child.  Bystander traffic keeps querying the
    # ancestor, which is what plants the negative entry.
    for i in range(41, 44):
        apex, owner, ip = q(i)
        labels = owner.split(".", 2)
        child = owner
        parent = f"{labels[1]}.{labels[2]}"
        scenarios.append(Scenario(
            f"subtree-{i-40:02d}", f"子域名推广：{parent} 删除后只恢复 {child}",
            apex, child, "A",
            [ChangeOp(0, "del", apex, parent, "ANY"),
             ChangeOp(90, "add", apex, child, "A", ip)],
            "子域名推广",
            "父级名字（连同整棵子树）被删，90 秒后只把其中一个子域名加回来。"
            "权威对父级返回“无该类型但名字存在”，激进解析器会把它当成整棵子树不存在。",
            "带 aggressive_neg 的路径会在子域名已恢复后继续失败，直到祖先的否定条目过期。",
            ip, ip, parent))

    # 9) CNAME 切换 ---------------------------------------------------
    cnames = []
    for apex in sorted(w.zones):
        z = w.zones[apex]
        for owner in sorted(z.records):
            if TYPE_CNAME in z.records[owner]:
                cnames.append((apex, owner, z.records[owner][TYPE_CNAME][0]))
    for i in range(44, 48):
        if not cnames:
            break
        apex, owner, target = cnames[i % len(cnames)]
        scenarios.append(Scenario(
            f"cname-cut-{i-43:02d}", f"CNAME 切换：{owner}", apex, owner, "A",
            [ChangeOp(0, "del", apex, owner, "CNAME", target),
             ChangeOp(45, "add", apex, owner, "CNAME", target.replace("www.", "api."))],
            "CNAME",
            "删除 CNAME 再指向另一个目标。",
            "NXDOMAIN 出现在 CNAME 本身，且下游还要递归解析新目标。",
            target, target.replace("www.", "api.")))

    return scenarios
