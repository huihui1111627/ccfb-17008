"""Representative cache profiles and resolution-path combinations."""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional

from .cache import CachePolicy, PurgeInfo
from .nodes import CacheNode

P = CachePolicy

PURGE_BROWSER = PurgeInfo(
    True,
    "user-action",
    ["浏览器内置 DNS 缓存页", "完全退出并重启浏览器", "清除浏览数据/主机缓存"],
    propagation_s=5,
    note="只能影响该浏览器自己的应用内缓存，不影响操作系统和运营商递归。",
)
PURGE_MOBILE_APP = PurgeInfo(
    True,
    "user-action",
    ["杀掉并重启 App", "清除 App 缓存", "MDM/配置中心下发刷新", "切换网络或飞行模式"],
    propagation_s=15,
    note="自研 App 可能另有失败缓存/连接池；远程清除取决于 App 是否提供配置接口。",
)
PURGE_WINDOWS = PurgeInfo(
    True, "local-api", ["ipconfig /flushdns", "Restart-Service Dnscache"], propagation_s=2,
    note="只清 Windows DNS Client；上游递归仍持有的否定应答会让本机再次被否定。",
)
PURGE_MACOS = PurgeInfo(
    True,
    "local-api",
    ["sudo dscacheutil -flushcache", "sudo killall -HUP mDNSResponder"],
    propagation_s=2,
)
PURGE_LINUX = PurgeInfo(
    True, "local-api", ["resolvectl flush-caches", "systemctl restart systemd-resolved", "nscd -i hosts"],
    propagation_s=2,
)
PURGE_IOS = PurgeInfo(
    True, "user-action", ["开关飞行模式", "重启设备", "MDM 下发网络配置"], propagation_s=10,
    note="iOS 没有对普通应用开放的通用 DNS 缓存清除命令。",
)
PURGE_ANDROID = PurgeInfo(
    True, "local-api", ["ndc resolver flushnet", "切换网络", "重启系统解析服务/设备"], propagation_s=5,
)
PURGE_ROUTER = PurgeInfo(
    True, "operator-api", ["路由器管理页清除 DNS 缓存", "重启 dnsmasq/路由器"], propagation_s=20,
    note="家庭路由器通常需要用户或远程网管平台操作。",
)
PURGE_CORP = PurgeInfo(
    True,
    "operator-api",
    ["rndc flushname <name>", "dnscmd /clearcache <name>", "重启解析服务", "自动化配置平台下发"],
    propagation_s=10,
    remote=True,
    note="企业可通过运维平台主动清除分支转发器和中心递归。",
)
PURGE_ISP = PurgeInfo(
    True,
    "operator-api",
    ["运营商 DNS 运维平台按 QNAME flush", "部分公共解析提供缓存刷新工单/API"],
    propagation_s=60,
    remote=True,
    note="普通网站运维者通常不能直接清运营商缓存，只能等待 TTL 或推动运营商处理。",
)
PURGE_WAIT = PurgeInfo(False, "wait-only", ["等待否定 TTL 到期", "切换到其他解析器/网络"], propagation_s=0)


POLICIES: Dict[str, CachePolicy] = {
    "browser60": P(
        "browser60", "浏览器主机缓存（短）", "app", 0, 120, 0, 60,
        purge=PURGE_BROWSER,
        behavior_note="类似 Chromium 系内存 host cache，重启后通常失效。",
    ),
    "browser300": P(
        "browser300", "浏览器主机缓存（标准）", "app", 0, 600, 0, 180,
        purge=PURGE_BROWSER,
    ),
    "app_short": P(
        "app_short", "普通移动 App 网络库缓存", "app", 0, 600, 0, 180,
        purge=PURGE_MOBILE_APP,
    ),
    "app_long": P(
        "app_long", "超级 App 自研域名/失败缓存", "app", 300, 7200, 1800, 7200,
        purge=PURGE_MOBILE_APP,
        behavior_note="除系统解析外，App 自己可能缓存失败结果、连接和 HTTPDNS 兜底状态。",
    ),
    "app_xlong": P(
        "app_xlong", "长生命周期客户端缓存", "app", 600, 21600, 3600, 14400,
        purge=PURGE_MOBILE_APP,
        behavior_note="常驻进程/长连接场景可能把否定或不可用状态保留更久。",
    ),
    "os_windows": P(
        "os_windows", "Windows DNS Client 画像", "os", 0, 86400, 0, 900,
        purge=PURGE_WINDOWS,
    ),
    "os_macos": P(
        "os_macos", "macOS mDNSResponder 画像", "os", 0, 86400, 0, 600,
        purge=PURGE_MACOS,
    ),
    "os_linux": P(
        "os_linux", "systemd-resolved/nscd 画像", "os", 0, 86400, 0, 1800,
        purge=PURGE_LINUX,
    ),
    "os_ios": P(
        "os_ios", "iOS 系统解析缓存画像", "os", 0, 86400, 0, 900,
        purge=PURGE_IOS,
    ),
    "os_android": P(
        "os_android", "Android 系统解析缓存画像", "os", 0, 86400, 0, 900,
        purge=PURGE_ANDROID,
    ),
    "router_fwd": P(
        "router_fwd", "家用路由器/dnsmasq 转发缓存", "router", 0, 7200, 0, 1800,
        purge=PURGE_ROUTER,
    ),
    "router_long": P(
        "router_long", "长缓存路由器/网关", "router", 300, 86400, 300, 3600,
        purge=PURGE_ROUTER,
    ),
    "corp_branch_fwd": P(
        "corp_branch_fwd", "分支办公室转发器", "forwarder", 0, 86400, 0, 3600,
        purge=PURGE_CORP,
    ),
    "corp_hq_fwd": P(
        "corp_hq_fwd", "总部转发器", "forwarder", 0, 86400, 60, 7200,
        purge=PURGE_CORP,
    ),
    "corp_vpn_fwd": P(
        "corp_vpn_fwd", "VPN 内网转发器", "forwarder", 0, 86400, 0, 3600,
        purge=PURGE_CORP,
    ),
    "corp_rec": P(
        "corp_rec", "企业中心递归解析器", "recursor", 60, 86400, 60, 7200,
        purge=PURGE_CORP,
        behavior_note="集中出口可能被大量员工共享，一次否定应答会影响整个办公网。",
    ),
    "isp_a": P(
        "isp_a", "运营商 A 递归（常规画像）", "recursor", 0, 86400, 0, 600,
        purge=PURGE_ISP,
    ),
    "isp_b_long": P(
        "isp_b_long", "运营商 B 递归（长否定/子树画像）", "recursor", 30, 86400, 300, 3600,
        negative_subtree=True, purge=PURGE_ISP,
        behavior_note="观测画像：会抬高否定 TTL，并把删除名称的否定状态用于其下级名称。",
    ),
    "isp_c_stale": P(
        "isp_c_stale", "运营商 C 递归（过期先返回旧值）", "recursor", 0, 86400, 0, 900,
        serve_stale_positive=True, stale_ttl=1800,
        background_refresh_delay=30, purge=PURGE_ISP,
        behavior_note="正向记录过期后先返回旧地址，30 秒后后台刷新；否定应答不使用 stale。",
    ),
    "isp_d_subtree": P(
        "isp_d_subtree", "运营商 D 递归（长子树否定）", "recursor", 60, 86400, 600, 7200,
        negative_subtree=True, purge=PURGE_ISP,
    ),
    "public_standard": P(
        "public_standard", "公共解析（标准 TTL 画像）", "recursor", 0, 86400, 0, 3600,
        purge=PURGE_ISP,
        behavior_note="代表尊重权威 TTL/SOA negative TTL、提供缓存刷新入口的公共解析服务。",
    ),
    "public_stale": P(
        "public_stale", "公共解析（RFC 8767 stale 画像）", "recursor", 0, 86400, 0, 3600,
        serve_stale_positive=True, stale_ttl=3600,
        background_refresh_delay=5, purge=PURGE_ISP,
    ),
    "stale_edge": P(
        "stale_edge", "支持 stale 的边缘缓存", "app", 0, 600, 0, 300,
        serve_stale_positive=True, serve_stale_negative=True,
        stale_ttl=900, background_refresh_delay=10, purge=PURGE_BROWSER,
    ),
    "no_negative": P(
        "no_negative", "禁用否定缓存的解析器", "recursor", 0, 86400, 0, 0,
        purge=PURGE_ISP,
    ),
}


@dataclass
class PathSpec:
    id: str
    label: str
    region: str
    network: str
    device: str
    app: str
    interval: int
    phase: int
    layers: List[str]
    iterative_last: bool = True
    tags: List[str] = field(default_factory=list)

    def query_times(self, start: int, end: int) -> List[int]:
        # Times are phase + k*interval; k may be negative during warm-up.
        k0 = (start - self.phase + self.interval - 1) // self.interval
        t = self.phase + k0 * self.interval
        out = []
        while t <= end:
            if t >= start:
                out.append(t)
            t += self.interval
        return out


PATH_SPECS: List[PathSpec] = [
    PathSpec("p01_telecom_win_chrome", "电信风格 · Windows · Chrome", "上海", "电信风格宽带", "Windows 11", "Chrome", 60, 10,
             ["browser60", "os_windows", "isp_a"], tags=["browser", "isp"]),
    PathSpec("p02_unicom_win_edge_long", "联通风格 · Windows · Edge · 长否定", "北京", "联通风格宽带", "Windows 11", "Edge", 120, 25,
             ["browser300", "os_windows", "isp_b_long"], tags=["subtree", "long-neg"]),
    PathSpec("p03_mobile_android_app", "移动风格 · Android · 普通 App", "深圳", "移动风格 5G", "Android", "自营 App", 30, 5,
             ["app_short", "os_android", "isp_a"], tags=["mobile"]),
    PathSpec("p04_mobile_ios_superapp", "移动风格 · iOS · 超级 App 长缓存", "成都", "移动风格 5G", "iPhone", "超级 App", 300, 15,
             ["app_long", "os_ios", "isp_b_long"], tags=["mobile", "latest", "long-neg"]),
    PathSpec("p05_home_router_telecom", "家庭路由器转发 · 电信风格", "杭州", "电信风格 FTTR", "Windows", "Firefox", 60, 35,
             ["browser60", "os_windows", "router_fwd", "isp_a"], tags=["router"]),
    PathSpec("p06_corp_windows", "企业办公网 · Windows · 中心递归", "北京", "企业专线", "Windows", "Chrome", 60, 50,
             ["browser60", "os_windows", "corp_branch_fwd", "corp_rec"], tags=["corporate"]),
    PathSpec("p07_corp_nested_forward", "集团分支 · 两级转发器", "上海", "集团 MPLS", "Windows", "Edge", 120, 40,
             ["browser300", "os_windows", "corp_branch_fwd", "corp_hq_fwd", "corp_rec"], tags=["corporate", "nested"]),
    PathSpec("p08_corp_vpn_macos", "远程 VPN · macOS", "深圳", "VPN/居家宽带", "macOS", "Safari", 180, 40,
             ["browser300", "os_macos", "corp_vpn_fwd", "corp_rec"], tags=["corporate", "vpn"]),
    PathSpec("p09_public_standard_win", "公共解析标准画像 · Windows", "广州", "普通宽带", "Windows", "Chrome", 60, 55,
             ["browser60", "os_windows", "public_standard"], tags=["public-dns"]),
    PathSpec("p10_public_stale_android", "公共解析 stale 画像 · Android", "武汉", "联通风格 5G", "Android", "Chrome", 60, 2,
             ["browser60", "os_android", "public_stale"], tags=["public-dns", "stale"]),
    PathSpec("p11_ios_safari_isp_a", "iOS Safari · 运营商 A", "南京", "电信风格 5G", "iPhone", "Safari", 120, 18,
             ["browser300", "os_ios", "isp_a"], tags=["mobile", "ios"]),
    PathSpec("p12_android_chrome_isp_c_stale", "Android Chrome · stale 运营商 C", "重庆", "联通风格宽带", "Android", "Chrome", 90, 12,
             ["browser60", "os_android", "isp_c_stale"], tags=["stale"]),
    PathSpec("p13_linux_systemd_corp", "Linux 工作站 · systemd-resolved", "苏州", "企业专线", "Ubuntu", "curl/浏览器", 120, 70,
             ["browser60", "os_linux", "corp_rec"], tags=["linux", "corporate"]),
    PathSpec("p14_iot_device_long", "IoT 设备 · 长系统缓存", "宁波", "物联网专网", "嵌入式 Linux", "设备固件", 300, 80,
             ["app_xlong", "os_linux", "isp_a"], tags=["iot", "latest"]),
    PathSpec("p15_jvm_server_side", "机房 Java 服务 · JVM 网络地址缓存", "上海", "云 VPC", "Linux", "Java 服务", 300, 95,
             ["app_long", "os_linux", "corp_rec"], tags=["server"]),
    PathSpec("p16_xlong_client_isp_d", "超长驻留客户端 · 运营商 D 子树否定", "西安", "移动风格宽带", "Windows 托盘程序", "桌面客户端", 240, 30,
             ["app_xlong", "os_windows", "isp_d_subtree"], tags=["latest", "subtree", "long-neg"]),
    PathSpec("p17_stale_all_levels", "边缘 stale + 运营商 stale", "青岛", "电信风格宽带", "Windows", "特殊客户端", 60, 22,
             ["stale_edge", "os_windows", "isp_c_stale"], tags=["stale"]),
    PathSpec("p18_no_negative_resolver", "禁用否定缓存解析器", "成都", "公共/企业实验解析", "Linux", "监控探针", 60, 0,
             ["app_short", "os_linux", "no_negative"], tags=["control"]),
    PathSpec("p19_macos_safari_public", "macOS Safari · 公共解析", "杭州", "校园网", "macOS", "Safari", 150, 33,
             ["browser300", "os_macos", "public_standard"], tags=["public-dns"]),
    PathSpec("p20_router_long_isp_d", "长缓存网关 + 运营商 D", "郑州", "园区网", "Windows", "业务客户端", 180, 61,
             ["browser300", "os_windows", "router_long", "isp_d_subtree"], tags=["router", "subtree", "long-neg"]),
]


@dataclass
class ResolutionPath:
    spec: PathSpec
    nodes: List[CacheNode]

    @property
    def id(self) -> str:
        return self.spec.id

    def node_by_layer(self, layer: str) -> Optional[CacheNode]:
        for n in self.nodes:
            if n.layer == layer:
                return n
        return None


def build_path(spec: PathSpec, root_endpoint: Any = None) -> ResolutionPath:
    nodes: List[CacheNode] = []
    counts: Dict[str, int] = {}
    for index, policy_id in enumerate(spec.layers):
        policy = POLICIES[policy_id]
        counts[policy.layer] = counts.get(policy.layer, 0) + 1
        node_id = f"{spec.id}:{index}:{policy.layer}"
        is_last = index == len(spec.layers) - 1
        node = CacheNode(
            node_id=node_id,
            policy=policy,
            iterative=bool(is_last and spec.iterative_last and policy.layer == "recursor"),
            root=root_endpoint if is_last else None,
        )
        nodes.append(node)

    for i, node in enumerate(nodes):
        if i + 1 < len(nodes):
            node.upstream = nodes[i + 1]
    return ResolutionPath(spec=spec, nodes=nodes)


def build_all_paths(root_endpoint: Any = None) -> Dict[str, ResolutionPath]:
    return {spec.id: build_path(spec, root_endpoint) for spec in PATH_SPECS}


def policy_catalog() -> List[Dict[str, Any]]:
    return [p.to_dict() for p in POLICIES.values()]


def path_catalog() -> List[Dict[str, Any]]:
    out = []
    for spec in PATH_SPECS:
        out.append(
            {
                "id": spec.id,
                "label": spec.label,
                "region": spec.region,
                "network": spec.network,
                "device": spec.device,
                "app": spec.app,
                "interval": spec.interval,
                "phase": spec.phase,
                "tags": spec.tags,
                "layers": [POLICIES[x].label for x in spec.layers],
                "policy_ids": spec.layers,
            }
        )
    return out
