# DNS 否定缓存变更模拟环境

一个零三方依赖的 Python 模拟环境，用于复现“先删后加”域名记录后，部分地区、运营商、系统和 App 长时间缓存 `NXDOMAIN` 的问题。

它不是只做 TTL 算术：每次缓存未命中都会构造 DNS 报文、序列化为真实 wire bytes、在总线上收发并解析，再经过 root/TLD/权威或转发链路返回。页面可选择 42 种变更操作，逐条路径对比预测与实际查询结果，并解剖任意时刻每一级缓存中的条目、TTL、作用域和过期时间。

## 快速开始

需要 Python 3.9+，无需安装依赖。

```bash
# 启动可视化页面
python3 -m dns_sim web --port 8765
# 打开 http://127.0.0.1:8765

# 列出 42 个变更剧本
python3 -m dns_sim list

# 跑一个经典 45 秒先删后加剧本，输出预测/实际恢复时刻
python3 -m dns_sim run chg-005-delete-add-45s

# 全量真跑 42 个剧本，并把预测与报文级实际结果逐查询对比
python3 -m dns_sim verify

# 计算安全变更提前量并真跑验证零 NXDOMAIN
python3 -m dns_sim safe-plan --verify

# 从示例失败记录反推缓存层
python3 -m dns_sim infer chg-005-delete-add-45s

# 对比等待、只清终端、只清递归、全链路有序清除
python3 -m dns_sim remediate chg-009-delete-add-180s

# 真实 UDP 环回报文自检
python3 -m dns_sim wire-udp

# 测试
python3 -m unittest discover -s tests -v
```

## 已建模的行为

### DNS 报文与权威区域

- RFC1035 风格 Header/Question/RR 编解码；
- 支持 `A`、`AAAA`、`CNAME`、`NS`、`SOA`；
- 支持 DNS 名称压缩指针解析；
- `NXDOMAIN` 响应的 authority 段携带 SOA；
- 否定缓存基准 TTL 按 RFC2308 计算：`min(SOA RR TTL, SOA MINIMUM)`；
- 区域可配置：
  - 普通记录 TTL；
  - SOA RR TTL；
  - SOA `MINIMUM`；
  - 显式 negative TTL 覆盖项。

### 多级解析拓扑

内置 20 条路径，包括：

- Chrome/Edge/Firefox/浏览器主机缓存；
- Windows、macOS、Linux systemd-resolved、iOS、Android 系统缓存画像；
- 普通 App、超级 App、IoT、JVM/服务端长缓存；
- 家用路由器/dnsmasq 转发器；
- 分支、总部、VPN 等企业转发器；
- 企业中心递归；
- 运营商 A/B/C/D 风格递归；
- 标准公共解析与 RFC 8767 stale 风格公共解析；
- “禁用否定缓存”的对照组。

递归解析器未命中时会真实经过：

```text
root → TLD referral/glue → authoritative NS → A/NXDOMAIN+SOA
```

转发器则按配置转发给下一级缓存节点。

### 每级缓存策略

见 `dns_sim/cache.py` 与 `dns_sim/topology.py`：

- 正向 TTL 的最小值/最大值 clamp；
- 否定 TTL 的最小值/最大值 clamp；
- 无 SOA 时的 fallback negative TTL；
- `NXDOMAIN` 仅缓存精确 QNAME，或推广到整个子树；
- 正向/否定条目过期后是否先返回 stale 旧结果；
- stale 保留时长与后台刷新延迟；
- 缓存命中时返回剩余 TTL；
- 下游再次按自己的 min/max 策略 clamp；
- 后台刷新事件进入确定性事件队列；
- 可按名称、层级、策略执行 flush。

这些厂商画像用于展示真实世界中常见的行为差异，数值是可配置的代表性画像，并不声称等于任一厂商所有版本的固定实现。

## 环境规模

`dns_sim/seed.py` 默认生成：

- 48 个权威区域；
- `.cn` / `.com` / `.net` / `.io` 下的不同 zone；
- 865 条记录；
- 536 个不同 FQDN；
- 每个 zone 含 `www`、`api`、`app`、`m`、`cdn`、`static`、`img`、`assets`、`docs`、网关和租户节点等。

`dns_sim/scenarios.py` 生成 42 种操作：

- 空窗 `0/5/15/30/45/60/90/120/180/300/600s` 的先删后加；
- 不同区域 SOA negative TTL 对照；
- 6 种“先加后删”重叠窗口；
- 优雅改指向与旧入口同时下线的硬切换；
- 提前 30/60/120 分钟调 TTL 的安全剧本；
- 子树推广与精确否定对照。

## 预测与实际对比

系统有两套实现：

1. **报文级实际模拟**：`simulator.py` + `nodes.py` + `net.py` + `wire.py`。每次跨节点查询都打包/解包 DNS wire bytes。
2. **分析预测器**：`predictor.py`，不使用报文层，以轻量状态机按相同策略规则推算每次查询。

`compare_predictions()` 对每个剧本、每条路径、每个查询时刻比较：

- `dns_ok`；
- `service_ok`；
- `target_state`；
- 汇总的首次失败时刻；
- 首次恢复时刻；
- 是否仍未恢复。

当前仓库中的结果：**42/42 剧本、约 40 万次路径查询/探测全部逐条一致**。测试套件也会强制这一不变量。

## 页面功能

启动 `python3 -m dns_sim web` 后：

### ① 变更推演

- 左侧选择任一变更剧本；
- 看操作序列、影响路径数、最晚恢复路径；
- SVG 时间线展示成功/失败查询点、连续失败区间、stale 标记、恢复线和变更竖线；
- 表格并列显示预测与实际开始/恢复时刻；
- 点击路径后拖动时间滑块，查看该时刻 App/OS/转发器/递归中的：
  - 正向或否定条目；
  - exact/subtree 作用域；
  - 权威 TTL 与 clamp 后 TTL；
  - 写入、过期、stale-until 时间；
  - 剩余 TTL；
  - 缓存的 A/SOA 内容；
- 可拉取该时刻的逐跳解析追踪。

### ② 失败记录反推

输入一批：

```json
[
  {"time": 735, "path_id": "p04_mobile_ios_superapp"},
  {"time": 1335, "path_id": "p04_mobile_ios_superapp"}
]
```

系统枚举各路径在权威 `NXDOMAIN` 窗口中可能写入的 SOA 否定条目，按各级 clamp 得到有效期，再与失败时间匹配，输出：

- 每条路径最晚仍持有否定条目的缓存级；
- 估算写入时间和过期时间；
- exact/subtree 影响范围；
- 置信度和理由；
- 跨路径的层级汇总。

没有 `path_id` 时会跨所有画像匹配。

### ③ 安全变更时机

默认建议：

1. 提前把 A TTL 调到 30s；
2. 把 zone SOA `MINIMUM`/negative TTL 调到 10s；
3. 等待  
   `max(各级旧 TTL clamp 后有效时长) + 最大查询间隔 + stale 后台刷新延迟 + 1s`；
4. 先加新 A，与旧 A 共存；
5. 再等一个低 TTL 收敛周期；
6. 删除旧 A；
7. 旧 IP 服务和连接池再保留一个短 TTL 周期。

页面/CLI 会动态生成安全剧本并真跑全部 20 条路径，验证目标域名查询中 `NXDOMAIN=0`、DNS failure=0，且预测器仍逐条一致。

### ④ 已发生问题补救

模拟五类动作：

- 不清除，只等待；
- 只清 App/OS；
- 只清递归；
- 清递归/转发器/路由器等共享层；
- 共享层 → OS → App 全量有序清除。

一个重要现象会被真实跑出来：如果只清终端，而运营商递归仍持有 `NXDOMAIN`，终端会立刻重新缓存否定结果；某些配置了较高 negative-min-TTL 的 App 还可能把这次重新学习到的短 remaining TTL 再次抬高，导致恢复时刻比“什么都不做”更晚。必须先清真正持有的共享阻塞点，或全链路有序清除。

页面还列出每一级可使用的清除方式，例如：

- Windows：`ipconfig /flushdns`；
- macOS：`dscacheutil -flushcache && killall -HUP mDNSResponder`；
- Linux：`resolvectl flush-caches`；
- 企业 DNS：`rndc flushname`、`dnscmd /clearcache`；
- 浏览器：内置 host cache 清理页或完全重启；
- App：重启、清缓存、MDM/配置中心刷新；
- 运营商/公共递归：QNAME flush API/工单，否则等待 TTL。

### ⑤ 批量真跑验证

页面可后台运行 `dns_sim verify`，轮询进度并展示每个剧本的对比查询数、不一致数、受影响路径、最晚恢复和 NXDOMAIN 数量。

### 环境/报文

展示区域规模和 SOA negative TTL 分布，并可启动临时 UDP 服务，通过真实 loopback UDP socket 发送 DNS wire bytes，验证成功 A 响应与 `NXDOMAIN+SOA`。

## HTTP API

主要接口：

```text
GET  /api/scenarios
GET  /api/scenarios/<id>/report
GET  /api/scenarios/<id>/state?path=<path_id>&at=<seconds>
GET  /api/scenarios/<id>/trace?path=<path_id>&at=<seconds>
GET  /api/paths
GET  /api/environment
GET  /api/safe-lead?target=www.apexdemo.cn
GET  /api/wire-check
GET  /api/verify
POST /api/verify/start
POST /api/infer
POST /api/safe-plan
POST /api/remediate
```

## 代码结构

```text
dns_sim/
  wire.py         DNS 报文编解码
  net.py          确定性 byte-faithful packet bus / context
  servers.py      Authority/root/TLD endpoint
  cache.py        CachePolicy/CacheEntry TTL 与状态
  nodes.py        App/OS/forwarder/recursor 缓存节点
  topology.py     20 条路径与厂商行为画像
  model.py        Zone/Record/ChangeOp/Scenario
  seed.py         48 zones / 500+ FQDN
  scenarios.py    42 个变更剧本
  simulator.py    事件驱动报文级真跑与汇总
  predictor.py    独立分析预测器与逐条对比
  inference.py    失败时间反推缓存层
  playbooks.py    安全提前量与补救模拟
  verification.py 全量验证和后台任务状态
  udplink.py      真实 UDP loopback 自检
  web.py          标准库 HTTP 服务
  web/            原生 JS/CSS/SVG 页面
tests/            报文、子树、全量一致性、安全和补救测试
```

## 设计说明与边界

- 主模拟总线是进程内确定性总线：每次交换仍调用 `Message.pack()` 和 `Message.unpack()`，因此 TTL/SOA/rcode 都必须能正确通过真实报文表示，但不引入 socket 调度噪声。
- `udplink.py` 提供真实 UDP socket 环回证明；如需把所有模拟跳都换成 UDP，可将 `WireBus.exchange()` 替换为 UDP 客户端，节点和报文逻辑无需改变。
- 时间以整数秒建模，查询间隔、phase、TTL、后台刷新延迟均可配置。
- 厂商 TTL 上下限来自常见公开行为和故障经验的代表性抽象，不应被视为特定操作系统/运营商版本的权威规格；所有数值都在 `topology.py` 中显式列出并可调整。
