# 面向公众的通用 SDK 设计方案

约束（已确认）：

1. 给不特定公众分发的通用 SDK，不是自用工具；
2. 可以接受自建一个极便宜的信令服务器（以及按需的 TURN）；
3. 场景包含手机流量（含 CGNAT）和公司网络（UDP 可能被封、只能走代理/443）。

## 1. 设计原则

- **直连优先，服务器只做三件便宜的事**：信令碰头（每会话几 KB）、STUN 反射（每会话几个 UDP 包）、身份/凭据签发。数据面默认点对点，TURN 中继只兜底。
- **没有"零服务器保证直连"的情形**：双方都是对称 NAT + 随机端口 + 无 IPv6/UPnP/公网入口时，数学上不可达。这类会话只能中继或明确失败，SDK 必须把选路结果（direct/relay/failed 及原因）回调给上层，不允许假成功。
- **凭据永不内置**：SDK 里不能写死 TURN 密码或信令共享密钥（会被提取滥用）。一切长期秘密只存在于运营者服务器，SDK 只拿短时凭据。
- **策略可调、安全默认**：预测激进程度、是否允许中继、中继流量上限、是否允许第三方 STUN（隐私模式）都由宿主 App 配置，默认值保守。
- **非目标**：匿名文件托管、多方群聊、绕过企业安全策略（公司网只走运营者 443 中继，不做代理绕过）。

## 2. 目标架构

```text
宿主 App（桌面/移动）
  │  C ABI（-dart/Go/Kotlin/Swift/C# 薄封装在其上）
  ▼
NativeP2P 核心库 (C++17)
  ├─ SessionEngine      配对/ICE 编排/预测调度/网络变化重启
  ├─ CandidateSources   LAN(UDP 发现) / IPv6 / UPnP·PCP / STUN 池 / TURN
  ├─ TraversalPolicy    分层漏斗选路、激进程度、relay 准入
  ├─ SecureChannel      现有 PSK + HKDF + AES-256-GCM（v1）
  │                     v2: X25519 临时密钥 + 身份签名（PFS）
  ├─ Transport          ① datagram 直通  ② 可靠有序 Stream（见 §6）
  └─ RelayTransport     可插拔：TURN(UDP) / WSS 中继(443) / 无
        │
        ├─── 直连数据面（UDP/TCP，选中路径不经服务器）
        ▼
运营者服务器（一台便宜 VPS 起步）
  ├─ SignalingGateway   WSS/TLS(443) + TCP/TLS，房间/角色/限流/短时 token
  ├─ CredentialIssuer   签发短时 TURN 凭据（coturn auth-secret 模式）
  ├─ coturn（可选）     STUN + UDP TURN；按带宽包月型 VPS 部署
  └─ Telemetry（opt-in）只收选路类型/NAT 分类/失败原因码，不收载荷与凭据
```

## 3. 穿透漏斗（按顺序并行尝试，任一成功即用）

| 级 | 手段 | 依赖 | 覆盖场景 |
|---|---|---|---|
| 0 | LAN：UDP 广播/定向发现 + host 候选（自有 NP2PL1 查询-响应协议，端口 47653） | 无 | 同一局域网、手机热点、办公室 |
| 1 | IPv6 全局地址 host 候选（无需 STUN） | 双栈 | 手机流量（国内运营商 IPv6 普遍）、家庭双栈宽带，直接绕开 CGNAT |
| 2 | UPnP IGD / NAT-PMP / PCP 路由器映射 | 家用路由器支持 | 家庭宽带；一端固定入口后，即使对端对称 NAT 也可达（对端主动建映射，固定端从入站学习 prflx 回包） |
| 3 | 公共 STUN 池 srflx + ICE 同时开洞 | 免费 STUN（Cloudflare/Google/自建轮换） | 绝大多数家庭宽带互连的主力路径 |
| 4 | 同 socket 多目的地采样 + 受限端口预测 | STUN 池（已有实现，`docs/punch-design.md`） | 端口顺序分配型 NAT；激进模式（生日喷射）仅限显式开启并限速 |
| 5 | ICE-TCP（被动/同时打开） | 需 fork 扩展（见 §7）；本 build 未做，以第 6 级覆盖同一场景 | UDP 被封但 TCP 出站允许的网络 |
| 6 | 中继兜底：TURN(UDP) → 443 TLS 信令通道中继 | 运营者服务器；引擎 `WssRelay` 模式即此通道（记录格式与直连相同，broker 只转发密文） | 双对称 NAT、公司代理网、UDP+TCP 直连都失败 |

落地细节：

- **IPv6-first**：Session 引擎默认不绑单一地址、双栈收集（IPv6 host 候选由 libjuice 排序），手动模式 CLI 仍默认 IPv4 绑定（`src/manual_pair.cpp` 的 `--bind 0.0.0.0`），需要 IPv6 时显式去绑或改用 Session。
- **STUN 池**：SDK 内置多家公共 STUN（Cloudflare `stun.cloudflare.com:3478`、Google `stun.l.google.com:19302`、运营者自建）+ 宿主可注入；启动时用 standalone 探测逻辑做健康/延迟评分，选最快的 ≤3 个配给 ICE，采样目的地取不同出口 IP 的端点（同一 anycast IP 换标签不增加证据，现有分类器已按此去重）。隐私模式下禁用第三方 STUN，只用运营者端点。
- **UPnP/PCP**：桌面/家庭场景在 gather 前并行尝试（超时 1–2s），拿到外网地址若落在 CGNAT 段（100.64/10、10/8、172.16/12、192.168/16）即弃。向路由器申请的本地 UDP 端口保持与 ICE socket 一致——这需要 libjuice fork 增加"外部候选注入"API（把 host 候选的地址改写为路由器外网地址），列为 fork 工作项。
- **手机注意事项**：CGNAT UDP 映射超时短、系统可能冻结后台、Wi-Fi↔蜂窝切换即地址失效。SDK 设计为：网络变化回调（Android ConnectivityManager / iOS NWPathMonitor / 桌面接口枚举）触发"以同一信令房间重新配对、换发 ICE 凭据与会话 nonce"（逻辑会话不换、宿主 App 无感重试），这等价于一次新子会话；保活间隔交给 libjuice consent 逻辑，后台保活需宿主声明前台服务/后台模式权限，SDK 只提供开关不越权。

## 4. 信令服务器（公众版）

现状：`src/signaling.cpp` 的 broker 是单线程 `select()`、`kClientLimit=48` 硬上限、16 房间、共享 token 字符串，只适合本机联调。公众版要求：

- **传输**：TLS 443 长度帧为主，客户端支持 HTTP CONNECT 代理（`SignalChannel` 的 `https_proxy`），可穿企业代理出网；WebSocket 帧传输未做（443 CONNECT+T TLS 与 WSS 的出网等价性已够用，App 浏览器环境才需要 WSS）。应用层语义不变（HELLO 房间/角色、READY/ERROR、不透明密文转发），broker 仍看不到应用内容。
- **实现（已落地）**：broker 已由 `select` 换成 `poll/WSAPoll` 就绪驱动泵（就绪集定向 pump + 200ms 超时扫描全量），上限放宽到 100000 客户端/4096 房间，复用其有界队列/限额设计（帧数、字节、写超时、部分帧 5s 死线）。先单机一台 VPS（信令流量每会话仅几十 KB，单机可扛数千并发会话），量大后再做多区域 + 共享房间注册表（Redis）；云厂商负载均衡/anycast 后房间一致性是主要难点，不要第一天就做全局联邦。
- **鉴权（已落地）**：短时 HMAC token（`make_signed_token`：`<expiry>.<hex HMAC(room|role|expiry)>`，broker 以 `--token-secret-env` 校验并核对房间/角色/过期），或旧共享 token 二选一；另有 per-IP HELLO 失败限流（60s 内 20 次后 RATE_LIMITED）。根密钥只在运营者服务器，SDK 不内置共享 token；同房间同角色的新 HELLO 会踢掉旧连接并新建房间代次（支撑 restart 与移动端重连）。
- **滥用防护**：IP 维度建连/HELLO 速率限制、每 IP/token 并发房间上限、帧限流、房间码熵 ≥128bit（防猜房蹭流量）、TURN 凭据按用户/IP 配额与有效期、日志最小化（不记 token/凭据/载荷）。

## 5. TURN 中继策略（控成本的关键）

- **绝不默认中继整条数据流**：中继准入顺序为 UDP TURN（凭据惰性签发，用到才申请）→ 失败且策略允许时 443 WSS 中继。
- **准入与计量**：SDK 在选路回调里报告 `path=relay` 与预估量级；策略支持"仅小数据/仅当会话预估流量 < 上限时自动中继，超限需宿主确认或直接失败"。运营者侧按 coturn auth-secret 的短时凭据（`username=expiry:user`、HMAC 签名密码）做配额，避免凭据被刷流量。
- **成本参考**：自建 coturn 在带宽包月型 VPS 上是固定成本（适合量大）；托管 TURN 按 GB 计费（Cloudflare 口径：首 1000GB/月与 SFU 共享免费，之后约 $0.05/GB；以官方价格页为准），适合起步零运维。上线前用 opt-in 遥测测出真实 relay 占比再定容量——手机+公司网占比会显著高于纯家庭宽带场景，IPv6/UPnP 的成败直接决定月账单。
- **大文件提醒**：走中继传大文件既慢又贵；SDK 的 Stream API 应允许宿主在中继路径上主动限速或拒绝。

## 6. 数据面：从 Ping/Echo 到传输库（已落地：Stream v1 + QUIC v2 + 文件传输）

SDK 数据面分三层，全部在 `Session` 之上按 app-stream 编号复用同一套 `stream_write/stream_close` 语义：

1. **Datagram API**：在现有 `SessionCipher` 通道 1 之上直通收发，宿主自理可靠性。
2. **可靠有序 Stream v1（legacy 回退）**：AEAD 明文内分片/ACK/重传/窗口+背压（`stream_queue_limit_bytes`）。Channel 1 明文上限已由 1000B 提升至 1400B。旧版对端或中继路径固定走此层。
3. **QUIC 数据面 v2（`p2p_quic`，ngtcp2 + OpenSSL 3.6.3 主线 QUIC TLS）**：ICE 连通且双方在 Channel 0 通告能力后自动协商 `quic-v1`：每端生成临时 Ed25519 证书、经已认证加密的信令通道交换 SPKI SHA-256 指纹，QUIC TLS 1.3 mTLS 双向钉扎该指纹（信任根仍是既有 PSK/X25519+SAS），数据面单层 AEAD 取代双层加密。BBR/CUBIC/Reno 可选（`SdkConfig.quic_cc_algo`）、PLPMTUD、连接/流级流控、每 app-stream 独立 uni 流无队头阻塞；`DataPlaneMode {Auto, LegacyV1, QuicV1}` 控制。诊断暴露 `data_plane/cwnd_bytes/bytes_in_flight` 与 QUIC 平滑 RTT。分包 demux 以 legacy `NPP1` 前缀区分平面，已有流按平面钉扎不迁移。失败（握手前）回退 legacy；已连接后失败转为会话错误。
4. **大文件传输（`p2p_transfer`，独立库不污染核心）**：流 0 控制协议（OFFER/RESUME_BITMAP/PROGRESS/DONE/CANCEL）+ 每 4 MiB 块一条数据流（块头含 tid/序号/长度/块 SHA-256）；OFFER 携带块哈希清单与 Merkle 根；接收端校验每块哈希后经专用写盘线程写入预分配的 `.np2p.part` 并持久化 `.np2p.state` 位图（32 MiB 有界写队列，满时反压网络线程，内存有界）；全部块落盘后全文件 SHA-256 校验并原子 rename。重建 Manager/Session 对同一 `save_dir` 再次 `send_file` 即跳过已验块续传（全块已落盘未收尾的情形直接完成）。发送前做中继守卫：relay 路径且超预算（`max_relay_bytes`/显式 `relay_limit_bytes`）时拒绝大文件（小程序兜底）。接口：C++ `TransferManager`（`include/p2p/transfer.hpp`）、C ABI（`include/nativep2p/transfer.h`，全平台）、`p2p_sdk_demo --send-file/--recv-dir`；原始流经嗅探转发宿主回调（流 0 为传输保留）。

吞吐实测（本机环回，非千兆链路验证）：64 MiB 文件稳态约 55 MB/s，含建连与发送端哈希全程约 19 MB/s。未测真实千兆/跨网，不宣称跑满千兆。

## 7. 对现有代码的具体改造点

| 项 | 现状 | 改造 |
|---|---|---|
| 会话编排 | `peer_main.cpp`/`manual_pair.cpp` 单体 main，逻辑与 CLI/终端输入耦合 | 抽 `SessionEngine` 库 + C ABI 门面，CLI 变薄壳；终端输入（手动码）降级为一种 rendezvous 实现 |
| broker | `select()`、上限 48 客户端/16 房间 | 并发模型升级 + token 鉴权 + 限流（§4），本机 `--plain` 仅环回的限制保留 |
| 候选策略 | `parse_candidate` 仅 UDP、拒绝 `tcptype`（`src/punch.cpp`） | 扩展接受 TCP 候选（active/passive/so），预测仍只对 UDP srflx（`predicted_candidate` 不变） |
| ICE-TCP | libjuice 仅 `JUICE_ICE_TCP_MODE_ACTIVE`，且只接受对端 passive/so；两端同用本库时无人 passive | fork 增加 passive 监听候选生成（本地监听端口进 SDP），或 SO 同时打开生成 |
| TURN/TLS | `juice_turn_server_t` 无协议/TLS 字段、上游即 UDP only | 一期用 WSS 中继（§5）替代；TURN over TLS 待 fork 评估后排期 |
| STUN 目的地 | 主模式只接受数字 IP（`juice_ext.c` 无 DNS） | 启动期解析池端点→数字集合后轮换采样；正常 ICE srflx 可用运营者域名 |
| 外部候选 | 无 | fork 增加 UPnP 映射地址注入 API（见 §3 第 2 级） |
| 诊断 | 手动模式有 `ice_diagnostics`，信令模式只有结果 JSON | 统一结构化事件：选路类型/地址族/NAT 分类/失败原因码，凭据脱敏，遥测 opt-in 上报 |
| 身份与密钥 | PSK 房间密钥、无 PFS | 一期宿主注入 PSK（或配对码派生）；二期 X25519 临时密钥 + 设备身份签名 + 短码确认（SAS），协议带版本协商 |

## 8. 分阶段路线（单人量级估算，随取舍浮动）

| 阶段 | 内容 | 状态 |
|---|---|---|
| 0 | 引擎抽库（`p2p_session`）+ C ABI v1（datagram）、双栈默认、STUN 池解析、统一诊断事件 | ✅ 已落地（STUN 池健康评分未做，轮换靠了解析顺序+多提供商） |
| 1 | 公众信令网关（poll 化 + 短时 token + 限流；WSS 以 TLS+CONNECT 替代）+ TURN 短时凭据签发（`fetch_turn_credentials` + issuer 参考实现） | ✅ 已落地（WSS 帧传输、多区域注册表未做） |
| 2 | LAN UDP 发现、IPv6 双栈收集、NAT-PMP/UPnP 映射（合成 host 候选，无需 fork）、网络变化以新建 Session 重配对；Android JNI/Java + iOS Swift 绑定 | ✅ 源码落地（Android TU/Java 本地验证；`.so` 全量构建需 OpenSSL-Android，iOS 需 Mac/Xcode，见 §12） |
| 3 | 公司网兜底：TLS 信令中继（443+CONNECT 代理，复用加密记录格式）；ICE-TCP passive/SO fork | 🔶 中继已落地；ICE-TCP fork 未做（上游无监听被动模式，属独立 fork 工程） |
| 4 | 可靠 Stream（分片/SACK/自适应重传，简单拥塞窗口）+ 协议 v2 身份（X25519+Ed25519+SAS）与 PFS | ✅ 已落地（完整拥塞控制/BBR 未做，窗口+ pacing 为简化模型） |
| 5 | QUIC 数据面 v2（ngtcp2 + OpenSSL 主线 QUIC TLS、PLPMTUD、BBR）+ 底层提速（cipher ctx 复用、MTU 放开、UDP 缓冲可配、Inbox 事件唤醒） | ✅ 已落地（见 §6；本机环回稳态约 55 MB/s，未做真实千兆/跨网验收） |
| 6 | 大文件协议 `p2p_transfer`（4 MiB 分块、SHA-256/Merkle、断点位图、异步写盘、中继守卫）+ C ABI + 演示 CLI | ✅ 已落地（Java/Swift 便利包装待补，可直调 C ABI；restart 后需宿主重新发起 `send_file` 触发 RESUME_BITMAP） |

持续项：真实 NAT 矩阵测试（家庭对称路由器、运营商 CGNAT 真机SIM、企业代理环境、IPv6-only）+ opt-in 成功率看板；对现有 11 项集成/7 项 STUN/9 项手动的回归保持全绿，新场景以脚本化 fixture 扩充。

## 9. 已确认决策

1. **桌面 + 移动（Android/iOS）同批发布**：核心库走 C ABI + 平台薄绑定，阶段 2 起同步建设移动端构建与权限/后台模型，不做桌面先行版；
2. **信令网关演进现有 C++ broker**：复用其协议语义与有界队列/限额设计，仅替换 `select` 泵为并发模型并增加 token 鉴权与限流，不另起独立进程实现；
3. **TURN 一期托管按量付费**：SDK 通过短时凭据回调对接托管 TURN（默认 Cloudflare 口径），自建 coturn 作为后续按遥测占比再定的自托管选项（`SelfHostedTurn`）；
4. **身份 v2 赶在公开测试版前**：X25519 临时密钥 + 设备身份签名在公测前完成（当前引擎以 `public-beta` 预置 fail-closed 拒绝，见 §10），公测版默认启用、宿主注入 PSK 仅作兼容回退。

## 10. SDK 配置与预置方案（已落地，`include/p2p/sdk_config.hpp`）

宿主通过 `SdkConfig` 或命名预置切换打洞/传输方案，CLI 对应 `p2p_peer --preset NAME`；显式 `--stun/--mode/--turn/--relay-only` 覆盖预置对应项，冲突一律报错退出（不静默降级）：

| 预置 | 信令 | STUN | 预测 | 中继 |
|---|---|---|---|---|
| `free-direct` | 网络 broker | 内置免费池（Cloudflare/Google/Nextcloud） | balanced | 托管 TURN（必须注入凭据回调） |
| `free-direct-norelay` | 网络 broker | 内置免费池 | balanced | 关 |
| `manual-noserver` | 手动码（需 `--manual`） | Cloudflare 单点 | 关（手动为 lite） | 关 |
| `lan-only` | LAN 发现 | 无 | 关 | 关（`p2p_sdk_demo`/Session 支持，`p2p_peer` 拒绝） |
| `privacy-own` | 网络 broker | 仅宿主自备端点（禁第三方） | balanced | 自建 TURN（宿主填端点+凭据） |
| `relay-required` | 网络 broker | 内置免费池 | 关 | 强制中继（等价 `--relay-only`） |
| `aggressive-punch` | 网络 broker | 内置免费池 | aggressive（需显式 ack） | 关 |
| `public-beta` | 网络 broker | 内置免费池 | balanced | 托管 TURN + X25519 身份（Session 支持，`p2p_peer` 拒绝） |

结构校验（`validate_sdk_config`）：预测预算范围、STUN 池去重/上限 16、隐私模式拒绝内置第三方端点、任何中继模式都要求凭据回调存在、QUIC 窗口范围与 CC 算法；能力校验（`ensure_sdk_engine_supported`）：目前仅 `ice_tcp` 未落地而被明确拒绝，其余（LAN 发现、UPnP/PCP、WSS 中继、可靠 Stream、X25519 身份、QUIC 数据面）均已由引擎支持。STUN 采样目的地由 `resolve_stun_pool` 解析为去重后的数字端点（解析失败容忍单个提供商，整池失败才报错）。

## 11. 免费方案测试矩阵（`scripts/test_free_schemes.py`）

默认离线确定性运行，`--external` 时附加外网探测（仅信息性，不因第三方可用性翻红）：

| 用例 | 内容 |
|---|---|
| `preset_unknown_rejected` | 未知预置名拒绝 |
| `managed_turn_needs_credentials` | 托管 TURN 无凭据回调拒绝 |
| `public_beta_x25519_fail_closed` | X25519 未落地前拒绝并指明特性 |
| `lan_only_fail_closed` | LAN-only 未落地前拒绝 |
| `manual_preset_needs_manual_flag` | `manual-noserver` 与信令路径混用拒绝 |
| `loopback_broker_direct_free_direct_norelay` | 本机 broker + 本地 STUN，特权直连 5 轮回声全过 |
| `external_stun_cloudflare` / `external_stun_google` / `external_stun_mozilla` | `--external` 时对公共 STUN 做独立 Binding 探测 |
| `issuer_*` / `sdk_fetch_turn_credentials` / `managed_turn_relay_only_pair` | `scripts/test_managed_turn.py`：签发向量、coturn 式 HMAC 凭据、SDK 拉取（不打印密码）、relay-only 真实中继对 |
| `identity_v2` / `netmap` / `session_engine`（C++ 套件） | X25519/Ed25519/SAS、CNC 映射包与伪网关往返、双引擎 PSK/X25519（25% 丢包可靠流）/LAN/C ABI |

## 12. 完成状态与仍需外部验证的边界

P0 生产化补强（已落地）：信令中继心跳帧（`relay_heartbeat_seconds`）与 broker 可配置空闲超时（`--idle-timeout-seconds`，默认 60s）配合，解决长连接 relay 被空闲踢线；`stream_write` 按在途未确认字节计的背压上限（`stream_queue_limit_bytes`，超限返回失败）；结构化错误码（`SessionError` + `on_error_code` 回调，C ABI 同步透传整数码）；`Session::diagnostics()` 与 C ABI JSON 快照（选路、计数器、ICE 诊断、RTT）；`Session::restart()` 同房间重配对（broker 对重复角色 HELLO 改为踢旧连接并新建房间代次，移动端断线重连受益）；GitHub Actions 新增 ASan/UBSan job；CI 不上传 artifacts（存储单独计费）；正式分发走 tag 直传 GitHub Release 附件（各 job 构建完直传、`publish-release` job 转正式发布），`v0.2.0-rc.1` 已实测 13 个附件（含五平台包与校验、双 ABI `.so`、iOS `.a`）。



已在仓库内实现并回归验证：SDK 配置/预置切换、`Session` 引擎（信令/LAN 两种 rendezvous、PSK 与 X25519 两种身份、预测调度、NAT-PMP/UPnP 映射候选、TURN 凭据注入、数据面信令中继兜底、Datagram + 可靠 Stream）、C ABI、poll 化 broker（短时 HMAC token、HELLO 限流）、托管 TURN 凭据拉取与签发参考服务（coturn auth-secret 与 Cloudflare 两分支）、Android Java/JNI 与 iOS Swift 绑定源码、`p2p_sdk_demo` 演示程序。

v0.3.0 追加：QUIC 数据面（ngtcp2 vendored + OpenSSL 3.6.3，25% 丢包用例在 QUIC 上通过；本机环回 64 MiB 稳态约 55 MB/s）与 `p2p_transfer` 大文件协议（整包/空文件/原始流转发/中断续传/C ABI 五组新用例，Windows、Linux Release 与 Linux ASan 均通过，Android arm64 `.so` 交叉编译并导出新符号）。

仍需真实环境验证（当前开发机不可达，非代码缺项）：

1. **Android `.so` 全量构建**：✅ 已在 WSL Ubuntu 24.04 + NDK r27(Linux) + OpenSSL-Android(3.6.3) 交叉编译 `arm64-v8a` 与 `x86_64` 两 ABI 并导出全部 JNI/C ABI 符号（构建中修复了 Android libc++ 下的 `std::min` 模板推导问题）；GitHub Actions 已新增 `android` job（双 ABI，在 job 内构建并校验导出符号；不上传 artifacts，存储单独计费），同构建在 CI 复现通过；未做真机/模拟器运行验证（模拟器运行时 job 正在补齐中）；
2. **iOS 编译**：✅ GitHub Actions `ios` job（macos-15）已用 `ios64-xcrun` OpenSSL + CMake iOS 工具链编译核心库（iphoneos arm64 并在 job 内校验）并通过 `swiftc -typecheck` 对 C ABI 头的 Swift 包装检查；✅ 模拟器运行时验证已补齐（同 job 内构建 iossimulator-arm64 核心库、以 `simctl spawn` 运行双 Session harness 并断言回声通过）；真机验证待设备；
3. **真实路由器 UPnP/NAT-PMP**：客户端逻辑由伪网关往返测试覆盖，真机型差异（SOAP 变体、端口占用）待现场验证；
4. **真实移动/公司网络矩阵**：CGNAT 丢包率、公司代理 CONNECT 行为、IPv6 覆盖率需现场数据，代码路径已通；
5. **Cloudflare 托管 TURN 实账**：签发分支未用真实账户验证（代码按官方 API 形状实现），上线前用小流量账户跑一次；
6. **ICE-TCP 被动模式**：需要 libjuice fork 增加监听 accepts，属于独立工程；当前公司网由 TLS 中继覆盖。
