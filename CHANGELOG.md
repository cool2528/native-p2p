# 更新记录

## 0.4.0（候选版，未发布）

- 可选的 `p2p_webrtc` 提供有序可靠 DataChannel，和 QUIC 共用仓库内的 libjuice 源码。支持实际 ICE socket 的 STUN 采样、链路统计和显式 TURN/UDP 中继。默认构建仍不拉取 WebRTC 依赖。
- 新增外部房间信令接口、配对确认和进程内身份句柄。原接口仍按会话创建独立身份。
- QUIC 支持指定传输名、取消准备、复用只读文件清单、检查源文件变化和暂停/继续。保留既有 C 接口，新增能力通过独立接口启用。
- 桌面集成参见 [WebRTC 和 QUIC 接入说明](docs/webrtc-integration.md)。试用构建与正式发布分开。

## 0.3.2 — 2026-12-12

第二轮深度审计修复补丁版（`v0.3.1` 已发布且不可变，本版纳入其后 `main` 的两个修复提交）：

- **NAT-PMP / UPnP**：补齐 RFC 6886 标准 12 字节 NAT-PMP 映射请求（含 3600s 租期）与 2 字节外网地址查询，拒绝零外部端口响应；修复 UPnP SSDP `LOCATION:` 偏移量少算 1 字节及 `<NewExternalIPAddress>` XML 标签名错误，兼容 IGDv1/IGDv2 与 `WANIPConnection:1/:2`/`WANPPPConnection:1`，规范化相对 `controlURL` 并使用非零租期。
- **TURN 凭据客户端**：`fetch_turn_credentials` 改用 RAII 清理 socket/SSL，强制 TLS 1.2+ 与 `X509_V_OK` 校验，防护 HTTP CRLF 注入与端口截断，修正 IPv6 `Host:` 方括号与严格 HTTP 状态行校验，返回前清理凭据响应缓冲。
- **Session / QUIC / Transfer**：修复 `WssRelay` 收包误调 `reader.done()` 必抛异常的问题；前置 `Inbox`/`probe_contexts` 声明消除异常展开 UAF；QUIC 协商未定前暂存早期流且 `QuicV1` 模式不再静默降级；移除 `SSL_CTX_set_ex_data` 错用 `SSL` 索引、远端单向流关闭全量补给 credit、仅接受 `NGTCP2_PKT_INITIAL` 建连、批量收包后统一 `pump()`；校验 `NACK` 索引防越界读与块长度匹配、`CANCEL` 及时清理接收表、断点续传校验循环响应 `stopping`。
- **Android / iOS 绑定**：修复 `diagnosticsJson` 长度变化导致的 Swift 切片越界与 JNI 空串问题；Android JNI 改用 `thread_local` 持久附着 JVM，消除逐包 Attach/Detach 开销。

## 0.3.1 — 2026-12-11

硬化修复补丁版（`v0.3.0` 已发布且不可变，本版纳入其后 `main` 的两个提交）：

- **QUIC 引擎**：修复 ALPN 线长与服务端选择回调、强制 TLS 1.3 且 SPKI 钉扎仅认叶子非零指纹、ACK 查找改 O(1)、流清理与 uni 流信用补给、轮询调度、`connected()` const 化。
- **Session/加密/信令**：背压 CAS 原子递减、控制流（流 0）豁免背压、WssRelay 禁用 QUIC、缓冲早期 QUIC Initial 包、broker 非阻塞 poll 与过期驱动唤醒、legacy 分片保守 1000B、`EVP_CIPHER_CTX_reset` 复用、连接/TLS 阶段协作式 `stop_flag`。
- **传输管理器**：发送线程回收防相同重发时 `std::terminate`；OFFER/续传/收尾落盘移到写盘线程，消除 `part_streams`/位图竞态与网络线程阻塞；大块写入切片防背压死锁；OFFER 预留防 OOM；Merkle 根前置校验；落盘/重命名错误干净处理。
- **C ABI/构建**：引擎与传输双向 detach 防 UAF；修正 `transfer.h` 文档；要求 OpenSSL 3.5+ 且为 `p2p_sdk_demo` 拷贝 DLL。
- **测试/CI**：新增传输 T4–T6 回归用例；iOS 模拟器 harness 链接 `p2p_transfer`/`p2p_quic`/ngtcp2。

## 0.3.0 — 2026-12-11

QUIC 数据面与大文件传输版本（在 `v0.2.1` 基础上演进；`v0.2.x` 已发布版本保持不变）：

- **Phase 1 底层提速**：`SessionCipher` 复用单个 `EVP_CIPHER_CTX`；Channel 1 明文上限 1000→1400B、`recv_cb` 上限 1200→2048B；ICE UDP 缓冲可配（`SessionConfig.udp_buffer_bytes`，默认 4 MiB，经 libjuice 在 64 KiB–64 MiB 钳制）；Inbox 条件变量唤醒替代固定轮询节奏。
- **Phase 2 QUIC 数据面（`p2p_quic`）**：vendored ngtcp2 v1.19.0（静态、lib-only）+ OpenSSL 3.6.3 主线 QUIC TLS 后端；ICE 连通后经 Channel 0 交换临时 Ed25519 证书 SPKI 指纹并双向钉扎（mTLS，保留既有 PSK/X25519+SAS 信任根），协商 `quic-v1`，旧端自动回退 Stream v1；BBR/CUBIC/Reno 可选、PLPMTUD、conn/stream 流控；诊断新增 `data_plane/cwnd_bytes/bytes_in_flight`（含原 `rtt_ema_ms` 的 QUIC 平滑 RTT）；25% 随机丢包用例在 QUIC 上通过。修复 pacing 调用约定（每批发包只更新一次 tx 时间），本机环回 64 MiB 文件稳态约 55 MB/s（含建连/哈希全程约 19 MB/s；真实千兆链路未测，不宣称 Gbps）。
- **Phase 3 大文件传输（`p2p_transfer`）**：控制流（流 0）OFFER/RESUME_BITMAP/PROGRESS/DONE/CANCEL + 每块独立数据流，默认 4 MiB 分块、每块 SHA-256 + Merkle 根、全文件 SHA-256 收尾校验；`.np2p.part` 预分配落盘 + `.np2p.state` 位图，中断后重建 Manager/Session 自动跳过已校验块（含“全部落盘未收尾”直接完成）；专用写盘线程 + 32 MiB 有界写队列（满时反压网络线程），元数据在网络线程仅做哈希校验；发送前中继路径守卫（超 `max_relay_bytes`/显式上限且未 `allow_relay_bulk` 时拒绝大文件）；C++ API（`TransferManager`）、C ABI（`include/nativep2p/transfer.h`，所有平台）、演示程序 `--send-file/--recv-dir`；新增 `transfer` 测试套件（整包/空文件/宿主原始流转发/中断续传/C ABI 热挂载）。
- **Session 接口**：新增 `sdk_config()` 访问器与可热插拔的流回调安装/停用（`set_stream_callbacks`/`disable_stream_callbacks`，回调分发加锁拷贝，支持运行中挂载 TransferManager）；管理器析构用共享守卫与 Session 回调竞态隔离。
- **CI**：sanitizers 与 android-runtime 的 host 构建改由源码构建 OpenSSL 3.6.3（ apt 的 3.0 无 QUIC，主线后端配置会失败）；Android arm64 `.so` 本地交叉编译验证通过并导出新 C ABI 符号。
- **已知边界**：Java/Swift 便利包装未加传输方法（可直调 C ABI）；`Session::restart()` 后存量传输靠新会话的 RESUME_BITMAP 续传（发送端需重新 `send_file`）；真实千兆/跨网吞吐、真机移动端与真实路由器仍待外部验证。

## 0.2.1 — 2026-12-11

审计修复补丁版（`v0.2.0` 已发布且不可变，本版在其基础上修复）：

- **安全**：修复 PSK 模式下 `Session::restart()` 因 PSK 配置副本被单次 `run()` 清零而静默降级为全零密钥会话的严重缺陷；PSK 现仅在会话对象销毁时清零，并新增“重启后对全新对端”的回归用例。
- **正确性**：restart 后背压计数按待发队列重算且 ACK 扣减防下溢；LAN 发现补齐 `SO_BROADCAST`；broker 关闭时保留已排队帧再发错误帧（消除 `PEER_LEFT` 抢跑认证 hello 的竞态）；`WssRelay` 不再误要求 TURN 凭据。
- **稳定性/扩展**：信令客户端 `wait_socket` 与 broker 统一改用 poll（移除 POSIX `FD_SETSIZE` 上限）；broker 全局队列上限可配置（`--global-queue-frames/--global-queue-bytes`）、HELLO 失败限流表有界淘汰；握手/连接等待响应 `stop()`，停止时不再误报错误。
- **配额落地**：引擎按实际流量执行 `max_relay_bytes` 并在诊断中暴露 `relay_bytes_transmitted`，超限以协议错误终止中继会话。
- **绑定**：Android 透传 CA 文件/服务器名/HTTPS 代理与结构化错误码（旧 Listener 回退兼容）；Swift 配置补齐 CA/服务器名/代理，`init/start/restart` 改为 `throws`（源码不兼容变更，调用方需加 `try`）；C ABI 诊断 JSON 转义覆盖控制字符（C ABI `np2p_config_t` 新增尾部回调字段，预编译消费方需重新编译）。
- **测试**：新增单方 restart 对全新对端、relay 配额、LAN 广播（同机不支持广播投递的平台按 SKIP 记录）回归用例；Android/iOS 模拟器运行时验证进入 CI。

## 0.2.0 — 2026-12-11

首个正式发布版本（含此前 `v0.2.0-rc.1` 的全部构建与验证，Win/macOS/Linux/Android/iOS 多平台 CI 全绿），主要内容：

- SDK 化第一步：新增 `p2p_sdk` 配置层（`SdkConfig` 与 8 个命名预置，经 `p2p_peer --preset` 切换），内置 Cloudflare/Google/Nextcloud 免费 STUN 池（原 Mozilla 端点已无 DNS 记录，2026 年实测替换）、托管 TURN 凭据回调校验与 fail-closed 能力门；新增 `scripts/test_free_schemes.py` 免费方案测试矩阵与 `sdk_config` 单元套件。
- SDK 引擎与移动绑定：新增 `p2p_session` 引擎（信令/LAN rendezvous、预测调度、NAT-PMP/UPnP 映射、TURN 凭据注入、信令中继兜底、Datagram+可靠 Stream）、协议 v2 身份（X25519+Ed25519+SAS）、C ABI 门面与 `p2p_sdk_demo`；broker 升级 poll 并发泵、短时 HMAC token 与 HELLO 限流，客户端支持 HTTPS CONNECT 代理；新增托管 TURN 凭据拉取与签发参考服务（coturn/Cloudflare）、Android(JNI/Java) 与 iOS(Swift) 绑定源码。详见 `docs/public-sdk-design.md` §12 的完成状态与外部验证边界。
- P0 生产化：relay 心跳帧 + broker 空闲超时可配置、Stream 背压上限、结构化错误码（`SessionError`）与诊断快照（`Session::diagnostics` / C ABI JSON）、`Session::restart` 同房间重配对（broker 重复角色绑定改为踢旧连接）、CI 新增 ASan/UBSan job 与 tag 直传 GitHub Release 附件发布（不使用 Actions artifacts）；新增根目录 MIT LICENSE 与 SECURITY.md。
- 新增 `--version` 版本辨识，默认手动配对自动等待回应导入，不再要求 `go`；显式 `--wait-go` 保留旧流程。
- 增加 per-agent PAC 等待配置和无凭据 ICE 检查计数，默认手动模式使用 IPv4；增加超过 60 秒复制等待回归。
- 新增 `--manual` 手动配对：保持同一个 ICE socket，通过私下交换 OFFER/ANSWER 码直接配对，无需信令服务。
- 配对码与会话绑定，增加有界终端输入、加密往返、UDP 收尾重试及无信令回归验证。
- 新增 `p2p_peer --stun-test` 独立检测，无需角色、房间、密钥或信令，默认测试 Cloudflare 免费 STUN。
- 新增七项独立 STUN 回归，覆盖正确映射、无响应、错误事务、错误源、畸形响应、DNS 错误及 peer 参数误用。
- 新增 GitHub Actions 五平台原生构建：Windows x64、macOS ARM64/x64、Linux x64/ARM64。
- 固定并核对 OpenSSL 源码提交，使用静态 TLS 依赖生成便携测试包。
- 自动执行 CTest、11 项本机集成、归档校验及解包后的运行测试。
- 补充 macOS socket 与系统随机数适配，以及跨系统双机联调文档。

## 0.1.0 — 2026-12-08

首个 Git 管理版本。

- 自主实现 TLS 房间信令、双端角色配对和有界资源管理。
- 提供同 ICE UDP socket 的 STUN 采样、有限端口预测与 epoch 取消。
- 提供 PSK 会话认证、方向和通道分离的 AEAD 消息封装及重放检查。
- 在候选对创建层实现 relay-only 策略。
- 随附 CMake、Windows 构建脚本、本机集成测试和源码打包工具。
- 固定 libjuice 源码版本，保留依赖许可、原作者声明和项目维护的扩展。
