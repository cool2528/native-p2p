# NativeP2P 架构

NativeP2P 将房间协调、端点认证、ICE、映射预测和消息交换分层。项目自主实现会话协议、策略调度、同 socket 扩展与工具，libjuice 提供 ICE/STUN/TURN 基础实现，OpenSSL 提供 TLS 和密码算法。

## 模块和入口

| 模块 | 文件 | 职责 |
| --- | --- | --- |
| 会话入口 | [peer_main.cpp](../src/peer_main.cpp) | 配置、状态推进、候选交换、预测调度和示例收尾 |
| SDK 会话引擎 | [session.hpp](../include/p2p/session.hpp)、[session.cpp](../src/session.cpp) | 可嵌入的双端会话：Broker/LAN rendezvous、双版本认证、预测调度、Datagram 与可靠 Stream、诊断与重启；C ABI 见 [nativep2p.h](../include/nativep2p/nativep2p.h) |
| 网络映射 | [netmap.hpp](../include/p2p/netmap.hpp)、[netmap.cpp](../src/netmap.cpp) | NAT-PMP / UPnP IGD 路由器端口映射与网关发现 |
| 移动绑定 | [platform/](../platform/README.md) | Android JNI+Java、iOS Swift 包装（与桌面共用同一 C ABI 核心） |
| 房间信令 | [signaling.hpp](../include/p2p/signaling.hpp)、[signaling.cpp](../src/signaling.cpp) | TLS 连接、长度帧、双人房间和资源限额 |
| 穿透策略 | [punch.hpp](../include/p2p/punch.hpp)、[punch.cpp](../src/punch.cpp) | 映射分类、端口预测、epoch 和候选语法 |
| 消息保护 | [crypto.hpp](../include/p2p/crypto.hpp)、[crypto.cpp](../src/crypto.cpp) | 房间认证、密钥派生、AEAD 与重放检查 |
| SDK 配置 | [sdk_config.hpp](../include/p2p/sdk_config.hpp)、[sdk_config.cpp](../src/sdk_config.cpp) | 穿透漏斗、命名预置、STUN 池解析与凭据/能力校验（见 [公众 SDK 设计](public-sdk-design.md)） |
| 二进制读写 | [wire.hpp](../include/p2p/wire.hpp) | 有界整数和文本编码、截断与尾随字节检查 |
| ICE 扩展 | [juice_ext.h](../third_party/libjuice/include/juice/juice_ext.h)、[juice_ext.c](../src/juice_ext.c) | 同 socket 观察、初始化 relay-only 策略 |
| 服务入口 | [signal_main.cpp](../src/signal_main.cpp)、[ice_server_main.cpp](../src/ice_server_main.cpp) | 信令与 STUN/TURN 命令行程序 |

CMake 项目为 `native_p2p 0.4.2`。应用静态模块为 `p2p_strategy`、`p2p_crypto`、`p2p_signaling`、`p2p_sdk`、`p2p_netmap`、`p2p_session`、`p2p_capi`、`p2p_manual` 和可选的 `p2p_webrtc`，ICE 链接目标为 `LibJuice::LibJuice`。命令行目标保持 `p2p_peer`、`p2p_signal`、`p2p_ice_server`、`p2p_sdk_demo`、`p2p_tests`、`p2p_prediction_fixture`；Android 构建额外产出 `libnativep2p.so`（`nativep2p` 共享库目标）。

## 会话流程

1. `SignalChannel` 建立 TCP/TLS，发送包含房间、角色和 broker token 的 `P2PS` HELLO，等待 READY。
2. 双方生成各自 32 字节随机 nonce，交换 `NPH1` 认证 hello，验证房间 PSK 和预期角色（协议 v2 时改为 `NPX1`：Ed25519 身份签名 + X25519 临时密钥，见下方）。
3. `SessionCipher` 根据 PSK、双方 nonce 和房间派生方向及通道独立的消息密钥。
4. 创建 ICE agent，先设置 relay-only 策略，再发送本地 description，启动 gathering。
5. 通过加密信令交换 description、候选、映射观察和 gathering 结束标记。
6. `full` 模式在完整映射证据上生成有限预测候选，按时间间隔提交；普通 ICE 检查负责鉴权、提名和通路选择。
7. CLI 示例在可写 ICE 通路上交换加密 Ping/Echo 并通过 F/A 确认退出；SDK `Session` 则在同一通道 1 封包内提供 Datagram 直通与可靠有序 Stream（分片、ACK/SACK、背压），并可在 ICE 失败时按配置经信令通道中继兜底。

broker 终止 TLS，可读取房间、角色、broker token 和帧长度；认证后的应用信令由端点加密，broker 将其作为不透明 payload 转发。房间认证 hello 本身携带角色、随机 nonce 与认证标签；PSK 不通过线上帧传输。

## 同 socket 观察与调度

`full` 模式不配置独立采样 socket。`p2p_juice_probe_stun` 将 Binding 探测加入实际 ICE agent 的发送路径，最多接收 8 个数字 UDP 目的地。主循环顺序注册下一条探测，回调附带配置索引，远端按索引恢复观察顺序。

观察窗口为 4 秒。只有完成标记为真、样本数等于声明数、至少 3 个不同有效目的地且观察一致时，分类器才给出稳定、线性或非固定步长结果。缺失响应使本轮证据不完整，预测跳过，普通 ICE 继续运行。

线性预测最多推进 50 轮，随机预测最多生成 100 个唯一非零端口。主循环每 50ms 最多提交一个候选。远端结束标记先记录在应用层，待预测全部提交或 epoch 失效后，才调用 `juice_set_remote_gathering_done`。该顺序保留合成候选进入 checklist 的机会。

`PunchEpoch` 只控制尚未提交的调度。发现可写直连后使活动令牌失效；已经交给 ICE 的检查仍由 libjuice 的提名、修剪和 consent 逻辑管理。`lite` 跳过增强调度；`--relay-only` 同样关闭预测，并要求每个新 pair 的本地候选为 relay、远端传输为 UDP。

## 房间认证与密钥派生

`P2P_ROOM_KEY` 表示 32 字节随机 PSK，CLI 使用 64 个十六进制字符读取。双方角色分别为 offer=`1`、answer=`2`。认证 hello 固定为 69 字节：

| 偏移 | 长度 | 内容 |
| ---: | ---: | --- |
| 0 | 4 | ASCII `NPH1` |
| 4 | 1 | 发送方角色 |
| 5 | 32 | 本次发送方随机 nonce |
| 37 | 32 | HMAC-SHA256 标签 |

标签输入按以下顺序拼接，整数字段使用大端序：

```text
ASCII("native-p2p-hello") || u8(1) || u32(room_bytes) || room || role || nonce
```

`verify_auth_hello` 校验固定长度、magic、预期角色、房间和标签，成功返回对端 nonce，失败返回空值。

HKDF-SHA256 输入密钥为 PSK，salt 为 `offer_nonce || answer_nonce`。每个通道和方向使用独立 info：

```text
native-p2p-v1/<room字节数的十进制文本>/<room>/channel-<0或1>/<方向>
方向 = offer-to-answer 或 answer-to-offer
```

通道 `0` 用于信令，通道 `1` 用于 ICE 应用数据。每个新会话重新生成双方 nonce；派生后的临时密钥与 cipher 内部密钥在相应生命周期结束时清理。

协议 v2（`NPX1`，166 字节）由长期 Ed25519 身份私钥签名、临时 X25519 公钥与 nonce 组成，验证方必须预置对端身份公钥（钉扎）；双方由 ECDH 共享秘密替代 PSK 作为 HKDF 输入密钥，并可计算 6 位 SAS 短认证码在带外确认。PSK 不再在客户端配置中长期驻留——引擎仅在每次 `run()` 使用其局部副本，配置副本仅在会话对象销毁时清零，因此 `restart()` 仍能用同一 PSK 重新派生。

## AEAD 消息格式

`SessionCipher::seal(channel, plaintext)` 和 `open(channel, packet)` 的实例由同一线程使用。加密采用 AES-256-GCM，明文长度上限为通道 0 的 64000 字节、通道 1 的 1000 字节。

| 偏移 | 长度 | 内容 |
| ---: | ---: | --- |
| 0 | 4 | ASCII `NPP1` |
| 4 | 1 | version=`1` |
| 5 | 1 | channel=`0` 或 `1` |
| 6 | 1 | 发送方角色：offer=`1`、answer=`2` |
| 7 | 1 | reserved=`0` |
| 8 | 8 | u64BE 序列号 |
| 16 | 明文长度 | 密文 |
| 16 + 明文长度 | 16 | GCM 标签 |

前 16 字节全部作为 AAD。12 字节 IV 为 `0x70 0x32 || channel || role || u64BE(sequence)`。每个发送通道独立计数，从 0 开始；序列空间耗尽时要求建立新会话。

接收端检查 magic、版本、通道、对端角色、保留字段和长度，再验证标签。每个接收通道维护 64 包位图窗口，接受窗口内尚未出现的乱序包；重复或过旧序列不交付。重放窗口仅在认证成功后更新，跨通道、同端反射和不同 nonce 会话的消息均不应通过认证。

## 线程和资源生命周期

libjuice 回调只复制事件并写入有界队列，主线程负责信令、cipher、策略和 juice API 调用。队列上限为 1024 个事件及 2MiB 内容；数据回调接收上限为 1200 字节。`SignalChannel` 的构造、读写、close 和析构均属于同一个 I/O 线程。

Inbox 与回调 userdata 的生命周期覆盖 `juice_destroy`。正常退出和异常清理均先同步销毁 agent，再释放队列及相关上下文。epoch 在会话结束时取消，避免旧调度继续产生副作用。

## 验证与边界

[p2p_tests 的测试入口](../tests/test_main.cpp) 覆盖策略、密码协议、信令与本机 ICE；[独立进程联调](../scripts/integration.py) 覆盖直连、TLS、同 socket STUN、中继及失败路径。构建和生成记录的命令见 [README](../README.md)。

[预测测试对端](prediction-fixture.md) 使用人工线性 profile 和真实本机 ICE，验证主入口执行路径；公网 NAT 分配规律和公网成功率需要实际节点测试。CI 覆盖 Windows/macOS/Linux 五桌面平台、Android 双 ABI（含模拟器运行时）、iOS（设备库 + 模拟器运行时）与 Linux ASan/UBSan，OpenSSL 固定静态 3.6.3。

当前没有 socket 池、ICE restart、自动重登录、媒体处理、QUIC、KCP、SCTP 或通用可靠大文件协议；SDK 提供 `restart()` 同房间重新配对（新 ICE 凭据与 nonce），但在途 Stream 状态不跨重启保留。短消息示例只重试自身 Ping/Echo；可靠 Stream 已有窗口/SACK/重传/背压，但尚无完整拥塞控制。PSK 模式没有前向保密（PFS），临时 X25519 模式具备 PFS；双方随机 nonce 提供会话密钥分离。

第三方源码及扩展的许可按各文件头和 [第三方声明](../THIRD_PARTY_NOTICES.md) 保留。
