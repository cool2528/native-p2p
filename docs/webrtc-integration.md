# NativeP2P 与 Lumen 的 WebRTC 互通改造

本轮从 NativeP2P v0.3.2（`36abcdf`）和 Lumen v1.2.0-rc.5（`9258d8e`）起步。[NativeP2P v0.4.2](https://github.com/cool2528/native-p2p/releases/tag/v0.4.2) 提供 Windows x64、macOS arm64、macOS x64 和 Linux x64 的桌面 SDK。NativeP2P 的 CMake 默认开关保持不变。

## 决策与范围

原生设备之间保留 `Session + ngtcp2 + TransferManager`。新增以 libdatachannel 实现的 WebRTC DataChannel，供原生应用和浏览器通信。两个实现链接同一份定制 libjuice，分别创建 ICE 会话和 UDP socket。按对端选择协议，同一房间可同时存在两条不同协议的连接。

仓库首个提交 `bfb841e` 已包含 libjuice。提交记录无法确认当初是否做过其他 ICE 实现的对比。此次保留它有两个具体原因。现有 [同 socket STUN 采样和 relay-only 约束](libjuice-extension.md) 依赖 libjuice 的内部结构，替换 ICE 库需要迁移并重新验证这些行为。libdatachannel 又能直接复用现有 ICE 目标，补齐浏览器所需的 DTLS、SCTP 和 DataChannel。这样，桌面端仍可用 QUIC 做分块校验与断点恢复，网页端无需理解原生文件协议。

| 对端 | 文件协议和连接 | 兼容策略 |
|---|---|---|
| 两端均声明支持原生文件协议 v1，且身份验证方式匹配 | 现有 NativeP2P 文件协议，经原生 QUIC 传输 | 仅在开始身份验证前未能建立协商时，允许改用 WebRTC |
| 新版桌面端与网页、旧客户端或暂未接入的移动端 | 原生 WebRTC 与浏览器 WebRTC 互通，使用现有 `lumen-file` | 无对应原生模块时继续用 WebView WebRTC |
| 两个网页客户端 | 原有 WebRTC 路径 | 无需安装 SDK |
| Tailnet 房间、小图内嵌、手动实时转发或暂存 | 沿用 Lumen 当前规则 | 不触发原生升级 |

首个发布范围为 Windows、macOS、Linux 桌面端与浏览器。移动端原生绑定、TURN TCP/TLS 新实现、音视频和跨协议续传单列评估。切换引擎不改变手动选择中继与暂存的规则。

## 原计划与投入估算

单位为人日。按一名熟悉 C++ 和 Lumen 的工程师串行开发估算，包含阶段内的开发与验证。这些数字用于项目立项，未计入签名或外部网络环境的等待时间。

| 阶段 | 交付和验证依据 | 估算 |
|---|---|---:|
| P0 互通验证 | 本仓库可选测试目标与 Lumen 浏览器用例。Chrome 与 C++ 分别发起协商，核对文件返回字节、确认消息和暂存目录 | 1–2 |
| P1 SDK 通道 | 独立 WebRTC 会话、外部信令接口、C ABI、线程退出和背压。用 Chromium 双向传输，验证取消、失败和重复建链 | 4–6 |
| P2 文件与桌面接入 | Lumen 文件协议适配、原生文件句柄、Tauri 桥、流式落盘和进度。验证大文件、取消、重试、浏览器限制与旧版兼容 | 5–8 |
| P3 原生通路与混合房间 | 外部房间信令接入原生 Session、身份确认、逐成员协商、QUIC 和 WebRTC 混合发送，校验不重复投递 | 5–8 |
| P4 发布验证 | 三平台构建、浏览器矩阵、跨网实测、诊断和开关回退，核对依赖声明与安装包 | 3–5 |

最初预计首个可试用的桌面与浏览器版本需要 **10–16 人日**，完整桌面双协议版本需要 **18–29 人日**。

## 构建 SDK

常规构建无需下载 libdatachannel。源代码准备和编译为独立步骤，以下命令在本仓库根目录运行。使用 CMake、C++17、Python 3、Git 和 OpenSSL 3.5+。Windows 桌面构建使用 VS 2022 x64 和静态 OpenSSL 配动态 CRT，例如 vcpkg 的 `openssl:x64-windows-static-md`。

```powershell
python scripts/prepare_webrtc.py
cmake -S . -B build-desktop -DCMAKE_BUILD_TYPE=Release -DNATIVEP2P_ENABLE_WEBRTC=ON -DNATIVEP2P_BUILD_WEBRTC_PROBE=ON -DOPENSSL_USE_STATIC_LIBS=ON "-DOPENSSL_ROOT_DIR=$env:OPENSSL_ROOT_DIR"
cmake --build build-desktop --config Release --parallel 4
ctest --test-dir build-desktop -C Release --output-on-failure
cmake --install build-desktop --config Release --prefix build-desktop/sdk
```

- `NATIVEP2P_ENABLE_WEBRTC` 和 `NATIVEP2P_BUILD_WEBRTC_PROBE` 默认都关闭。只要 SDK 时使用 `python scripts/prepare_webrtc.py --sdk-only`，并省略探针选项。只开启探针可直接运行互通测试，不安装 WebRTC 组件。
- CMake 下游使用 `find_package(nativep2p CONFIG REQUIRED)`，链接 `nativep2p::p2p_webrtc` 或 `nativep2p::p2p_capi`。后者包括外部信令、会话和文件传输。`p2p_desktop_sdk` 聚合两个静态目标，生成的 `nativep2p-Release.txt` 供 Lumen 的 Cargo 构建脚本读取，路径仅在当前构建机有效。
- 配套 Lumen 仓库中的 `scripts/prepare-native-transport.py --test --bundle` 会调用这里的准备和构建脚本，组装原生库和许可，并生成独立桌面试用包。使用包含此接口的源码提交，已发布的 v0.3.2 命令行程序不能提供这些接口。

### 可迁移的 SDK

在干净的提交上运行 `python scripts/package.py --sdk --output dist/preview`。输出包括源码包、对应平台的 SDK ZIP 和 `SHA256.txt`。SDK 的 `DELIVERY.json` 在 `sdk` 下记录版本、平台、按顺序排列的相对静态库路径和 `p2p_peer` 路径。`git_revision` 关联到同批次源码。分发时保留对应源码、`native-notices` 和 `share/sources/libdatachannel`。

解压至 `$sdk` 后可独立编译下游示例。`OPENSSL_ROOT_DIR` 和 `CMAKE_PREFIX_PATH` 都指向解压目录。

```powershell
cmake -S "$sdk/examples/desktop_sdk" -B build-consumer -DCMAKE_BUILD_TYPE=Release "-DCMAKE_PREFIX_PATH=$sdk" "-DOPENSSL_ROOT_DIR=$sdk" -DOPENSSL_USE_STATIC_LIBS=ON
cmake --build build-consumer --config Release
ctest --test-dir build-consumer -C Release --output-on-failure
```

Lumen 也支持传入 `--sdk <zip> --sdk-sha256 <可信摘要>`。构建脚本会核对平台、版本和所用文件，在本机生成链接清单。预编译方式无需重新拉取 NativeP2P 或构建 OpenSSL。

## P0 的边界

- [测试目标](../tests/webrtc/CMakeLists.txt) 默认关闭。只在运行准备脚本时拉取固定版本。常规构建不下载新依赖，探针不进入 SDK 或安装包。
- `USE_SYSTEM_JUICE=ON` 复用父项目的 `LibJuice::LibJuice`。定制的 `juice_config_t` 增加了 `udp_buffer_bytes`，头文件和静态库必须来自同一构建。libdatachannel 持有自己的 agent。P1 的生命周期回调将其接入同 socket 采样、强制中继和诊断。
- [测试对端](../tests/webrtc/probe.cpp) 默认绑定 IPv4 回环，在本机回送单个文件，单文件上限 2 MiB，内容保存在内存中，不接收远端文件路径。子进程标准输入输出承载 SDP、ICE 与状态，文件内容只经过真实的 DataChannel。驱动不把临时凭据或 SDP 记录到日志。
- Lumen 的 `scripts/native-webrtc-e2e.mjs` 启动本地 Node 房间、驱动真实网页，并代测试对端转交信令和文件卡片元数据。仅在测试中清空浏览器的公网 STUN 配置。Firefox 可能不提供回环候选，因此它的用例向探针传入 `--local-interfaces`，允许采集本机网卡地址。测试覆盖本机互操作，不能据此推断跨网直连率或生产吞吐量。

### 首轮验证记录

Windows x64、VS 2022、OpenSSL 3.6.3、Node.js 24.22.1、Chrome 159.0.8154.113。每组都从浏览器选择文件，由 C++ 对端接收后回传，浏览器保存并与原始内容逐字节比较。

| 发起 SDP 协商的一端 | 文件字节数 | 结果 |
|---|---:|---|
| Chrome | 1,048,713 | 通过，包含 137 字节尾块 |
| C++ | 2,097,152 | 通过，两个完整确认窗口 |
| C++ | 0 | 通过，空文件正常收尾 |

三组测试进程均正常退出，服务器暂存目录为空。后续相同用例也在 Edge 和 Firefox 上运行，结果见文末。

### 本机复现

两个仓库默认放在同一父目录。首次拉取依赖需要 Git 和网络，CMake 配置与编译可离线执行。Windows 示例使用 PowerShell、VS 2022 x64、Python 3、OpenSSL 3.5+ 开发包、Node.js 22.12+ 和 Chrome。`OPENSSL_ROOT_DIR` 指向含有 `include`、`lib` 的开发包目录。

```powershell
# 在 native-p2p 根目录执行
python scripts/prepare_webrtc.py
cmake -S . -B build-rtc -G "Visual Studio 17 2022" -A x64 -DNATIVEP2P_BUILD_WEBRTC_PROBE=ON "-DOPENSSL_ROOT_DIR=$env:OPENSSL_ROOT_DIR"
cmake --build build-rtc --config Release --target p2p_webrtc_probe --parallel 6
Set-Location ../Lumen
npm ci
npm run build
node scripts/native-webrtc-e2e.mjs
```

可用 `CHROME_BIN` 和 `NATIVEP2P_WEBRTC_PROBE` 覆盖可执行文件路径。浏览器端发起协商时覆盖大于一个确认窗口的尾块。原生端发起协商时覆盖两个完整窗口和空文件。任一方向出现暂存、实时转发、内容不一致或进程退出异常，测试应报错。

## SDK 和宿主约定

### P1　WebRTC 通道

- [WebRtcPeer](../include/p2p/webrtc.hpp) 与 [C ABI](../include/nativep2p/webrtc.h) 分别提供 C++ 和 C 接口。通过 `np2p_rtc_config_v1` 设置角色、标签、STUN 列表和端口范围。每个连接只有一个可靠有序通道。`connected` 表示底层连接建立，`open` 才能发送业务消息。
- 宿主串行调用创建、启动、提交远端描述和 ICE、关闭与销毁。事件可来自不同线程，借用的数据须在回调返回前消费或复制。不得在回调中关闭或销毁会话。所有句柄销毁后，进程退出时可调用 `np2p_rtc_cleanup`。
- SDK 在本地 SDP 发布前暂存本地候选，也接受早于远端 SDP 到达的候选。Firefox 的空 ICE 候选标记采集结束。宿主给新协商创建新句柄并按代次过滤迟到信令。
- 单条消息不超过协商上限和 64 KiB。`np2p_rtc_send` 返回 1 表示已接受，0 表示等待 `WRITABLE` 再试，-1 表示失败。libdatachannel 的内部排队同样属于已接受，重复发送会损坏文件。
- `np2p_rtc_probe_stun` 用当前连接的 ICE UDP socket 向宿主指定的数字地址采样。只接受宿主配置的服务器。返回 0 表示尚未就绪，1 表示已入队，负值表示重复、超限或无效。单个 agent 最多追加 8 个目的地。`np2p_rtc_get_stats` 分别给出 IPv4 和 IPv6 的采样数与地址、端口变化情况，以及当前候选类型、RTT、ICE 检查和收发字节数。单次采样不能判定 NAT 类型。
- `np2p_rtc_create_turn` 用于用户选择的独立中继发送会话。只接受一到两个 TURN/UDP 服务器，单独传递凭据，禁用普通 STUN 采样。libdatachannel 只公布 relay 候选，定制 libjuice 在 ICE 配对时也强制本地 relay。接收方使用普通连接且无需知道凭据。该接口不支持 TCP 或 TLS 地址。
- [构建补丁](../src/webrtc/ice_hooks.cmake) 在固定版本的源码副本上安装私有 ICE 生命周期回调。探测与统计只在宿主线程调用，解绑等待当前查询完成，映射回调只记录同一地址族的比较结果。`webrtc_datachannel` 用两台本地 STUN 服务和一台带凭据的 TURN 服务验证实际流量。

### P2　文件与桌面桥

Lumen 在 Tauri 主进程的 Rust 传输模块中调用两个 C ABI。系统选择器和拖放给网页返回文件令牌、名称和大小。只有 HTML 文件对象时先分块暂存一次，多位接收方共享同一来源。接收方完成后凭令牌另存，临时路径不出主进程。

`lumen-file` 依次使用 `meta → ready → binary / ack → done → complete`。直连分块 16 KiB，新版双方协商每 256 KiB 累计确认和 512 KiB 至 4 MiB 的动态窗口。旧端沿用 1 MiB 的确认间隔，尾块立即确认。文件 ID 和尝试 ID 分开，发送方在收到 `complete` 后才报告完成。浏览器接收上限为 200 MiB，桌面端流式落盘。

WebRTC 续传先复核双方前缀 SHA-256，摘要不匹配会从零重传，末尾复核完整摘要。QUIC 通过 `TransferManager` 校验分块、Merkle 根和完整文件，恢复时复验位图记录。发送方等位图的时间按文件大小增加，每 32 MiB 追加一秒，总计 30 至 300 秒，取消和关闭仍可立即唤醒等待线程。两个协议的半成品按房间、对端和协议隔离，退出房间即清理未完成内容。

### P3　原生 QUIC 与房间协商

1. [外部信令 C ABI](../include/nativep2p/external.h) 使用 `np2p_external_create` 创建独立身份。交换 `np2p_identity_public_key` 的结果后，以对端公钥调用 `np2p_external_start`。宿主按序转交 `send_signal` 回调中的单个帧，对面通过 `np2p_external_submit` 提交。单帧最多 8192 字节，队列最多 256 帧。
2. 外部引擎使用现有身份认证和强制 `QuicV1`。每次新配对都要通过独立渠道核对六位安全码，两端确认后才允许文件传输。停止引擎前应唤醒等待确认的回调。QUIC 握手成功后才发出 `connected`。拒绝、身份不匹配或认证期间断开都会终止本次发送。
3. [文件 C ABI](../include/nativep2p/transfer.h) 的 `np2p_transfer_send_file_as` 接受 UTF-8 本地路径、单个网络文件名和可选的哈希阶段取消回调。Lumen 传入 12 位文件 ID，原始名称留在房间卡片中。双方启用 `named_transfer_ids` 后，传输标识同时绑定内容和网络文件名，双向发送同一内容时不会混用确认。默认配置保留原内容标识。
4. 多人发送可调用一次 `np2p_transfer_prepare`，再对相同分块大小的不同引擎调用 `np2p_transfer_send_prepared`。清单只读，底层发送线程持有共享引用。全部提交后即可调用 `np2p_prepared_file_destroy`。SDK 在准备后、复用前和发送分块时检查源文件状态，接收方仍会按各自的位图和摘要独立验证。
5. 新接口 `np2p_transfer_create_with_pause` 和 `np2p_transfer_set_paused` 可按文件暂停、继续。已提交的块可继续落盘。当前通道保留，取消仍然可用。原接口不要求增加回调。
6. 宿主可通过 `np2p_identity_create` 与 `np2p_external_create_with_identity` 在多个会话复用进程内身份，释放句柄用 `np2p_identity_destroy`。Lumen 仅记住本次运行中用户已核对且连接成功的公钥指纹。任一端重启后重新确认。撤销在下次连接生效。
7. Node 和 Worker 仅转发已识别的 `nativeFiles: 1`。较小的成员 ID 发起协商。WebRTC 使用原有 `start/offer/answer/ice/reset`。原生升级使用 `native-file`、`v: 1` 和独立的 `session`，操作为 `request/open/signal/reject/close`。Lumen 还会给尚未收到传输请求的卡片发送可选的 `pending` 状态，说明排队、准备、暂停或终止。该提示不能确认送达或自动接受文件。它与手动配对码分离。无版本声明的成员继续走 WebRTC。
8. 发送时记录收件人快照。所有连接就绪后只发布一张卡片。每位成员独立确认，重试只补发尚未成功的成员。原生通道在身份验证或文件传输开始后禁止静默降级。TURN、实时转发和暂存保留原手动入口。

### 外部信令下的备用直连

有备用直连通道的宿主可以调用 `np2p_external_create_with_ice_timeout`。最后一个参数指定从双方完成候选交换和补充检查开始，允许完全没有认证 ICE 请求或回应的秒数。设为 `0` 沿用完整的连接时限，其他取值范围为 `3` 至 `connect_timeout_seconds`。已收到认证流量的会话仍使用原时限。配对、身份验证失败和信令未完成时，宿主应保留各自的错误处理。

同一 UDP 套接字上的 STUN 服务按配置顺序尝试。单个服务迟迟没有回应时，后续服务仍可在原有收集窗口内提供可用的公网地址。重叠的请求结果仅用于 ICE 候选收集。

### 0.4.1　按块准备与本地校验进度

- 新增的 `np2p_file_preparation_create(path, chunk_size)` 与引擎独立。每次调用 `np2p_file_preparation_step` 最多读取一个分块，写回已处理字节和文件总大小。返回 0 时可暂停或排队继续，返回 1 时取得独立的 `np2p_prepared_file_t`，返回 -1 时通过 `np2p_last_error()` 读取错误。每个准备句柄都要调用 `np2p_file_preparation_destroy` 释放，中途释放即取消。禁止并发操作同一准备句柄。传入 0 采用 SDK 默认分块大小。
- Lumen 每个房间按需开启一条读取线程，按 1 MiB 分块轮流处理。源文件清单由全部 QUIC 接收人共享，网络会话线程仍可处理控制消息。准备时暂停只需停止调度下一块。原有同步入口继续可用。
- `np2p_transfer_create_with_events` 追加可选的本地校验回调，旧 C 配置布局和创建函数保持兼容。接收端 `resuming=1` 时复核断点，早于 `on_offer`，总量是待复核的已存分块字节。损坏的块会重传。取 `0` 时表示最终整文件校验。此时进度达到 100% 仍须等待 `on_complete`，才能认定校验和落盘都成功。运行中可按传输 ID 取消。

### 0.4.2　修复接收方准备期间的取消

发送方刚提交文件清单就取消时，接收端的磁盘线程可能仍在处理文件邀请。此时收到的取消指令会排到文件邀请之后、下一次重试之前执行。已经开始接收或复验断点的文件仍可直接取消。现有 C/C++ 接口和传输格式保持不变。

## P4　已验证范围

| 环境 | 结果 |
|---|---|
| Windows x64 默认 SDK | CTest 1/1，双进程集成 11/11，STUN 探测 7/7，手动配对 9/9 |
| Windows x64、Ubuntu 24.04 x64（WSL2）可选 SDK | 两侧分别通过 CTest 2/2、双进程集成 11/11、STUN 7/7、手动配对 9/9。解压后的 CMake 消费方和 Lumen Rust 宿主均通过 |
| 大文件与断点 | 两平台、两协议各完成 1 GiB 和 10 GiB 传输并复核 SHA-256。Windows 10 GiB QUIC 在 8000 MiB 处断线，复验耗时 46.672 秒，恢复偏移 8,388,608,000 字节，补发后摘要一致 |
| Windows 浏览器 | Chrome 159、Edge 159、Firefox 159 各通过三组双向互传。测试包含空文件、整窗口和尾块 |
| Windows 到 WSL2 私有虚拟网卡、Windows IPv6 回环 | 两种协议均完成双向同时发送，每个方向 8 MiB + 123 字节，接收字节一致 |
| 两个 Windows Tauri 进程与一个浏览器 | 双协议、各独立开关、全关闭以及旧版房间服务和旧网页均通过，核对实际保存的文件 |
| 安装包 | Windows NSIS 与 Linux DEB 已本机构建并解包运行，内含原生组件和许可。两端与 Chrome 同房，三个发送方各发一份文件，两位接收方分别保存，共六次内容核对通过 |

Windows x64 全量编译的 usrsctp 在 `sctp_usrreq.c` 有 C4319，在 `sctp_output.c` 的条件清理逻辑有 C4703，保留原警告和固定的上游源码。Windows 版 Playwright WebKit 27.2 未提供 `RTCPeerConnection`。两种架构的 macOS 已在 GitHub Actions 通过构建和浏览器互传测试。Mac 与 Windows 双机、真实 Safari、跨运营商、公网 IPv6 及 UDP 受限网络尚缺实测。强制中继已在本机用临时 TURN/UDP 凭据分别验证 SDK 和 Lumen 的手动发送入口。Lumen 原生试用包首次启动使用自动选择，保留已有手动开关。常规发行包保持原路径。

Lumen 仓库的 `docs/native-transport.md` 记录桌面打包、开关、性能测量和复测方式。跨网复测应按网络环境分别记录成功次数、协商时间、完整文件吞吐、CPU、内存峰值和中继比例。只保留阶段、错误类别和时长，不记录文件内容、凭据、完整 SDP 或安全码。
