# NativeP2P

NativeP2P 是自主研发的 C++ P2P 连接组件，基于标准协议和开源基础库。项目实现 TLS 房间信令、同 socket STUN 映射采样扩展、受限端口预测调度、epoch 取消、PSK 认证与 AEAD 消息封装，并提供命令行程序和本机联调工具。

ICE 候选收集、连通性检查、提名及 STUN/TURN 基础能力来自 libjuice；TLS 与密码算法来自 OpenSSL。依赖来源、修改范围和许可见 [第三方声明](THIRD_PARTY_NOTICES.md)。

当前源码版本为 `0.4.2`。[下载 NativeP2P v0.4.2](https://github.com/cool2528/native-p2p/releases/tag/v0.4.2)。CMake 项目名为 `native_p2p`，采用 C++17。项目自有代码使用 MIT 许可证（见 [LICENSE](LICENSE)），第三方组件条款见上方第三方声明。

## 能力与程序

| 能力 | 当前实现 |
| --- | --- |
| 双端发现 | TLS 信令服务，双人房间、offer/answer 角色、token、队列和超时 |
| 手动配对 | 无信令服务器，私下复制 OFFER/ANSWER，保留同一个 ICE socket |
| 标准 ICE | host、srflx、prflx、relay 候选，trickle 交换与真实 UDP 检查 |
| 同 socket 采样 | 复用实际 ICE UDP socket，顺序访问最多 8 个数字 STUN 目的地 |
| 受限预测 | 至少 3 个有效目的地；线性最多 50 轮，随机最多 100 个唯一非零端口 |
| 分轮取消 | 直连可写或会话退出时使 epoch 失效，停止后续预测候选注入 |
| 强制中继 | `--relay-only` 在 ICE pair 创建层要求本地候选为 relay |
| 消息保护 | 房间 PSK、HMAC hello、双随机 nonce、HKDF、AES-256-GCM、64 包重放窗口 |
| QUIC 数据面 | ngtcp2 + OpenSSL 3.6.3（BBR/CUBIC/Reno、PLPMTUD、流控），Channel 0 交换临时证书指纹双向钉扎；`Auto` 协商、旧端回退 Stream v1 |
| 大文件传输 | `p2p_transfer`：控制流 + 4 MiB 分块 + SHA-256/Merkle + `.np2p.part/.state` 断点续传 + 异步写盘；C++ API、C ABI 与 `p2p_sdk_demo --send-file/--recv-dir` |
| 示例收尾 | 默认双方各完成 5 轮加密 Ping/Echo，再通过信令交换 F/A 确认 |

构建后程序位于 `build/bin/`，Windows 文件带 `.exe` 后缀：

- `p2p_peer`：双端会话、采样、预测与加密消息示例。
- `p2p_signal`：TLS 房间信令服务；`--plain` 仅接受本机环回。
- `p2p_ice_server`：基于 libjuice 的 UDP STUN/TURN 服务入口。
- `p2p_tests`：策略、认证加密、协议及本机 ICE 测试。
- `p2p_prediction_fixture`：驱动主入口非空预测路径的本机测试对端。

可选的 `p2p_webrtc` SDK 为桌面应用提供标准 WebRTC DataChannel，复用本仓库的 libjuice。`np2p_external_*` 允许应用通过自己的房间服务转交原生 QUIC 信令。两个通道可以按对端同时使用。常规构建保留原依赖，测试对端 `p2p_webrtc_probe` 不随安装包分发。详见 [WebRTC 接入与验证](docs/webrtc-integration.md)。

桌面集成请下载 `native-p2p-sdk-0.4.2-*.zip`，按平台选择 Windows x64、macOS arm64、macOS x64 或 Linux x64。SDK 带有可迁移的 CMake 配置、下游示例和有序链接清单。已配置双协议 Release 构建时，也可执行 `python scripts/package.py --sdk` 生成静态 SDK 和源码包。详见[打包说明](CONTRIBUTING.md#打包)。

## Actions 自动构建

工作流在推送到 `main`（及 `v*` tag）、`pull_request` 和手动 `workflow_dispatch` 时触发，桌面五平台任务分别执行 Release 构建、CTest、[11 项本机集成验证](scripts/integration.py)、7 项独立 STUN 回归及[9 项无信令手动配对验证](scripts/test_manual_pair.py)，并在 job 内生成测试包做解包冒烟测试；另有 Android（双 ABI，构建 `libnativep2p.so` 并校验 JNI 导出）、iOS（arm64 核心库 + Swift 类型检查）与 Linux Sanitizer（ASan/UBSan）job。

日常构建在各任务的工作区内验证程序包。推送版本标签后，发布流程会同时构建四个平台的桌面 SDK，核对源码提交、版本、平台和文件校验和。桌面及移动端测试通过后，平台包、Android 动态库、iOS 静态库、SDK、配套源码和 `SHA256SUMS.txt` 会一并发布到 [Releases](https://github.com/cool2528/native-p2p/releases)。手动运行桌面 SDK 工作流仍只生成试用包，保留七天。

包内包含 `bin/` 下的 3 个正式程序、2 个测试程序及原生静态 OpenSSL CLI，以及 `config/openssl.cnf`、许可、文档、`SHA256SUMS.txt` 和 `BUILDINFO.json`；临时 TLS 测试私钥及凭据排除在上传内容外。CI 固定从源码构建 OpenSSL 3.6.3 并静态链接，Windows 使用静态 CRT。

macOS 项目与依赖的构建目标为 12.0，包内程序做 ad-hoc 签名与校验，检查动态依赖中没有 Homebrew 路径；这些是未做 Developer ID 签名和 Apple 公证的自编测试构建。12.0 是构建目标，真实系统覆盖以对应 run 和双机记录为准。

Linux 包采用 Ubuntu 22.04 / glibc 2.35 构建基线，保留系统 glibc、libstdc++ 等动态依赖；实际机器先检查架构与 `ldd` 输出。精确构建提交、依赖及签名信息查看对应包的 `BUILDINFO.json`。

在另一台 Mac 或 Linux 与当前 Windows 做双机测试，见 [跨平台下载与双机测试](docs/cross-platform-test.md)。先运行包内 `p2p_peer --help` 和 `p2p_tests`，再按文档建立 TLS 信令；下面的 `--plain` 示例仅用于同一台机器。

## 本地源码构建

Windows 需要 Visual Studio 2022 C++ 工具、CMake 3.24 或更新版本、PowerShell 7，以及 OpenSSL 3.5 及以上开发头文件和库（QUIC 数据面依赖 OpenSSL 3.5+ 主线接口）。本仓库已在 Windows x64、MSVC 19.44、OpenSSL 3.6.3 环境完成构建、CTest 和 11 项本机集成验证；生成记录位于本地 `reports/verified-run/`，由 Git 忽略。

在仓库根目录执行：

```powershell
pwsh -File .\scripts\build.ps1 -OpenSSLRoot "[OpenSSL开发包根目录]"
ctest --test-dir build -C Release --output-on-failure
```

[构建脚本](scripts/build.ps1) 优先使用 `-OpenSSLRoot`，其次读取 `OPENSSL_ROOT_DIR`；两者均未设置时交给 CMake 标准发现流程。脚本只为构建子进程整理大小写重复的环境变量。

也可直接配置和编译：

```powershell
cmake -S . -B build -G "Visual Studio 17 2022" -A x64 -DOPENSSL_ROOT_DIR="[OpenSSL开发包根目录]"
cmake --build build --config Release --parallel 6
```

libjuice 源码随仓库提供，固定为 **v1.7.0**、提交 `5948a4162d37bc213d6051b67ee2876ccc5a99a6`，配置阶段不下载依赖。上面是本地开发包构建流程；采用动态 CRT 或动态 OpenSSL 时，匹配架构的 Microsoft Visual C++ 运行库及 OpenSSL DLL 须可被程序加载。Actions 测试包使用前节的静态 OpenSSL / Windows CRT 配置。

Linux 本地构建需 OpenSSL 3.5+（如 Ubuntu 22.04/24.04 自带 3.0，可通过 `-DOPENSSL_ROOT_DIR=...` 指定源码编译的 3.6.3），命令如下；CI 的 x64/ARM64 实测状态查看对应 Actions run：

```bash
cmake -S . -B build -DCMAKE_BUILD_TYPE=Release
cmake --build build -j
ctest --test-dir build --output-on-failure
```

## 只测试免费 STUN，无需信令

在包的 `bin/` 目录执行：

Windows：

```powershell
.\p2p_peer.exe --stun-test --stun stun.cloudflare.com:3478 --timeout 10 --result stun-windows.json
```

macOS / Linux：

```bash
./p2p_peer --stun-test --stun stun.cloudflare.com:3478 --timeout 10 --result stun-macos.json
```

独立检测不需要 `--role`、`--room`、PSK 或信令地址；支持解析服务器域名。返回 `status="PASS"` 时，`mappings` 中的 `mapped_ip`、`mapped_port` 是该 STUN 响应观察到的映射。它只证明本次 UDP Binding 查询成功，不代表两台机器已经直连，也不据此认定完整 NAT 类型。未收到有效响应时退出码为 `2`，DNS/参数错误为 `1`；成功为 `0`。`--timeout` 限制 UDP 等待，DNS 使用系统解析超时。

也可省略 `--stun`，默认检测 Cloudflare 的 `stun.cloudflare.com:3478`。从 `--help` 确认下载版本含 `--stun-test`；旧版本没有这个参数。[Cloudflare 官方 STUN 说明](https://developers.cloudflare.com/realtime/turn/faq/)指出该服务免费，无需 TURN 凭据。

## 无信令服务器的手动配对

异地双方可以直接交换临时连接码，不需要部署信令服务器或预设 PSK。两边必须使用包含 `--manual` 的同一版本，并保持进程运行。

Windows（生成 OFFER）：

```powershell
.\p2p_peer.exe --manual --role offer --stun stun.cloudflare.com:3478 --result manual-windows.json
```

Mac（导入 OFFER，生成 ANSWER）：

```bash
./p2p_peer --manual --role answer --stun stun.cloudflare.com:3478 --result manual-macos.json
```

先执行 `p2p_peer --version` 确认是 `NativeP2P 0.2.0 (manual-auto, ice-diagnostics, stun-test)`。复制 Windows 输出的完整 OFFER 块给 Mac；Mac 粘贴后把完整 ANSWER 块复制回 Windows。新版 Mac 自动等待并检查，不用输入 `go`。程序始终复用创建配对码时的同一个 ICE socket；复制阶段默认等待 600 秒，STUN 保活继续运行。默认绑定 IPv4；每 5 秒输出无密码的 `ice_diagnostics` 计数，最终结果同时保留该快照。配对码携带本次临时凭据，仅私下发给对方。完整步骤、TURN 选项和结果判读见[手动配对说明](docs/manual-pairing.md)。

## SDK 与程序化接入

面向宿主应用的分发形态在 [公众 SDK 设计](docs/public-sdk-design.md)：`SdkConfig`
或命名预置（`--preset free-direct|free-direct-norelay|manual-noserver|lan-only|privacy-own|relay-required|aggressive-punch|public-beta`）
切换打洞漏斗（LAN 发现、IPv6、NAT-PMP/UPnP、免费 STUN 池、同 socket 预测、ICE-TCP 预留、TURN/信令中继兜底）
与传输模式（Datagram/可靠 Stream/QUIC 数据面）。嵌入接口为 C++ `p2p::Session`
（`include/p2p/session.hpp`）与等价 C ABI（`include/nativep2p/nativep2p.h`，
桌面/移动共用），Android(JNI/Java)、iOS(Swift) 绑定源码见 `platform/`；
大文件传输在 C++ `p2p::TransferManager`（`include/p2p/transfer.hpp`）与
C ABI（`include/nativep2p/transfer.h`，全平台可用；Java/Swift 便利包装待补）；
演示程序 `p2p_sdk_demo` 可独立跑通配对与回声，并可用
`--send-file/--recv-dir/--chunk-size/--allow-relay-bulk` 联调文件传输（断点续传、
中继大文件默认拒绝）。本机环回实测（64 MiB 文件）：稳态约 55 MB/s，含建连与
发送端哈希全程约 19 MB/s；真实千兆链路未测，不宣称跑满千兆。身份支持 PSK（v1）与
X25519+Ed25519+SAS（v2，`public-beta` 预置）；托管 TURN 走短时凭据拉取
（`fetch_turn_credentials` + `scripts/turn_credential_issuer.py`，coturn/Cloudflare 两分支），
长期密钥不内置。免费方案测试矩阵：`scripts/test_free_schemes.py`（离线默认，`--external` 加测公共 STUN）
与 `scripts/test_managed_turn.py`。

## 本机双端示例

三个终端进入 `build/bin/`。终端 1 启动本机信令：

```powershell
.\p2p_signal.exe --plain --bind 127.0.0.1 --port 39001 --seconds 120
```

生成一个随机房间密钥：

```powershell
.\p2p_peer.exe --gen-key
```

将输出的 64 个十六进制字符分别设置到终端 2、3，两端保持一致：

```powershell
$env:P2P_ROOM_KEY = "[生成的64个十六进制字符]"
```

终端 2：

```powershell
.\p2p_peer.exe --role offer --room demo --plain --signal 127.0.0.1:39001 --bind 127.0.0.1 --mode lite --result offer.json
```

终端 3：

```powershell
.\p2p_peer.exe --role answer --room demo --plain --signal 127.0.0.1:39001 --bind 127.0.0.1 --mode lite --result answer.json
```

一次完整运行应记录 `selected_pair`、`echo_verified`，并在双方结果中得到 `status=PASS`、`echo_verified=5`、`completion_handshake=true`。这是五轮短消息交换示例，完成后进程退出。

## 跨网络连接

部署一台双方可达的信令服务，准备与服务名称匹配的证书和私钥：

```powershell
$env:P2P_SIGNAL_TOKEN = "[共同约定的信令token]"
.\p2p_signal.exe --bind 0.0.0.0 --port 39001 --cert server-chain.pem --key server-key.pem --seconds 3600
```

两端分别设置相同的 `P2P_SIGNAL_TOKEN` 和 `P2P_ROOM_KEY`，使用各自的 offer/answer 角色：

```powershell
.\p2p_peer.exe --role offer --room room1 --signal signal.example.test:39001 --ca trusted-ca.pem --server-name signal.example.test --mode full --stun [STUN_IP1]:3478 --stun [STUN_IP2]:3478 --stun [STUN_IP3]:3478 --timeout 40 --result offer.json
```

另一端使用 `--role answer`，双方采用相同 room、`P2P_ROOM_KEY`、`P2P_SIGNAL_TOKEN` 和轮数。跨机信令使用 TLS；源码将 `--plain` 严格限制为 `127.0.0.1`、`::1` 或 `localhost`。跨机 peer 省略本机示例的 `--bind 127.0.0.1`，由 ICE 收集实际网络接口候选。`--ca` 指定可信证书文件，`--server-name` 指定证书预期名称或 IP，并匹配证书的 SAN。

同 LAN 或共享手机热点时，先以 `--mode lite`、不加 STUN/TURN 验证 Windows ↔ Mac 通路；该结果只证明当前 LAN 可达。异地测试需要双方可达的信令和 STUN/TURN 服务，可使用自备公网服务器或正确配置的端口映射。包含自签证书、PowerShell/bash 命令和结果判读的完整步骤见 [双机测试文档](docs/cross-platform-test.md)。

`full` 模式增加采样与预测，`lite` 模式只运行普通 ICE；这里的 `lite` 是应用策略开关。采样 `--stun` 接受数字 IPv4/IPv6 地址，IPv6 端点写成 `[地址]:端口`，最多 8 个。目的地身份按实际地址和端口区分；同一目的地换标签不增加证据。独立公网 IP 的服务通常更适合观察目的地变化。

采样顺序访问同一个 ICE socket 的不同 STUN 目的地。4 秒观察窗口内证据不完整时跳过预测，继续普通 ICE。`nat_profile` 日志中的 `kind="stable"` 只表示本批映射稳定，完整 NAT 类型与过滤行为还需其他证据。`--linear-budget 1..50` 和 `--random-budget 1..100` 可缩小预算；主循环每 50ms 最多注入一个预测候选，再由 ICE 检查和提名确认通路。

## STUN/TURN

可以配置兼容的 UDP TURN 服务，也可使用本项目入口：

```powershell
$env:P2P_TURN_USER = "[TURN用户名]"
$env:P2P_TURN_PASS = "[TURN密码]"
.\p2p_ice_server.exe --bind 0.0.0.0 --port 3478 --external [服务器公网IP] --relay-begin 50000 --relay-end 50100 --seconds 3600
```

端点配置相同的 TURN 凭据，追加 `--turn [TURN_IP]:3478`。服务部署需放通信令 TCP 端口、STUN/TURN UDP 端口及所选 UDP relay 端口范围。

普通模式由 ICE 选择直连或中继。追加 `--relay-only` 后关闭预测，并在 pair 创建层只允许本地 relay 候选与远端 UDP 候选配对；结果须核对本地候选 `typ relay`。TURN 鉴权失败或无可用分配时，会话保持未连接或失败，不退回直连。当前客户端与服务入口使用 UDP TURN，尚未接入 TURN/TLS。

## 测试与生成记录

需要 Python 3 和 `openssl` 命令行工具。在仓库根目录运行：

```powershell
python .\scripts\integration.py --bin .\build\bin --out .\reports\verified-run --openssl "[openssl.exe路径]"
```

[集成脚本](scripts/integration.py) 启动本机独立进程，覆盖普通直连、同 socket 三目的地采样、TLS、强制中继、主入口非空线性预测，以及错 PSK、错证书、错 token、无对端超时和 TURN 鉴权失败等反例。脚本结束时清理其启动的子进程。

该命令生成 `reports/verified-run/results.json`、双端 JSON 与日志；这些是被忽略的本地生成物，首次运行后产生。TLS 测试还会在输出目录生成临时证书和私钥，发布包应排除测试私钥及凭据。

预测入口测试采用**人工线性映射 profile + 真实本机 ICE**，验证 `G → predict → add → finalize` 和加密消息往返。它不模拟公网路由器、对称 NAT 或 CGNAT，也不表示公网 NAT 成功率。跨网络能力应由实际双节点部署记录验证。

## 设计与功能边界

- [架构和消息封装](docs/architecture.md)
- [映射分类、预测及 epoch API](docs/punch-design.md)
- [房间信令与应用信令协议](docs/signaling-protocol.md)
- [预测入口测试设计](docs/prediction-fixture.md)
- [libjuice 同 socket 与 relay-only 扩展](docs/libjuice-extension.md)

CLI 示例程序采用单次会话。SDK 的 `Session` 提供 `restart()` 同房间重配对和 QUIC 数据面，`TransferManager` 提供可靠文件传输。可选的 `WebRtcPeer` 使用 SCTP 数据通道。尚未实现 ICE restart、自动重登录、音视频或 KCP。PSK 模式（v1）没有前向保密（PFS）；X25519 模式（v2，`public-beta` 预置）提供前向保密。每个新会话须使用新随机 nonce，房间密钥须有足够随机性。
