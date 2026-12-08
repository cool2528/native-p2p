# NativeP2P

NativeP2P 是自主研发的 C++ P2P 连接组件，基于标准协议和开源基础库。项目实现 TLS 房间信令、同 socket STUN 映射采样扩展、受限端口预测调度、epoch 取消、PSK 认证与 AEAD 消息封装，并提供命令行程序和本机联调工具。

ICE 候选收集、连通性检查、提名及 STUN/TURN 基础能力来自 libjuice；TLS 与密码算法来自 OpenSSL。依赖来源、修改范围和许可见 [第三方声明](THIRD_PARTY_NOTICES.md)。

当前版本为 `0.1.0`，CMake 项目名为 `native_p2p`，采用 C++17。

## 能力与程序

| 能力 | 当前实现 |
| --- | --- |
| 双端发现 | TLS 信令服务，双人房间、offer/answer 角色、token、队列和超时 |
| 标准 ICE | host、srflx、prflx、relay 候选，trickle 交换与真实 UDP 检查 |
| 同 socket 采样 | 复用实际 ICE UDP socket，顺序访问最多 8 个数字 STUN 目的地 |
| 受限预测 | 至少 3 个有效目的地；线性最多 50 轮，随机最多 100 个唯一非零端口 |
| 分轮取消 | 直连可写或会话退出时使 epoch 失效，停止后续预测候选注入 |
| 强制中继 | `--relay-only` 在 ICE pair 创建层要求本地候选为 relay |
| 消息保护 | 房间 PSK、HMAC hello、双随机 nonce、HKDF、AES-256-GCM、64 包重放窗口 |
| 示例收尾 | 默认双方各完成 5 轮加密 Ping/Echo，再通过信令交换 F/A 确认 |

构建后程序位于 `build/bin/`，Windows 文件带 `.exe` 后缀：

- `p2p_peer`：双端会话、采样、预测与加密消息示例。
- `p2p_signal`：TLS 房间信令服务；`--plain` 仅接受本机环回。
- `p2p_ice_server`：基于 libjuice 的 UDP STUN/TURN 服务入口。
- `p2p_tests`：策略、认证加密、协议及本机 ICE 测试。
- `p2p_prediction_fixture`：驱动主入口非空预测路径的本机测试对端。

## 构建

Windows 需要 Visual Studio 2022 C++ 工具、CMake 3.24 或更新版本、PowerShell 7，以及 OpenSSL 3 开发头文件和库。本仓库已在 Windows x64、MSVC 19.44、OpenSSL 3.6.3 环境完成构建、CTest 和 11 项本机集成验证；生成记录位于本地 `reports/verified-run/`，由 Git 忽略。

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

libjuice 源码随仓库提供，固定为 **v1.7.0**、提交 `5948a4162d37bc213d6051b67ee2876ccc5a99a6`，配置阶段不下载依赖。OpenSSL 由本地开发包提供。Windows 程序还需要匹配架构的 Microsoft Visual C++ 运行库；使用动态 OpenSSL 时，其 DLL 也须可被程序加载。

Linux 构建分支尚未实测，以下是待验证命令：

```bash
cmake -S . -B build -DCMAKE_BUILD_TYPE=Release
cmake --build build -j
ctest --test-dir build --output-on-failure
```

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

另一端使用 `--role answer`。跨网连接选择实际网络接口；本机示例中的 `--bind 127.0.0.1` 只用于环回。`--ca` 指定可信 CA 文件，`--server-name` 指定证书预期名称。

`full` 模式增加采样与预测，`lite` 模式只运行普通 ICE；这里的 `lite` 是应用策略开关。采样 `--stun` 接受数字 IPv4/IPv6 地址，IPv6 端点写成 `[地址]:端口`，最多 8 个。目的地身份按实际地址和端口区分；同一目的地换标签不增加证据。独立公网 IP 的服务通常更适合观察目的地变化。

采样顺序访问同一个 ICE socket 的不同 STUN 目的地。4 秒观察窗口内证据不完整时跳过预测，继续普通 ICE。`Stable` 只表示本批映射稳定，不代表完整的 NAT 过滤行为。`--linear-budget 1..50` 和 `--random-budget 1..100` 可缩小预算；主循环每 50ms 最多注入一个预测候选，再由 ICE 检查和提名确认通路。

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

当前采用单次会话和固定网络接口；尚未实现 socket 池、自动网络切换、ICE restart、自动重登录、媒体处理、QUIC、KCP、SCTP 或通用可靠大文件协议。示例短消息只重试自身 Ping/Echo，尚无完整拥塞控制。会话密钥由 PSK 派生，当前协议没有前向保密（PFS）；每个新会话须使用新随机 nonce，房间密钥须有足够随机性。
