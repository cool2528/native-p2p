# Windows、macOS 与 Linux 双机测试

本流程使用同一次 Actions run 的对应平台包，以 Windows ↔ Mac 为主线，Linux 可替换任一 peer。先检查本机程序，再测同 LAN 的 TLS + ICE，最后按需测异地 STUN/TURN。`--plain` 在源码中严格限制为环回地址；双机步骤均使用 TLS，peer 均省略 `--bind 127.0.0.1`。

## 1. 下载正确的平台包

打开 [cool2528/native-p2p → Actions](https://github.com/cool2528/native-p2p/actions)，选择 **Build and Test**，进入目标提交对应的 run。核对五个 job 的结果，在摘要页 **Artifacts** 下载：

| 测试机器 | Actions artifact | 内层平台包 |
| --- | --- | --- |
| Windows x64 | `native-p2p-windows-x64` | `native-p2p-windows-x64.zip` |
| Apple Silicon Mac | `native-p2p-macos-arm64` | `native-p2p-macos-arm64.tar.gz` |
| Intel Mac | `native-p2p-macos-x64` | `native-p2p-macos-x64.tar.gz` |
| Linux x86_64 | `native-p2p-linux-x64` | `native-p2p-linux-x64.tar.gz` |
| Linux aarch64 | `native-p2p-linux-arm64` | `native-p2p-linux-arm64.tar.gz` |

GitHub 下载可能先得到外层 artifact ZIP；先解到单独目录，再取其中的内层平台包及同名 `.sha256` 文件。每个内层包的顶层目录固定为 `native-p2p-<platform>/`。下载入口是 Actions run 的 Artifacts。本仓库的这一流程不创建 GitHub Release。操作参考 [GitHub 下载工作流产物说明](https://docs.github.com/en/actions/how-tos/manage-workflow-runs/download-workflow-artifacts)。

五个 job 分别使用 `windows-2022`（x64）、`macos-15`（arm64）、`macos-15-intel`（x64）、`ubuntu-22.04`（x64）和 `ubuntu-22.04-arm`（ARM64），执行构建、CTest 和 11 项 loopback 集成验证。它们在 push `main`、pull request 或手动运行时触发，采用只读仓库权限。成功的 loopback 验证覆盖本机进程和 socket；跨平台、LAN 及异地的实际结果由下面的双机记录确认。

包内含：

- `bin/`：`p2p_peer`、`p2p_signal`、`p2p_ice_server`，以及 `p2p_tests`、`p2p_prediction_fixture`；Windows 带 `.exe` 后缀。
- 原生静态链接的 `openssl` 命令行程序和 `config/openssl.cnf`，用于生成本次测试证书。
- `licenses/`、`docs/`、`BUILDINFO.json` 和 `SHA256SUMS.txt`。

OpenSSL 固定为 3.6.3、提交 `aae016bfd52fcad2bc9657c2c782cfdf73b1ed5f`，由 CI 从源码构建并静态链接；Windows 包使用静态 CRT。macOS 的项目与依赖构建目标设为 12.0，CI 检查 Mach-O 依赖中没有 Homebrew 路径，并做 ad-hoc 签名及校验。这些是自编测试构建，未做 Developer ID 签名或 Apple 公证；ad-hoc 签名不等于 Apple 公证。12.0 是构建目标，已覆盖系统以对应 Actions 日志及实际机器记录为准。精确提交、架构及构建信息查看包内 `BUILDINFO.json`。

Linux 包的构建基线为 Ubuntu 22.04 / glibc 2.35（见 [Ubuntu 22.04 官方发行说明](https://discourse.ubuntu.com/t/jammy-jellyfish-release-notes/24668)）。OpenSSL 静态链接，glibc、libstdc++ 等系统运行库仍为动态依赖；跨发行版使用前核对架构、运行库版本和 `ldd` 输出，实际系统覆盖以 CI 与本机记录为准。

## 2. 解包并检查程序

先核对内层压缩包的随附 SHA-256 值。解包后检查包根目录的 `SHA256SUMS.txt`：Windows 用 `Get-FileHash -Algorithm SHA256` 对照清单，Mac 在包根目录执行 `shasum -a 256 -c SHA256SUMS.txt`，Linux 执行 `sha256sum -c SHA256SUMS.txt`。记录两端的 `BUILDINFO.json`，确保它们来自同一提交，再运行包内程序。

Windows 在内层包所在目录打开 PowerShell，解压并进入 `bin`：

```powershell
Expand-Archive -LiteralPath .\native-p2p-windows-x64.zip -DestinationPath .\native-p2p-test
Set-Location .\native-p2p-test\native-p2p-windows-x64\bin
.\p2p_peer.exe --help
.\p2p_tests.exe
.\openssl.exe version
```

Mac 先在终端运行 `uname -m`：`arm64` 选 arm64 包，`x86_64` 选 x64 包。以下命令使用 bash，先执行 `bash` 进入；示例解 arm64 包，Intel Mac 将压缩包名及目录名中的 `macos-arm64` 改成 `macos-x64`：

```bash
bash
uname -m
mkdir -p "$HOME/native-p2p-test"
tar -xzf "$HOME/Downloads/native-p2p-macos-arm64.tar.gz" -C "$HOME/native-p2p-test"
cd "$HOME/native-p2p-test/native-p2p-macos-arm64/bin"
./p2p_peer --help
./p2p_tests
./openssl version
```

Linux 同样使用 bash。`uname -m` 输出 `x86_64` 选 linux-x64 包，`aarch64` 选 linux-arm64 包；示例解 x64 包，ARM64 将压缩包名及目录名中的 `linux-x64` 改成 `linux-arm64`：

```bash
uname -m
ldd --version
mkdir -p "$HOME/native-p2p-test"
tar -xzf "$HOME/Downloads/native-p2p-linux-x64.tar.gz" -C "$HOME/native-p2p-test"
cd "$HOME/native-p2p-test/native-p2p-linux-x64/bin"
ldd ./p2p_peer
ldd ./openssl
./p2p_peer --help
./p2p_tests
./openssl version
```

Linux 的 `ldd` 应能解析所需系统库；出现 `not found` 或 `GLIBC_... not found` 时，记录发行版和该输出，再使用符合构建基线的系统或在目标发行版重新构建。OpenSSL 的静态链接只消除相应的 OpenSSL 共享库依赖。

Mac/Linux 用 `tar` 解内层包以保留可执行权限。上述程序命令均从包的 `bin` 目录执行；后文的 `../config`、`../certs` 和 `../reports` 都相对于它。包内已提供生成证书需要的 OpenSSL CLI，无需另装 OpenSSL。

Mac 首次运行若出现开发者确认提示，核对下载 run、校验和及明确选中的程序，再按 [Apple 的单个 App 打开步骤](https://support.apple.com/zh-cn/102445) 到“系统设置 → 隐私与安全性 → 仍要打开”确认该程序，然后重试终端命令。网络访问提示中允许本次测试的 `p2p_peer`；也可在“系统设置 → 网络 → 防火墙 → 选项”只为这个程序允许连接，见 [Apple 防火墙说明](https://support.apple.com/zh-cn/guide/mac-help/mh34041/mac)。

## 3. 同 LAN：Windows 提供 TLS 信令

两台机器先连到同一个 LAN 或同一个手机热点。将下面的 `[WindowsIP]` 替换为 Windows 当前测试网卡的 IPv4；保持 IP、证书 SAN 和两端 `--server-name` 一致。热点或路由器须允许两台客户端互通；这一步验证 LAN 通路。

在 Windows 的 `bin` 目录生成新的房间 PSK 和信令 token，各运行一次：

```powershell
.\p2p_peer.exe --gen-key
.\p2p_peer.exe --gen-key
```

第一份含 64 个十六进制字符的输出用作 `P2P_ROOM_KEY`，第二份用作 `P2P_SIGNAL_TOKEN`。两端通过约定通道复制这次生成的值，另约定一个新的 room 名称。PSK、token 留在进程环境变量中，命令参数和仓库中均不填真实值。信令服务和两端 peer 的 token 一致，两端 peer 的 PSK、room 和 `--rounds` 一致；角色分别为 offer、answer。

### Windows 终端 A：生成证书并启动服务

从包的 `bin` 目录执行，生成有效期 7 天的本地测试证书，SAN 同时包含 `DNS:localhost` 与 Windows 当前 LAN IP：

```powershell
$WindowsIP = "[WindowsIP]"
New-Item -ItemType Directory -Force ..\certs | Out-Null
.\openssl.exe req -config ..\config\openssl.cnf -x509 -newkey rsa:2048 -noenc -sha256 -days 7 -subj "/CN=NativeP2P LAN Test" -addext "subjectAltName=DNS:localhost,IP:$WindowsIP" -keyout ..\certs\signal-private.key -out ..\certs\signal-public.crt
$env:P2P_SIGNAL_TOKEN = Read-Host "Signal token"
.\p2p_signal.exe --bind 0.0.0.0 --port 39001 --cert ..\certs\signal-public.crt --key ..\certs\signal-private.key --seconds 3600 --token-env P2P_SIGNAL_TOKEN
```

只将公开证书 `signal-public.crt` 复制到 Mac 的包目录 `certs/trusted-signal.crt`。私钥 `signal-private.key` 留在 Windows 信令服务机器；每个 peer 用 `--ca` 信任公开证书，用 `--server-name` 校验 SAN 中的 IP。Windows IP 变化后重新生成证书并重新复制公开证书。命令选项参考 [OpenSSL 3 req 文档](https://docs.openssl.org/3.0/man1/openssl-req/)。

Windows 为本次 `p2p_signal.exe` 允许当前测试网络上的 TCP 39001，为 `p2p_peer.exe` 允许其 UDP 通信。peer 的 ICE UDP socket 由系统分配端口，按程序设置允许规则。保留终端 A 运行。

### Windows 终端 B：准备 offer

另开 PowerShell，进入同一包的 `bin` 目录，填入这次共同约定的值；新终端重新设置环境变量：

```powershell
$WindowsIP = "[WindowsIP]"
$env:P2P_ROOM = Read-Host "Room"
$env:P2P_ROOM_KEY = Read-Host "Room key (64 hex)"
$env:P2P_SIGNAL_TOKEN = Read-Host "Signal token"
New-Item -ItemType Directory -Force ..\reports\win-mac | Out-Null
```

### Mac 终端：准备 answer

在 bash 中进入 Mac 包的 `bin` 目录，公开证书已复制到上文的位置：

```bash
WindowsIP='[WindowsIP]'
IFS= read -r -p 'Room: ' P2P_ROOM
IFS= read -r -s -p 'Room key (64 hex): ' P2P_ROOM_KEY
printf '\n'
IFS= read -r -s -p 'Signal token: ' P2P_SIGNAL_TOKEN
printf '\n'
export P2P_ROOM_KEY P2P_SIGNAL_TOKEN
mkdir -p ../reports/win-mac
```

双方先完成变量和证书准备，再依次启动下面两个 peer，相隔控制在 40 秒以内。

Windows 终端 B：

```powershell
.\p2p_peer.exe --role offer --room $env:P2P_ROOM --signal "${WindowsIP}:39001" --ca ..\certs\signal-public.crt --server-name $WindowsIP --mode lite --timeout 40 --rounds 5 --result ..\reports\win-mac\windows-lite.json 2>&1 | Tee-Object -FilePath ..\reports\win-mac\windows-lite.log
```

Mac：

```bash
set -o pipefail
./p2p_peer --role answer --room "$P2P_ROOM" --signal "${WindowsIP}:39001" --ca ../certs/trusted-signal.crt --server-name "$WindowsIP" --mode lite --timeout 40 --rounds 5 --result ../reports/win-mac/macos-lite.json 2>&1 | tee ../reports/win-mac/macos-lite.log
```

这里使用 `--mode lite`，不加 STUN/TURN 即可先验证 LAN 上的 host 候选连接。`lite` 是应用策略开关。两个 peer 没有绑定环回接口；本机 README 中的 `--plain --signal 127.0.0.1:39001 --bind 127.0.0.1` 组合仅用于同机示例。

### 用 Linux 替换 Mac peer

保留上节 Windows TLS 信令及 offer。把同一公开证书复制到 Linux 包的 `certs/trusted-signal.crt`，进入 Linux 包的 `bin` 目录，使用相同 room、PSK 和 token：

```bash
WindowsIP='[WindowsIP]'
IFS= read -r -p 'Room: ' P2P_ROOM
IFS= read -r -s -p 'Room key (64 hex): ' P2P_ROOM_KEY
printf '\n'
IFS= read -r -s -p 'Signal token: ' P2P_SIGNAL_TOKEN
printf '\n'
export P2P_ROOM_KEY P2P_SIGNAL_TOKEN
mkdir -p ../reports/win-linux
set -o pipefail
./p2p_peer --role answer --room "$P2P_ROOM" --signal "${WindowsIP}:39001" --ca ../certs/trusted-signal.crt --server-name "$WindowsIP" --mode lite --timeout 40 --rounds 5 --result ../reports/win-linux/linux-lite.json 2>&1 | tee ../reports/win-linux/linux-lite.log
```

Linux 防火墙按当前测试网络允许该 peer 的 ICE UDP 通信。Linux 也可用 `--role offer`，同时将另一端设为 answer；每个 room 只运行一对 peer。Linux 后续 full 和 TURN 测试沿用下文 Mac 的 bash 环境变量与命令，将结果和日志中的 `macos` 前缀换成 `linux`，并先创建对应的报告目录。证书信任、SAN 校验和成功条件完全相同。

## 4. 异地或 full 模式

同 LAN 测通后再换实际网络。异地需要双方可达的 TLS 信令、STUN 和可选 TURN；使用自备公网服务器，或为自备服务正确配置端口映射。仅将两台机器连到同一个热点得到的直连结果，仍按 LAN 记录。

下面的 `SignalHost` 是双方可达的信令 IP 或 DNS，`SignalName` 是该部署证书 SAN 匹配的名称或 IP。将该部署的公开证书放到两端 `certs/trusted-signal.crt`；若继续使用上节 Windows LAN 服务，可在 PowerShell 用 `$SignalHost=$WindowsIP`、`$SignalName=$WindowsIP`，在 bash 用 `SignalHost="$WindowsIP"`、`SignalName="$WindowsIP"`，并将 Windows `--ca` 路径替换回 `signal-public.crt`。跨网改变服务名称或 IP 后，证书也须匹配新地址。

准备新的 room、相同 PSK 和服务 token，沿用两端上节设置环境变量的方法。`--mode full` 使用至少 3 个不同的有效数字 STUN 目的地；将 `[STUN_IP1]` 等替换为实际数字 IP。最多 8 个目的地，身份由 IP 和端口共同决定；IPv6 端点写成 `[IPv6]:端口`。

Windows：

```powershell
$SignalHost = "[双方可达的信令IP或DNS]"
$SignalName = "[证书SAN中的名称或IP]"
.\p2p_peer.exe --role offer --room $env:P2P_ROOM --signal "${SignalHost}:39001" --ca ..\certs\trusted-signal.crt --server-name $SignalName --mode full --stun "[STUN_IP1]:3478" --stun "[STUN_IP2]:3478" --stun "[STUN_IP3]:3478" --timeout 40 --rounds 5 --result ..\reports\win-mac\windows-full.json 2>&1 | Tee-Object -FilePath ..\reports\win-mac\windows-full.log
```

Mac：

```bash
SignalHost='[双方可达的信令IP或DNS]'
SignalName='[证书SAN中的名称或IP]'
./p2p_peer --role answer --room "$P2P_ROOM" --signal "${SignalHost}:39001" --ca ../certs/trusted-signal.crt --server-name "$SignalName" --mode full --stun '[STUN_IP1]:3478' --stun '[STUN_IP2]:3478' --stun '[STUN_IP3]:3478' --timeout 40 --rounds 5 --result ../reports/win-mac/macos-full.json 2>&1 | tee ../reports/win-mac/macos-full.log
```

`full` 复用实际 ICE UDP socket 顺序采样；证据足够时才调度受限预测候选。4 秒观察窗口内采样不完整则跳过预测，继续普通 ICE。`nat_profile` 日志中的 `kind="stable"` 只表示这批目的地的映射一致，完整 NAT 类型和过滤行为还需其他证据。采样数量、预测数量和最终连通路径分别记录；预测数量为零也可能正常直连。

### 正常 TURN 与 relay-only

两端填入 TURN 服务部署时提供的用户名和密码，仍通过环境变量传入。

Windows：

```powershell
$env:P2P_TURN_USER = Read-Host "TURN user"
$env:P2P_TURN_PASS = Read-Host "TURN password"
```

Mac：

```bash
IFS= read -r -p 'TURN user: ' P2P_TURN_USER
IFS= read -r -s -p 'TURN password: ' P2P_TURN_PASS
printf '\n'
export P2P_TURN_USER P2P_TURN_PASS
```

正常模式：双方在上面的 `p2p_peer` full 参数中加入 `--turn [TURN_IP]:3478`（放在 `2>&1 |` 日志管道之前），改用新的 room，并将结果和日志名改成 `windows-turn`、`macos-turn`。ICE 将按实际检查结果选择 direct 或 relay；配置 TURN 后出现 direct 也属正常结果。

再单独测强制中继：双方用新的 room，运行下面的 lite + TURN + `--relay-only`。这时预测关闭，所选本地候选应为 relay：

Windows：

```powershell
.\p2p_peer.exe --role offer --room $env:P2P_ROOM --signal "${SignalHost}:39001" --ca ..\certs\trusted-signal.crt --server-name $SignalName --mode lite --turn "[TURN_IP]:3478" --relay-only --timeout 40 --rounds 5 --result ..\reports\win-mac\windows-relay.json 2>&1 | Tee-Object -FilePath ..\reports\win-mac\windows-relay.log
```

Mac：

```bash
./p2p_peer --role answer --room "$P2P_ROOM" --signal "${SignalHost}:39001" --ca ../certs/trusted-signal.crt --server-name "$SignalName" --mode lite --turn '[TURN_IP]:3478' --relay-only --timeout 40 --rounds 5 --result ../reports/win-mac/macos-relay.json 2>&1 | tee ../reports/win-mac/macos-relay.log
```

TURN 服务须对双方开放其 UDP 监听端口与配置的 relay UDP 范围。使用本项目 `p2p_ice_server` 时，`--external` 设置实际对外地址，`--relay-begin`/`--relay-end` 与端口规则对应，凭据读取 `P2P_TURN_USER`/`P2P_TURN_PASS`。当前入口使用 UDP TURN。relay-only 的 TURN 鉴权或分配失败会保持未连接或以失败退出，不回退到 direct。

## 5. 判读结果与整理报告

命令结束后立即读取退出码：PowerShell 查看 `$LASTEXITCODE`，bash 执行 `echo "$?"`（上述会话已设 `pipefail`）。两端都满足下列条件才记为本次五轮会话通过：

| 记录 | 通过条件或含义 |
| --- | --- |
| 进程退出码 | 两端均为 `0` |
| 双方结果 JSON | `status="PASS"`、`echo_verified=5`、`completion_handshake=true` |
| 数据封装 | `encrypted_data="AES-256-GCM"` |
| `selected_pair` 日志、JSON `path` | `direct` 表示本次选中的候选对未使用 relay；`relay` 表示候选对有 relay |
| relay-only | 双方 `path="relay"`，双方 `local_candidate` 均含 `typ relay` |
| `stun_mapping_count` | 本端成功取得的映射采样数；full 三个有效目的地预期为 `3` |
| `prediction_candidates_added` | 加入 ICE 的预测候选数；结合 `nat_profile` 与最终候选判断 |

只看到 `selected_pair` 说明选到了候选对，还需双方五轮 Echo 和收尾握手。`direct` 结合测试拓扑解读：LAN 的 direct 只证明 LAN；异地 direct 才记录为该次异地网络通路。`relay` 证明该次中继通路。

若没有结果 JSON，先检查日志中的 `fatal`：TLS 名称/信任失败、token 不一致、房间密钥认证失败等前置错误可在写结果之前退出。只有一端等待时，先核对 room、角色和启动时间；TLS 成功后仍超时，再核对当前网络、peer 应用的 UDP 规则、STUN/TURN 可达性与 relay 范围。完整会话未通过时，保留两端原始结果和对应日志。

手动测试生成的 `reports/` 留在本机；仓库已忽略该目录，它不会自动回传到 CI。需要分享时，手动整理两端的 JSON、日志、`BUILDINFO.json`，并记录：系统版本、架构、Actions run 链接、同 LAN/热点/异地的拓扑、lite/full/relay-only 模式。私钥、PSK、信令 token 和 TURN 密码留在本机环境或服务配置中，分享报告时排除这些值。
