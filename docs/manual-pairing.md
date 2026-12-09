# 无信令服务器的手动配对

本模式用于两台不同网络的机器：只使用公网 STUN 和双方手动交换的临时配对码，不需要部署 `p2p_signal`，也不需要预先配置房间、信令 token 或 PSK。

默认使用 `stun.cloudflare.com:3478`。两端必须保持程序运行；程序会保留创建配对码时的同一个 ICE agent 和 UDP socket，并继续 STUN 保活。关闭程序后请重新生成配对码。

## 1. Windows 生成连接码

下载包含 `--manual` 的同一次 Actions 构建包，进入包的 `bin` 目录，在 PowerShell 执行：

```powershell
.\p2p_peer.exe --manual --role offer --stun stun.cloudflare.com:3478 --result manual-windows.json
```

等待 gathering 完成。程序输出一整块：

```text
-----BEGIN NATIVEP2P OFFER-----
...多行连接码...
-----END NATIVEP2P OFFER-----
```

复制从 BEGIN 到 END 的完整块，私下发送给 Mac 使用者。保留本窗口，等待回应码。Windows Terminal 可选中文本后用复制菜单或 `Ctrl+Shift+C`；直接 `Ctrl+C` 可能终止当前进程。

## 2. Mac 导入连接码并生成回应码

在 Mac 包的 `bin` 目录执行：

```bash
./p2p_peer --manual --role answer --stun stun.cloudflare.com:3478 --result manual-macos.json
```

出现 `Paste the full OFFER block` 后，粘贴 Windows 的完整 OFFER 块，在 END 行后按回车。连接码按真实的 64 列换行，复制时保留这些换行，避免终端的超长单行输入限制。

Mac 随后输出完整的 `BEGIN NATIVEP2P ANSWER` 到 `END NATIVEP2P ANSWER` 块。将这一整块私下复制回 Windows。

## 3. Windows 导入回应码

回到仍在运行的 Windows 窗口，粘贴 Mac 的完整 ANSWER 块，在 END 行后按回车。

Windows 开始 ICE 连接。两份配对码的会话、原始 OFFER hash 和 HMAC 必须匹配；其它会话的旧回应码会被拒收。

## 4. Mac 输入 go

确认 Windows 已导入回应码后，马上回到 Mac 窗口输入：

```text
go
```

按回车开始连接。这个确认点使程序不会在你复制回应码时提前启动 ICE 的连通性计时。复制阶段默认最多等待 600 秒；Windows 导入回应码后，Mac 应尽快输入 `go`，通常在十几秒内操作完成。

## 5. 判读双方结果

两端各完成默认五轮加密 Ping/Echo，再通过 UDP 完成重试式收尾确认和响应宽限。结果中应看到：

```text
"status":"PASS"
"manual":true
"path":"direct"
"echo_verified":5
"peer_ping_unique":5
"completion_handshake":true
"completion_linger_served":true
"same_ice_socket":true
```

两端进程均以 0 退出，才记为本次双机测试通过。`selected_pair` 仅证明找到了候选；完整结果还需要加密往返与收尾。实际路径也可能为 `relay`，前提是两端配置了可用的 TURN。

记录双方生成的 JSON、`BUILDINFO.json`、系统版本、网络拓扑及同一次 Actions run 链接。结果文件只包含连接状态和候选信息，不包含配对码。配对码是带临时密钥和 ICE 凭据的 bearer 邀请，任何拿到连接码的人都可能应答；只通过你信任的私下通道交换，不贴到公开群或 Issue。它不是实名证书身份，也没有 PFS。

## 参数与边界

- `--pairing-timeout 600`：复制配对码和 `go` 的等待窗口，15..1800 秒。
- `--gather-timeout 30`：等待候选收集，1..60 秒；DNS 仍受系统解析行为影响。
- `--timeout 60`：导入远端信息后，本程序的连接/消息等待窗口，3..300 秒。它不延长底层 ICE 的固定 PAC 计时。
- offer 端可设 `--rounds 5`；answer 从 OFFER 取得轮数。
- 手动模式当前使用普通 ICE，即 `--mode lite`；不会静默启用增强预测或 socket 池。
- `--no-stun --bind 127.0.0.1` 仅用于同机测试，不用于实际异地验证。
- 可选 `--turn HOST:PORT` 与环境变量 `P2P_TURN_USER` / `P2P_TURN_PASS` 提供中继；双方追加 `--relay-only` 可要求本地候选为 relay。
- STUN 能提供映射不等于任何 NAT 都可直连。双方都没有 TURN 时，直接 ICE 检查失败将以 FAIL 结束；不要把单次 STUN 查询成功当成这次双机已连通。

Mac 新下载程序如果再次出现未公证提示，按 [跨平台启动说明](cross-platform-test.md)对明确选中的程序进行确认。保持防火墙正常工作，按测试程序允许 UDP 通信。
