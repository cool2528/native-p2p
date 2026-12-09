# 无信令服务器的手动配对

本模式用于两台不同网络的机器：只使用公网 STUN 和双方手动交换的临时配对码，不需要部署 `p2p_signal`，也不需要预先配置房间、信令 token 或 PSK。

默认使用 `stun.cloudflare.com:3478`。两端必须保持程序运行；程序会保留创建配对码时的同一个 ICE agent 和 UDP socket，并继续 STUN 保活。关闭程序后请重新生成配对码。

## 1. Windows 生成连接码

下载包含自动等待的 0.2.0 或更新的同一次 Actions 构建包，进入包的 `bin` 目录。先执行 `p2p_peer --version`，应显示 `NativeP2P 0.2.0 (manual-auto, ice-diagnostics, stun-test)`；旧包需要手动 `go`，不要混用。Windows 在 PowerShell 执行：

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

## 4. Mac 自动等待 Windows

新版 Mac 输出 ANSWER 后自动等待，不需要输入 `go`。将 ANSWER 复制给 Windows 即可；即使复制耗时超过原来的约 40 秒 ICE 计时和 60 秒应用数据窗口，Mac 仍在本次配对的有界等待窗口内保持原 socket 与 STUN 保活。

Windows 导入 ANSWER 后开始检查；Mac 收到首个认证并符合格式的加密应用包后，才进入数据阶段并开始 `--timeout` 窗口。复制/等待默认最多 600 秒。只有需要复现旧流程时，才在 answer 命令追加 `--wait-go`。

等待阶段输入 `q` 或 `quit` 并回车可退出；终端 EOF 不会让已经开始的配对流程提前退出。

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

## 查看失败诊断

程序每 5 秒输出一次 `ice_diagnostics`，并把最终快照写入结果文件的 `check_diagnostics`。这些计数不含配对码、PSK、ICE 密码或包内容。

| 字段 | 实际含义 |
| --- | --- |
| `check_send_attempts` / `check_send_errors` | CHECK Binding 请求发送操作的尝试/错误次数；TURN 权限等辅助步骤可导致发送操作在内层请求上网之前失败。系统接受发送不等于对端收到。 |
| `network_unreachable_errors` | 上述发送操作返回网络不可达错误的次数，Windows 对应 10051；包括保留原 errno 的 TURN 辅助失败路径。 |
| `binding_requests_received` / `binding_requests_authenticated` | agent 收到并解析出的 Binding request，以及通过认证的数量；涵盖整个 agent，不只某个已选择的 peer。 |
| `check_responses_received` / `check_responses_authenticated` | 匹配 CHECK 事务的回应及经真实完整性、来源和有效事务检查确认的回应，不包括普通 STUN 服务器映射回应。 |
| `binding_auth_failures` | Binding 认证失败观测；可包含错误凭据或缺少完整性保护。 |
| `candidate_pairs` / `failed_candidate_pairs` | 实际候选 pair 总数及当前失败数。 |
| `pac_timeout_ms` / `local_port` | 本 agent 的实际 PAC 配置及原 ICE socket 的 HOST 端口。 |

`0` 个认证成功检查并不等于网卡绝对没收到 UDP；畸形包、无关流量或未匹配事务不计为有效 CHECK。没有选中路径时，结果中的 `failure_reason` 只描述观测，例如 `no_authenticated_check_response_observed`，不直接给 NAT 类型或防火墙结论。将双方 `runtime_version`、`manual_connecting` 后的计数和最终 JSON 一起用于定位；配对码无需作为诊断日志发送。

## 参数与边界

- `--pairing-timeout 600`：复制配对码、自动 answer 等待对方的窗口，15..1800 秒；同样用于自动 answer 的单 agent PAC 配置。
- `--gather-timeout 30`：等待候选收集，1..60 秒；DNS 仍受系统解析行为影响。
- `--timeout 60`：offer 导入回应后的连接/数据窗口，或 answer 收到首个有效加密应用包后的数据窗口，3..300 秒。offer 的默认 PAC 仍约 40 秒；自动 answer 配置独立等待窗口，其他 peer 和全局默认保持原值。
- offer 端可设 `--rounds 5`；answer 从 OFFER 取得轮数。
- 手动模式当前使用普通 ICE，即 `--mode lite`；不会静默启用增强预测或 socket 池。默认 `--bind 0.0.0.0` 仅采集 IPv4；显式传 `--bind ::` 可选择双栈。
- `--no-stun --bind 127.0.0.1` 仅用于同机测试，不用于实际异地验证。
- 可选 `--turn HOST:PORT` 与环境变量 `P2P_TURN_USER` / `P2P_TURN_PASS` 提供中继；双方追加 `--relay-only` 可要求本地候选为 relay。
- STUN 能提供映射不等于任何 NAT 都可直连。双方都没有 TURN 时，直接 ICE 检查失败将以 FAIL 结束；不要把单次 STUN 查询成功当成这次双机已连通。

Mac 新下载程序如果再次出现未公证提示，按 [跨平台启动说明](cross-platform-test.md)对明确选中的程序进行确认。保持防火墙正常工作，按测试程序允许 UDP 通信。
