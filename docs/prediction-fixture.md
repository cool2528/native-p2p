# 预测入口测试对端

`p2p_prediction_fixture` 是本机专用的 C++17 answer 测试对端，源码为 [prediction_peer_fixture.cpp](../tests/prediction_peer_fixture.cpp)。它用人工线性映射 profile 驱动真实 `p2p_peer` 执行 `G → predict → add → finalize`，随后完成真实环回 ICE 和双向五轮加密消息交换。

人工构造的部分是映射序列，实际网络部分仅发生在本机 `127.0.0.1`。该测试验证主入口的非空预测路径，不模拟路由器、对称 NAT 或 CGNAT，也不用于表述公网 NAT 成功率。

## 调用约定

[集成脚本](../scripts/integration.py) 选择端口 P，保留 `P-3`、`P-2`、`P-1` 的三个静默 UDP socket，并将 P 留给测试对端的真实 ICE socket。CLI 接受 P 为 4..65535，脚本实际选择大于等于 1028 的端口组。三个静默 socket 持续保留到双方进程退出。

双方使用相同环境变量：

- `P2P_ROOM_KEY`：64 个十六进制字符的房间 PSK。
- `P2P_SIGNAL_TOKEN`：与本机 broker 一致的 token，可按 broker 本机规则为空。

独立调用模板如下，端口组仍应由测试工具提前保留：

```text
p2p_prediction_fixture --signal 127.0.0.1:SIGNAL_PORT --plain --room ROOM --ice-port P --result FIXTURE_RESULT_FILE
p2p_peer --role offer --signal 127.0.0.1:SIGNAL_PORT --plain --room ROOM --bind 127.0.0.1 --mode full --linear-budget 1 --rounds 5 --timeout 18 --result MAIN_RESULT_FILE
```

fixture 固定为 answer、五轮、15 秒会话 deadline。信令 host 仅接受 `127.0.0.1`，始终使用本机 plain 通道，`--plain` 是显式调用标记；ICE bind 固定为 `127.0.0.1`，本地端口范围起止都为 P。CLI 仅支持 `--signal`、`--plain`、`--room`、`--ice-port`、`--result` 和 `--help`。

## 协议与候选顺序

fixture 复用 `make_hello`、`NPH1` 房间认证、`SessionCipher`、wire reader/writer 和 JSON 工具。READY 后验证 offer nonce，以 `SessionCipher(psk, offer_nonce, answer_nonce, room, false)` 建立方向密钥。channel 0 承载应用信令，channel 1 承载 ICE 数据，AEAD 消息 magic 为 `NPP1`。

以下信令都先经 channel 0 加密；整数为大端序，text 带 u16 长度：

| 顺序 | 动作 | 内容 |
| --- | --- | --- |
| 1 | 发送 D | `text SDP(max 4096)`，在 gather 前只包含 ice-ufrag 与 ice-pwd |
| 2 | 本地 gather | 等待真实 `127.0.0.1:P` host candidate 和 gathering-done |
| 3 | 发送 C | 人工 srflx `127.0.0.1:P-1`，related 字段为 `raddr 0.0.0.0 rport 0` |
| 4 | 发送 M | index=0、server=`fixture-one`、ip=`127.0.0.1`、port=P-3 |
| 5 | 发送 M | index=1、server=`fixture-two`、同 IP、port=P-2 |
| 6 | 发送 M | index=2、server=`fixture-three`、同 IP、port=P-1 |
| 7 | 发送 G | complete=1、expected_count=3 |

候选 text 上限 1024 字节，M 的 server 上限 80、IP 上限 64。真实 P 不通过 D/C/M 信令发送。主入口依据顺序样本得到 `Linear`、stride=1、last_port=P-1，`--linear-budget 1` 只生成 P 并交给 libjuice 检查。

fixture 自身不调用预测器，不创建采样 socket，也不自行发送或解析 STUN。

## 保证预测路径被实际使用

收到主入口 D 时，fixture 要求 description 不含 candidate 行，只将 ICE credentials 装入 agent。收到的 C 先做语法检查，再留在最多 128 条的 buffer，整个测试期间都不调用 `juice_add_remote_candidate` 安装这些地址。

因此，fixture 在收到主入口向 P 发起的真实检查前，没有可主动检查的对端候选。libjuice 正常验证 ufrag 和 MESSAGE-INTEGRITY 后，学习远端 peer-reflexive 候选，并完成响应、triggered check 与提名。

fixture 要求实际状态为 CONNECTED/COMPLETED，所选本地地址和端口为 `127.0.0.1:P`，远端地址也为 `127.0.0.1`、类型为 `prflx`。收到主入口 G 后，仍等待 credentials 安装及真实 ICE connected，再调用 `juice_set_remote_gathering_done`，避免空 checklist 提前结束。

主入口的 finalize 同样位于预测候选提交完成或 epoch 取消之后，顺序由 [会话入口](../src/peer_main.cpp) 实现；预测生成和取消语义见 [策略设计](punch-design.md)。

## 数据交换与收尾

```text
Ping: u8 1, u32 id, text payload(max 128)
Echo: u8 2, u32 same_id, text same_payload
F/A:  u8 'F'/'A', u32 rounds=5  (channel 0 encrypted signaling)
```

fixture 的会话 payload 为 `fixture` 加 answer nonce 前 8 字节的十六进制文本，id 为 0..4。每 180ms 重发尚未确认的最小 id，每次重新 seal，使用新的 AEAD 序列号；Echo 校验 payload 与已发送 id，并按 id 去重。收到对端 Ping 时分别记录 unique id 和总包数，重复 id 的 payload 须相同。

回调只复制事件入队，Echo 由主循环在真实 connected 后发送。收到五个自身 Echo、五个对端 unique Ping、清空 Echo queue、发送人工 G 并设置 remote gathering done 后，才发送 F(5)。收到对端 F 回 A，收到自身 F 的 A 后保留 300ms 收尾时间。完成握手后收到 broker PEER_LEFT 可正常结束。

## 结果与断言

成功退出码为 0，错误或 deadline 未完成为 1。正常和异常路径均向 `--result` 写单行 JSON，并记录 `fixture_result` 日志；结果写入失败也返回非零。

成功对象的主要字段如下：

```json
{
  "status": "PASS",
  "role": "answer",
  "synthetic_mapping_profile": true,
  "real_loopback_ice": true,
  "exitsuccess": true,
  "exit_success": true,
  "exit_code": 0,
  "received_echo": 5,
  "echo_verified": 5,
  "peer_ping_unique": 5,
  "parent_candidates_installed": 0,
  "real_host_candidate_signaled": false,
  "credentials_only_sdp": true,
  "remote_ice_finalized": true,
  "completion_handshake": true
}
```

其中 `parent_candidates_installed` 是保留的 JSON 字段名，表示主入口发来的候选安装数量。附带字段还包含 `ice_port`、实际 selected candidates、`parent_candidates_buffered`、总 Ping 包数、被丢弃的数据包数和错误文本。

集成断言联合检查双方退出码、双方五轮 Echo、主入口线性分类、`prediction_candidates_added=1`、完成握手，以及 fixture 的人工映射标记、真实环回标记和候选安装数为 0。fixture 内部还校验所选 pair 的真实 P 与远端 prflx。单独的人工 profile 或单端 PASS 不替代这些联合条件。

## 资源生命周期与运行

Inbox 先于 agent 构造，agent 同步析构停止回调后才销毁 userdata；正常结束显式 `agent.reset()`。回调队列上限为 1024 个事件及 2MiB 内容，数据回调上限为 1200 字节，超限进入失败路径。cipher 和 signaling 操作限于主线程。

按 [README 的集成命令](../README.md) 运行即可自动安排端口和对端进程。测试结果随该次运行生成到 `reports/verified-run/results.json` 及各端 JSON/日志，属于忽略的本地生成物。
