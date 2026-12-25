# libjuice 同 socket 与 relay-only 扩展

NativeP2P 使用固定版本 libjuice **v1.7.0**，上游提交为 `5948a4162d37bc213d6051b67ee2876ccc5a99a6`。本地扩展复用其 ICE UDP socket、STUN 调度和候选对路径，实现映射观察及初始化 relay-only 策略。

公有扩展头为 [juice_ext.h](../third_party/libjuice/include/juice/juice_ext.h)，实现为 [juice_ext.c](../src/juice_ext.c)，内部接入点位于 [agent.c](../third_party/libjuice/src/agent.c)、[agent.h](../third_party/libjuice/src/agent.h) 和 [ice.h](../third_party/libjuice/src/ice.h)。依赖固定提交的私有结构和锁约定，升级 libjuice 时须重新审阅并重测。上游版权头、MPL-2.0 许可和修改源码均保留；详见 [第三方声明](../THIRD_PARTY_NOTICES.md)。

## Windows 双栈地址

Windows 在双栈套接字上会以 IPv4 映射地址返回 IPv4 网卡。[udp.c](../third_party/libjuice/src/udp.c) 在本地地址过滤及去重前将其还原为 IPv4，避免 IPv6 前缀去重把所有 IPv4 接口和 `::1` 合并。Windows 回归测试在同一台主机上对照 IPv4 和双栈的候选收集结果。

## 映射观察 API

```c
typedef void (*p2p_juice_mapping_cb)(const char *server_host, uint16_t server_port,
                                    const char *mapped_ip, uint16_t mapped_port,
                                    void *user);

int p2p_juice_probe_stun(juice_agent_t *agent, const char *numeric_host,
                       uint16_t port, p2p_juice_mapping_cb cb, void *user);
```

调用方先完成 `juice_gather_candidates(agent)`，并串行化 gather、probe 与 destroy。connection 尚未创建，或状态仍为同步 GATHERING 时，返回 `JUICE_ERR_NOT_AVAIL`；普通服务器异步解析是否完成不影响该调用前提。

`numeric_host` 只接受无方括号、zone suffix 或嵌入端口的数字 IPv4/IPv6，直接通过 `inet_pton` 解析，不调用 DNS。空串、过长地址、hostname、unspecified address、零端口及 NULL agent/callback 为无效参数；user 可为 NULL。

IPv4-mapped IPv6 在扩展中归一化为 IPv4，以二进制 UDP 地址和端口去重。若目标在调用时已存在 SERVER entry，返回 IGNORED，不替换 callback/user、不追加发送，也不补发已有映射。普通 hostname 若稍后才解析到同 endpoint，仍保留其原注册和 keepalive 流程；需统一去重时可只使用本扩展依次提交数字端点。

| 返回值 | 含义 |
| --- | --- |
| `JUICE_ERR_SUCCESS` | 探测已排队，不保证收到响应 |
| `JUICE_ERR_INVALID` | agent、地址、端口、callback 或并发模式无效 |
| `JUICE_ERR_NOT_AVAIL` | gathering 尚未准备好 connection |
| `JUICE_ERR_IGNORED` | 相同 UDP 目的地已有 SERVER entry |
| `JUICE_ERR_AGAIN` | 8 条终身配额、SERVER 容量或 entry 数组已满 |
| `JUICE_ERR_FAILED` | 内部状态异常或 connection 唤醒失败；新增条目已回滚 |

每个 agent 一生最多接收 8 个 custom probe，成功、失败及超时条目都保留，不循环回收配额。锁内返回路径统一释放 connection 锁；唤醒失败时回滚新增 entry，不消耗配额。

## 发送路径与总预算

扩展在既有 entry 数组内创建 SERVER 条目和随机 transaction ID，调用 `agent_arm_transmission`、`conn_interrupt`。实际发送沿用：

```text
agent_bookkeeping
  -> agent_send_stun_binding
  -> agent_direct_send
  -> conn_send
  -> 当前 connection 后端的 UDP socket
```

POLL/THREAD 模式使用该 agent 的 ICE UDP socket，MUX 模式使用已承载该 agent 的 registry UDP socket。扩展不另建采样 socket；connection 的唤醒设施也不承担映射采样。

重传使用固定版本的 SERVER 参数：首次请求加最多 5 次重传，每条最多 6 个 Binding 请求，8 条终身探测最多 48 个请求。发送受 `STUN_PACING_TIME=50ms` 调度；无响应的典型超时为约 23.5 秒加排队延迟。custom probe 成功后不启动周期 keepalive，失败/超时不产生映射回调。

custom probe 不参与原 gathering-done 的 pending 判断，也不重开已结束的 gathering。普通 STUN/TURN entry 继续使用原 keepalive 与完成流程。应用的 4 秒观察窗口独立于此重传生命周期：窗口结束后停止使用本轮迟到观察，并不表示底层事务已经超时。

## 响应校验与回调生命周期

接收沿用 STUN parser、transaction ID 查找与 dispatch。一次 custom Binding success 只有同时满足以下条件才上报：

1. transaction ID 对应该 pending entry，且尚未过期。
2. 从注册的直接 UDP 源 IP 和端口到达，不经 TURN relayed 路径。
3. mapped record 为长度正确的 IPv4/IPv6 UDP 地址，地址非 unspecified，端口非零。
4. 数字地址格式化成功，且该 entry 尚未上报。

缺失有效 mapped address 的 success 被丢弃，继续既有重传预算。重复响应、错误源、错误 ID、其他 method 及成功/失败/超时后的迟到响应不产生新观察。上报前仍执行原有 local reflexive candidate 添加，候选去重或容量满不妨碍有效响应本身产生映射观察。

server_host 与 mapped_ip 都是数值 IP 文本，不含方括号或端口；两个字符串仅在回调期间有效，接收方须立即复制。

**回调位于 connection 线程，且持有 agent 锁。回调只复制到有界队列并迅速返回；不要调用任何 juice API，也不要等待正在使用 juice API 的线程。callback/user 的生命周期至少覆盖 `juice_destroy` 返回。**

应用在锁外消费队列、决定策略和写日志。entry 位于固定数组，callback/user 不指向临时输入；普通 entry 初始化时清零 custom 字段。

## relay-only 初始化 API

```c
int p2p_juice_set_relay_only(juice_agent_t *agent, bool enabled);
```

在 `juice_create` 后、gather 和安装远端 description/candidate 之前调用，与初始化 API 串行。默认 false；在上述边界前可再次设置。

- NULL agent 返回 `JUICE_ERR_INVALID`。
- connection 已建立、state 离开 DISCONNECTED 或已有 candidate pairs，返回 `JUICE_ERR_FAILED`，原策略不变。
- 设置成功返回 `JUICE_ERR_SUCCESS`；gather 开始后策略固定。

检查既有 pairs 可避免先装入直连候选、再开启策略时遗留未受约束的 pair。

约束在 `agent_add_candidate_pair` 的入口执行，早于 pair 创建、发布、排序和 entry 注册：

```c
if (agent->relay_only &&
    (!local || local->type != ICE_CANDIDATE_TYPE_RELAYED || !remote ||
     remote->transport != ICE_CANDIDATE_TRANSPORT_UDP))
    return 0;
```

该固定版本中的 NULL local 表示普通直连 pair；显式 host/srflx/prflx local 也跳过。remote 非 UDP 同样跳过，防止为 ICE-TCP remote 建立直连连接。跳过返回成功，调用方继续尝试本地 TURN 候选。

远端 description/candidate、经正常 STUN 鉴权学习的 remote prflx，以及后到的本地 relay candidate，均经过同一 pair 入口。remote 可以是 prflx，但 pair 的 local 必须为 relay。所选 pair 的检查和数据使用对应 TURN entry，沿用原 TURN Send Indication/ChannelData、credentials、MESSAGE-INTEGRITY、角色冲突、提名和 consent 路径。

无可用 TURN 分配时，没有合格 pair，会话失败或保持未连接，不回退到直连。应用交换层可额外过滤候选，实际路由约束由 pair 策略保证。

relay-only 约束检查与应用数据的 pair 路由；普通 STUN gathering 和显式 mapping probe 仍可直接访问 STUN endpoint。它不是禁止所有直接 STUN 数据报的开关。`p2p_peer --relay-only` 另外关闭应用预测。

## 容量与构建

`ICE_MAX_CANDIDATES_COUNT` 默认为 128，允许统一编译覆盖，下限为 4。它限制每份 local/remote description 的总候选数，为预测与实际候选共同提供空间，不是在任意既有候选数外另加 100。

| 数组或配额 | 默认容量 |
| --- | ---: |
| local / remote candidates | 各 128 |
| host / peer-reflexive candidates | 各最多 16 |
| candidate pairs | 384 |
| 普通配置 STUN records | 2 |
| custom probes | 8，agent 终身配额 |
| SERVER entries 总量 | 10 |
| TURN entries | 2 |
| STUN entries 总数组 | 396 |
| 每个 TURN state 的 map | 128 |

普通 SERVER、custom probe、TURN 和 pair 注册均在递增 entry 数前检查数组边界。pair 路径在发布前检查 entry 容量，避免留下没有对应检查条目的 pair。

修改宏会同时扩大 description、pair、ordered-pair、entry 和 TURN maps，所有 libjuice 翻译单元及扩展须使用相同定义并统一重编译。实际结构体尺寸由目标 ABI 与编译器决定。

扩展编译进现有 juice target，使用其私有 include 目录；调用方通过 `<juice/juice_ext.h>` 使用接口，C linkage 和 JUICE_EXPORT 沿用上游约定。公有 `JUICE_MAX_SDP_STRING_LEN=4096` 不随总候选容量增大，完整大 SDP 需要足够的输出缓冲，当前应用使用 trickle 交换。

## 验证契约

[ICE 测试](../tests/ice_tests.cpp) 和 [独立进程联调](../scripts/integration.py) 应按以下条件验收：

| 场景 | 核对项 |
| --- | --- |
| 三个本机 STUN 目的地 | 观察来自同一 ICE UDP 源端口 |
| 重复 probe | 返回 IGNORED，不新增条目或重发 |
| 配额 | 前 8 条可排队，第 9 条返回 AGAIN |
| 响应错误与重复 | 错误 ID/源地址、无效 mapped 和重复 success 不额外回调 |
| relay-only 初始化 | 默认关闭；gather 或已有 pairs 后 setter 失败且策略不变 |
| relay-only 成功 | 双方完成数据交换，所选本地候选均为 `typ relay` |
| TURN 鉴权失败 | 会话失败或未连接，没有 direct fallback 或假 PASS |
| 普通模式回归 | 普通 ICE、STUN、TURN 与 consent 路径继续工作 |

编译检查验证接口和布局一致性，真实同 socket 与 relay-only 行为以网络测试为准。运行方法和生成结果位置见 [README](../README.md)。
