# 映射分类、受限预测与 epoch

策略模块位于 [punch.hpp](../include/p2p/punch.hpp) 和 [punch.cpp](../src/punch.cpp)，仅处理 C++17 内存数据。模块不创建 socket、不发包，也不安排定时器；会话入口负责采样、顺序、候选提交和取消时机。

## 映射输入与分类

`MappingSample` 包含 `server`、`ip`、`port`。`server` 是规范化后的 STUN 目的地身份，例如地址与端口组合，要求 1..255 个可见 ASCII 字节且不含空白。同一个目的地的不同标签应在调用前统一。

一批观察应来自同一个本地 UDP socket、相同网络条件和同一收集轮次。结构体不包含 socket 标识，该前提由调用者保证。输入顺序作为探测顺序：首次出现的目的地按输入次序加入端口序列，不按名称或端口排序。并行采样时应先按配置索引恢复顺序；当前会话入口采用串行采样。

`classify_mappings(samples)` 返回 `NatProfile`，包含 `kind`、`ip`、`stride`、`last_port` 和 `distinct_servers`：

| 输入 | 输出 |
| --- | --- |
| 少于 3 个不同有效目的地 | `Unknown` |
| 至少 3 个目的地，同 IP 且端口均相同 | `Stable` |
| 至少 3 个目的地，同 IP 且顺序端口差固定、非零 | `Linear`，附有符号 `stride` |
| 至少 3 个目的地，同 IP 且端口差不固定 | `Random`，`stride=0` |
| 目的地无效、IP 无效、零端口、地址混杂或重复观察冲突 | `Unknown` |

完全相同的重复目的地观察被忽略，不增加计数，也不移动 `last_port`。重复目的地的 IP 或端口变化使整批证据失效；无效重复值同样参与检查。IPv6 按解析字节比较，等价文本视为同地址；IPv4 与 IPv4-mapped IPv6 保持不同地址族。

`distinct_servers` 统计语法有效的目的地身份。有效但不足三目的地的 `Unknown` 保留第一个 IP 文本和最后一个首次目的地端口，供诊断使用；证据失效时清空 IP、端口与步长。文本分类为 `unknown`、`stable`、`linear`、`random`。

端口差在模 65536 空间中计算，并规范化到 `[-32767, 32768]`。例如 `65530, 65534, 2` 得到 `stride=4`，`6, 2, 65534` 得到 `stride=-4`。半空间差 `32768` 统一取正；该约定使输出确定，不额外推断实际分配方向。

`Stable` 描述本批目的地上的映射稳定性，不测量入站过滤行为。`Random` 表示观察不符合固定步长，不判断分配器内部算法。分类结果也不直接推导网络拓扑或 NAT 层数。

## 端口预测 API

```cpp
std::vector<uint16_t> predict_ports(const NatProfile& profile,
                                   const PredictionConfig& config,
                                   std::mt19937_64& rng);
```

| 配置项 | 默认值 | 有效范围 |
| --- | ---: | ---: |
| `linear_budget` | 50 | 1..50 |
| `random_budget` | 100 | 1..100 |
| `max_candidates` | 128 | 1..128 |

所有路径先验证配置，越界抛出 `std::invalid_argument`。输出数量受策略预算与 `max_candidates` 的较小值限制。

- `Unknown` 和 `Stable` 返回空集合，不消耗 RNG。
- `Linear` 从 `last_port + stride` 开始按模 65536 推进，最多 50 轮。预算按推进次数计，零端口、重复值和已观察的 `last_port` 仍消耗一轮，因此结果可少于预算。最后端口 65534、步长 1、预算 3 的结果是 `[65535, 1]`。
- `Random` 使用外部 `std::mt19937_64` 每次输出的高 16 位，排除零、`last_port` 与重复值，最多得到 100 个唯一端口。相同引擎状态得到相同结果；RNG 调用次数可多于结果数。

手工构造的 `Linear`/`Random` profile 要求有效数字 IP 和非零 `last_port`，`Linear` 还要求非零模步长；否则抛出 `std::invalid_argument`。函数不依据 `distinct_servers` 再次推断 profile 是否有充分观察，调用方须先完成验证。

profile 仅保留末端端口，预测因此只排除该端口和本次已生成集合。若业务需排除全部历史端口，应在候选提交前增加历史集合过滤。随机候选列表仍是同一会话的远端地址猜测；没有本地 socket 池、映射增殖或双方端口集合配对调度。可达性最终由 ICE 鉴权检查与提名确认。

## 主循环调度

`p2p_peer --mode full` 顺序收集同一 ICE UDP socket 的映射，最多 8 个 STUN 目的地。只有完整结束标记、观察数量匹配、至少 3 个有效目的地且 profile 地址与远端 srflx base 一致时，才考虑预测。4 秒窗口内缺失响应时将证据标记为不完整，跳过预测并继续普通 ICE。

主循环每 50ms 最多调用一次 `juice_add_remote_candidate` 提交预测候选；该间隔属于应用调度，实际 STUN 检查、重传和提名由 libjuice 管理。远端 `G` 先保存为应用状态，待预测全部提交或 epoch 被取消后，再设置远端 gathering done。

`--mode lite` 跳过采样增强调度；`--relay-only` 禁用预测，连接受 [relay-only pair 约束](libjuice-extension.md) 管理。

## 轮次令牌

`PunchEpoch` 初值为 1，奇数为活动轮次，偶数为取消状态；状态通过一个 64 位原子值维护。

| API | 行为 |
| --- | --- |
| `current()` | 读取当前状态 |
| `restart()` | 原子推进到新的奇数，返回新令牌，旧令牌全部失效 |
| `cancel()` | 活动奇数推进到下一偶数；已取消时保持不变 |
| `valid(token)` | 仅当令牌是奇数且等于当前状态时返回 true |

调用方入队时保存令牌，每次有副作用的回调或提交前再检查。校验只阻止未来动作，已开始的外部副作用由外层锁或串行队列协调。并发 restart/cancel 按原子顺序生效；restart 返回后仍可能立即被另一线程取消。固定宽度计数器完整回绕存在 ABA 生命周期限制。

## ICE 候选解析与生成

`parse_candidate(line)` 接受一行 `candidate:` 或 `a=candidate:`，可带单个尾部 LF/CRLF。输入上限 1024 字节，最多 64 个字段，空格或 TAB 分隔。内嵌换行、NUL、其他控制字符和非 ASCII 字节解析失败。

| 字段 | 约束 |
| --- | --- |
| foundation | 1..32 个字母、数字、`+` 或 `/` |
| component | 十进制文本至多 5 位，值必须为 1 |
| transport | 仅 UDP，忽略大小写，返回统一 `UDP` |
| priority | 至多 10 位十进制，值 1..4294967295 |
| address | 数字 IPv4/IPv6；无方括号、zone ID、DNS 或 mDNS |
| port | 至多 5 位十进制，值 1..65535 |
| type | `host`、`srflx`、`prflx` 或 `relay` |

IPv4 使用四个十进制八位组，排除多余前导零。IPv6 支持压缩、大小写十六进制及尾部 IPv4。语法检查不判断公网路由或实际可达性。

扩展字段必须为完整 key/value 对。重复键、再次出现 `typ`、UDP 上的 `tcptype`、无效数字扩展以及不完整的 `raddr/rport` 对均解析失败。已知 related address 要求数字 IP；related port 为 0..65535，但 `rport 0` 仅在成对 `raddr` 为全零 IPv4/IPv6 地址时接受。主候选端口始终非零。未知但完整的 ASCII 扩展对可解析，当前 `IceCandidate` 不保留扩展。

`predicted_candidate(base, port, index)` 仅接受 component 1、数字 IP、UDP、非零 priority 和非零端口的 srflx base；预测端口也须非零，否则抛出 `std::invalid_argument`。输出例如：

```text
a=candidate:basep0 1 UDP 1677754367 198.51.100.7 40004 typ srflx
```

foundation 使用原前缀加 `p<index>`，必要时截短到总长 32 字节；地址和 component 保持不变，transport 规范化为 UDP。优先级为 `(100u << 24) | (local_preference << 8) | 255u`，其中 `local_preference = 127 - min(index, 127)`。该固定类型偏好不保证低于任意手工输入的 base 优先级。

## 测试

[策略测试](../tests/punch_tests.cpp) 由 `p2p_tests` 调用，覆盖三目的地门槛、重复与冲突、观察顺序、正负步长、回绕、短周期、预算、RNG、epoch、IPv4/IPv6、候选扩展、长度和整数边界。此组测试只处理内存数据；真实 socket 与非空预测接入由 [集成脚本](../scripts/integration.py) 和 [预测测试对端](prediction-fixture.md) 验证。
