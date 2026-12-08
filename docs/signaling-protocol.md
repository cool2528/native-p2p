# NativeP2P 信令协议 v1

信令运行于 TCP + TLS，服务端 broker 负责双人房间与帧转发。外层控制使用 `P2PS`，端点认证使用 `NPH1`，认证后的应用信令使用 `NPP1` AEAD 封装。broker 终止 TLS，读取 HELLO 与控制状态；配对后的应用 payload 按不透明字节串转发。

API 定义见 [signaling.hpp](../include/p2p/signaling.hpp)，实现见 [signaling.cpp](../src/signaling.cpp)。消息认证、密钥派生和 AEAD 头见 [架构文档](architecture.md)。

## 公共 API 与线程约定

| API | 作用 |
| --- | --- |
| `SignalChannel(Config)` | 建立连接并完成可选 TLS 握手 |
| `send(payload)` | 发送一个有界长度帧 |
| `receive(timeout_ms)` | 收到完整帧返回 payload，帧间超时返回 `std::nullopt` |
| `close() noexcept` | 幂等关闭，由析构兜底 |
| `make_hello(room, role, token)` | 生成首个控制 payload，参数无效时抛 `std::invalid_argument` |
| `is_ready(frame)`、`is_error(frame)` | 严格判断控制帧 |
| `error_message(frame)` | 读取有效 ERROR 文本，非 ERROR 返回空字符串 |
| `run_broker(BrokerConfig)` | 运行单线程非阻塞服务，正常定时结束返回 0 |

一个 channel 的构造、send、receive、close 和析构属于同一个 I/O 线程；其他线程通过该线程的消息队列提交工作。SSL 对象串行调用，channel 不支持并发读写或跨线程 close。

`SignalChannel::Config` 的默认值为 host=`127.0.0.1`、port=`39001`、plain=`false`、timeout_ms=`10000`，CA 文件和 server_name 为空。连接/发送超时的有效范围为 1..300000ms。TCP connect 和 TLS handshake 共用构造时的截止时间；系统 DNS 查询耗时由宿主解析器管理，固定测试可使用数字地址。

`receive` 要求非负等待值，`0` 只尝试当前可读数据。读到新帧第一个字节后，改用固定 5 秒整帧截止时间，覆盖长度头和 payload，后续字节不延长它。帧间等待即使较短，已开始的帧仍按该截止时间组装。EOF、超长帧、半帧超时或 I/O 错误抛 `std::runtime_error` 并关闭 channel。ERROR 控制帧是正常接收结果，调用方每次收帧都应检查。

`send` 在网络 I/O 前验证长度，整帧发送使用 Config.timeout_ms；发送错误后关闭连接，不在同一连接重试该应用帧。

## 外层长度帧

所有整数字段均为无符号大端序，无额外终止符：

| 字段 | 字节数 | 含义 |
| --- | ---: | --- |
| payload_length | 4 | u32BE，范围 0..65536 |
| payload | payload_length | 控制帧或应用 payload |

零长度应用帧有效。读端先凑齐 4 字节头，在分配 payload 前检查长度。一个外层帧对应一个完整 payload。

`50 32 50 53 01`（ASCII `P2PS`、version=`1`）为 broker 保留前缀。首个 HELLO 之后，应用发送以这五字节开头的 payload 会触发 `RESERVED_CONTROL`。

## HELLO

HELLO 必须是连接的首个 payload：

| payload 偏移 | 长度 | 内容 |
| ---: | ---: | --- |
| 0 | 4 | `50 32 50 53`，ASCII `P2PS` |
| 4 | 1 | version=`01` |
| 5 | 1 | type=`01` |
| 6 | 1 | role：`01` offer，`02` answer |
| 7 | 2 | room_length，u16BE |
| 9 | 2 | token_length，u16BE |
| 11 | room_length | room ASCII 字节 |
| 11 + room_length | token_length | server token 原始字节 |

总长度严格等于 `11 + room_length + token_length`。room 长度为 1..128 字节，仅接受 ASCII `[A-Za-z0-9._-]`，大小写敏感；`make_hello` 的 role 文本严格为 `offer` 或 `answer`。token 为 0..1024 字节，API 支持嵌入 NUL，CLI 沿用环境变量字符串语义。

token 等长时使用 `CRYPTO_memcmp` 比较，错误文本和 broker 日志不回显 token。broker token 只决定信令服务准入，房间 PSK 由端点另行验证。

`make_hello("r", "offer", "t")` 加上外层长度头后精确为：

```text
00 00 00 0d 50 32 50 53 01 01 01 00 01 00 01 72 74
```

## READY

`is_ready` 只接受精确 6 字节 payload：

```text
50 32 50 53 01 02
```

带外层长度头：

```text
00 00 00 06 50 32 50 53 01 02
```

同房间的 offer 与 answer 都通过 HELLO 后，broker 各排入一个 READY，再发送此前暂存的应用帧。单方可提前发送有界应用帧，等待另一角色加入；`p2p_peer` 的正常流程为 HELLO → READY → 房间认证 → 加密应用信令。

## ERROR

| payload 偏移 | 长度 | 内容 |
| ---: | ---: | --- |
| 0 | 5 | `50 32 50 53 01` |
| 5 | 1 | type=`03` |
| 6 | 2 | message_length，u16BE，范围 1..240 |
| 8 | message_length | 可打印 ASCII，范围 `20..7e` |

总长度须精确匹配。无效格式的 `is_error` 为 false，`error_message` 返回空字符串。错误文本为固定代码，不回显 room、token、payload 或私钥。

`AUTH_FAILED` 的完整线上帧：

```text
00 00 00 13 50 32 50 53 01 03 00 0b
41 55 54 48 5f 46 41 49 4c 45 44
```

| 代码 | 含义 |
| --- | --- |
| `BAD_HELLO` | 首帧、版本、字段长度、角色或 room 格式错误 |
| `AUTH_FAILED` | broker token 不匹配 |
| `DUPLICATE_ROLE` | 当前 room 的对应角色已占用，既有会话继续 |
| `ROOM_LIMIT` | 活动 room 数达到上限 |
| `QUEUE_LIMIT` | 任一队列帧数或字节预算将达到上限 |
| `HELLO_TIMEOUT` | accept 后 5 秒内未完成 TLS handshake 与 HELLO |
| `IDLE_TIMEOUT` | 60 秒没有完整入站帧 |
| `FRAME_TIMEOUT` | 半帧总时间达到 5 秒 |
| `RESERVED_CONTROL` | HELLO 后使用了控制保留前缀 |
| `PEER_LEFT` | 对端断开或失败，room 已清理 |
| `ROOM_STATE` | 内部 room 状态不完整，连接被清理 |
| `CONNECTION_ERROR`、`WRITE_TIMEOUT` | 连接或写入失败，客户端也可能只观察到 EOF |

错误通知采用有界尽力发送。TLS 握手未完成、socket 已失效、TLS fatal error、全局队列已满或 250ms 关闭窗口到期时直接关闭；客户端应同时处理 ERROR 与 EOF/I/O 异常。达到 max_clients 后，新 socket 直接关闭。

## 房间生命周期与容量

broker 使用单线程非阻塞 accept/read/write pump，每轮限制 accept 和每连接 I/O 次数，轮询等待上限为 20ms，并在迭代及处理下一连接前重查截止时间。

| 资源 | 限制 |
| --- | --- |
| `BrokerConfig.max_clients` | 默认 16，范围 1..48；含握手中、已加入和待关闭连接 |
| 活动 room | 最多 16，每 room 一个 offer 和一个 answer |
| listen backlog | 请求 32，实际值受宿主内核约束 |
| 单连接 outgoing + held | 严格小于 128 帧且小于 256KiB，即最多 127 帧 / 262143 字节 |
| 全局 outgoing + held | 严格小于 512 帧且小于 1MiB，即最多 511 帧 / 1048575 字节 |
| 入站缓冲 | 每连接最多一帧 staged buffer，另有固定 4096 字节读缓冲 |
| 握手与首个 HELLO | accept 起 5 秒 |
| 半帧 | 第一个字节起 5 秒 |
| 队首写帧 | 从排入 outgoing 起 5 秒 |
| 入站完整帧空闲 | 60 秒 |

队列字节包括 4 字节长度头，整帧在完全发送前持续计入额度。READY/ERROR 同样计入额度。

已注册参与者断开、超时或遇协议/队列错误时，先删除整个 room，清空双方暂存，再尽力通知对端并关闭。closing 连接不再解析和转发新 payload。同名 room 的新连接使用新的连接 ID 与队列，旧消息不会流入新会话；不同 room 之间没有转发路径。

`run_seconds` 默认 60，范围 1..86400。达到单调时钟截止时间后结束 pump、清空 room/队列并关闭 socket，正常停止返回 0。

## TLS 与地址规则

TLS 默认开启，最低 TLS 1.2，验证证书链及预期 DNS hostname/IP；关闭压缩和 renegotiation。server_name 非空时用它验证证书，host 仍决定 TCP 目的地。DNS 名称设置 SNI，数字 IP 使用 IP SAN 验证且不发送 IP SNI。

显式 ca_file 加载 PEM CA bundle；为空时使用 OpenSSL 默认信任路径，Windows 另外加载 `org.openssl.winstore:` ROOT store。加载失败、不可信根、名称不匹配或过期证书使连接失败。Windows store 单独附加的覆盖属性不等同于证书内的 X.509 扩展；需要固定信任集合时可显式提供 CA 文件。

plain 仅接受精确 `127.0.0.1`、`::1` 或 `localhost`；localhost 固定连接 `127.0.0.1`。其他地址在连接或监听前校验失败。broker bind 接受数字 IPv4/IPv6 或 localhost，非上述环回名称要求 TLS 和非空 token。

Windows socket 初始化由 RAII 管理。POSIX send 使用 `MSG_NOSIGNAL`，TLS 走项目 socket BIO；WANT_READ/WANT_WRITE 重试保持原始缓冲与长度。平台分支存在不代表对应平台已完成运行验证。

## 端点认证与应用信令

READY 后双方交换 69 字节 `NPH1` 认证 hello，HMAC 域为 `native-p2p-hello`，绑定房间、角色与发送方随机 nonce。验证成功后以 `native-p2p-v1` 为 HKDF context 前缀，构建 `SessionCipher`。完整密钥和 `NPP1` 布局见 [架构文档](architecture.md)。

以下帧先组成明文，再经 channel 0 加密，作为一个外层 payload 发送。`text` 为 `u16BE 长度 || 内容`，不接受 NUL；所有帧都严格检查尾随字节。

| 类型 | 明文字段 | 作用 |
| --- | --- | --- |
| `D` | `u8 'D'`、`text sdp(max 4096)` | 安装远端 ICE description，每会话一次 |
| `C` | `u8 'C'`、`text candidate(max 1024)` | 一个 trickle 候选 |
| `M` | `u8 'M'`、`u32 index`、`text server(max 80)`、`text ip(max 64)`、`u16 port` | 一个同 socket 映射观察 |
| `G` | `u8 'G'`、`u8 complete`、`u8 expected_count` | 候选/观察结束，complete 为 0/1，count 为 0..8 |
| `F` | `u8 'F'`、`u32 rounds` | 本端已完成指定轮次 |
| `A` | `u8 'A'`、`u32 rounds` | 确认对端 F |

`M.index` 为 0..7，port 非零；重复索引的内容须一致。接收方按索引排序，并核对 complete 和 expected_count 后再分类。`G` 后再收到 C/M、重复 G 或重复 D 视为协议错误。先于 D 到达的候选最多暂存 128 条，D 安装后再提交。

应用收到 G 不立即通知 ICE 完成；应等有限预测全部提交或 epoch 取消，再调用 `juice_set_remote_gathering_done`。

通道 1 的示例数据明文为 `u8 kind || u32 id || text payload(max 128)`，kind=`1` 为 Ping，`2` 为 Echo。双方 rounds 应一致，默认 5；Echo 保留 id 和 payload。重试使用新 AEAD 序列号。双方完成各自 Echo、收到全部对端 Ping 并清空回复队列后，发送 F；收到 F 回 A，收到自身 F 的 A 后保留约 300ms 收尾时间。

## CLI 与测试

```text
p2p_signal --bind 127.0.0.1 --port 39001 --cert chain.pem --key key.pem --seconds 60 --token-env P2P_SIGNAL_TOKEN
p2p_signal --bind 127.0.0.1 --port 39001 --plain --seconds 10
```

CLI 支持 `--bind`、`--port`、`--cert`、`--key`、`--plain`、`--seconds`、`--token-env`、`--help`。TLS 模式须提供证书链和无密码 PEM 私钥；plain 与 cert/key 组合为参数错误。加密 PEM 加载失败，不等待交互输入。端口范围 1..65535，默认 token 变量为 `P2P_SIGNAL_TOKEN`，值只在启动时从环境读取。

[协议测试](../tests/signaling_tests.cpp) 覆盖 HELLO 精确字节、字段边界、二进制 token、READY/ERROR 严格解析及 I/O 前配置校验。[集成脚本](../scripts/integration.py) 验证 TLS 双端、名称/信任错误、token 错误与超时；更多服务压力和故障场景应按上述容量与截止时间契约验证。测试生成命令见 [README](../README.md)。
