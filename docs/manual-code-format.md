# NativeP2P 手动配对码 v1

接口定义在 `include/p2p/manual_code.hpp`，实现仅依赖 `p2p_crypto` 使用的 OpenSSL 和 `p2p_strategy` 的公开 `parse_candidate`；接入目标须链接 `p2p_strategy`。单测导出 `int run_manual_code_tests()`，成功返回 0，失败抛出异常，无 `main`。

## 使用和信任模型

Offer 是 **bearer invite（持有即具备应答能力的邀请）**：明文包含 32 字节 PSK，Offer 的 HMAC key 就是该 Offer 中的 PSK。这个 HMAC 提供完整性检查/checksum，并非独立身份签名，也不证明发送者身份。任何持有 Offer 的人都能读取 PSK、修改并重新签发 Offer、生成有效 Answer。请通过私下的可信通道交换完整码；不要把 Offer、PSK、含 ICE 密码的 SDP 或完整 Answer 写入日志。配对后应用应销毁临时材料，并在每次连接重新生成 session ID、PSK 和双方 nonce。

Answer 不再携带 PSK，其完整 32 字节 HMAC-SHA256 使用原 Offer PSK，覆盖 session ID、reply nonce、offer hash、SDP 及帧头、长度。解码会先进行 MAC 常时对比，再检查 SID 和 offer hash，全部通过才返回。Offer hash 是下述 canonical Offer body 的 SHA-256；body 包含 Offer nonce、PSK、rounds、pairing_seconds 和完整 SDP，因此 Answer 绑定整个邀请。SID/hash 的比较也使用 `CRYPTO_memcmp`。

应用负责有效期、一次性消费和重放状态；codec 校验 pairing_seconds 数值范围，但没有时间戳或网络副作用，不持久化也不随机修改参数。`manual_room(offer)` 返回 `manual-` 加全部 32 字节 SID 的小写十六进制，固定 71 个 ASCII 字符，满足 room 长度 ≤128 的要求。

```cpp
p2p::ManualAnswer answer;
answer.session_id = offer.session_id;
answer.nonce = p2p::random_key();
answer.offer_hash = p2p::manual_offer_hash(offer);
answer.sdp = gathered_sdp;
auto code = p2p::encode_manual_answer(answer, offer);
```

调用者必须先设置正确 SID/hash；encoder 遇到误值会抛异常，绝不替调用者补值。随机生成属于应用层，codec 本身没有 RNG 调用。`ManualOffer` 默认 rounds=5、pairing_seconds=600。

## 文本编码与封装

单行码为 `NP2P1.O.<base64url>` 或 `NP2P1.A.<base64url>`。base64url 字母表为 `A-Z a-z 0-9 - _`，**省略 `=` padding**；不接受 `+`、`/`、非法字符、长度模 4 为 1、非零尾部 padding bits 或其他非 canonical 表示。`encode_*` 始终返回单行。

`wrap_manual_code` 返回完整 block，BEGIN/END 独占一行，正文从整个单行码的首字符开始每 64 个 ASCII 字符换行；最后一行可以较短。END 后无额外换行。公开 constexpr string_view 边界为 `manual_offer_begin`、`manual_offer_end`、`manual_answer_begin`、`manual_answer_end`。

```text
-----BEGIN NATIVEP2P OFFER-----
NP2P1.O.<base64url，每行最多64字符>
-----END NATIVEP2P OFFER-----
```

Answer 使用 `-----BEGIN NATIVEP2P ANSWER-----` / `-----END NATIVEP2P ANSWER-----`。wrapper 可对已包装码再次调用，结果保持一致。wrapper 能检查 base64 和帧头；验证 Answer MAC/SID/hash 必须调用带原 Offer 的 `decode_manual_answer`。

两个 decoder 同时接受单行或完整 block。正文和外围可含 ASCII 空白（SP、HT、CR、LF、VT、FF）；不接受 BOM 或其他非 ASCII 字符。BEGIN/END 文本必须完整、成对且角色一致，并处于独立行；嵌套、重复 markers、多段码、缺失 END、角色交叉、外围附加非空白字符都会抛异常。64 列换行避免长行在 Mac TTY 等终端被截断。

`max_manual_code_size=16384` 是 **原始输入字节数** 的上限，包含空白和 markers；在去空白或分配解码 payload 之前检查。超长输入直接抛异常，请勿把被截断的码当作完整码重试。实际 v1 最大单行 Offer 为 5662 字符（4240 字节 payload），Answer 为 5656 字符（4236 字节 payload），都显著低于原始输入限制。

## 二进制 canonical 格式

所有整数使用无符号网络字节序（big-endian）。Key 均为 `crypto.hpp` 的 `std::array<std::uint8_t,32>`，原样存储，既无长度前缀也无十六进制转换。所有字段顺序固定；没有隐式填充、可选字段、压缩或文本正规化。HMAC 是完整 32 字节，绝不截断。

公共帧头：

| offset | 字节数 | 内容 |
| --- | ---: | --- |
| 0 | 4 | ASCII `NPM1` |
| 4 | 1 | version，必须为 `1` |
| 5 | 1 | kind：Offer=`1`，Answer=`2` |
| 6 | 2 | reserved，两个字节均必须为 `0` |

Offer：

| offset | 字节数 | 内容 |
| --- | ---: | --- |
| 8 | 32 | session_id |
| 40 | 32 | offer nonce |
| 72 | 32 | PSK |
| 104 | 2 | rounds，范围 `1..1000` |
| 106 | 2 | pairing_seconds，范围 `15..1800` |
| 108 | 4 | SDP 字节数 n，范围 `1..4096` |
| 112 | n | 原始 SDP ASCII 字节 |
| 112+n | 32 | `HMAC-SHA256(PSK, bytes[0..112+n))` |

canonical Offer body 恰为末尾 HMAC 之前的 `112+n` 字节。`manual_offer_hash` 对这些字节计算 SHA-256。相同对象得到相同码和 hash；LF/CRLF 差异、候选顺序及未知属性差异都会改变 hash。没有随机重写、换行转换或 SDP 重排。

Answer：

| offset | 字节数 | 内容 |
| --- | ---: | --- |
| 8 | 32 | session_id，必须等于 Offer SID |
| 40 | 32 | reply nonce |
| 72 | 32 | offer_hash，必须等于 `manual_offer_hash(offer)` |
| 104 | 4 | SDP 字节数 n，范围 `1..4096` |
| 108 | n | 原始 SDP ASCII 字节 |
| 108+n | 32 | `HMAC-SHA256(offer.psk, bytes[0..108+n))` |

角色前缀、wrapper 角色、帧 kind 必须一致；错误 magic/version/reserved、切帧、长度溢出、额外尾字节及 MAC 错误均抛异常。错误消息只描述类别，绝不插入原始码、PSK、nonce 或 SDP。

## ICE SDP 验证与 libjuice 兼容性

输入来自 untrusted peer。encode 和 decode 都验证 SDP，decode 在接受 MAC 后仍对内容严格校验：

- 非空、≤4096 字节，只含可打印 ASCII、行内 HT 和 LF/CRLF；NUL、裸 CR、控制字符及非 ASCII 内容会抛异常。
- 每个非空行是小写单字母加 `=` 的 SDP record，单行≤1024 字节。SDP 必须以 LF 结束，因为 vendored libjuice `src/ice.c::ice_parse_sdp` 只在读到 LF 时消费当前行；CRLF 原样保留。
- 恰好一个 `a=ice-ufrag:`，长度 `4..256`，恰好一个 `a=ice-pwd:`，长度 `22..256`。凭据字符使用 ICE 的 `A-Z a-z 0-9 + /`，空格、命令分隔符、重复凭据和越界长度会抛异常。
- 至少 1、最多 128 个 `a=candidate:`；仍受 4096 字节总上限约束。候选由公开 `parse_candidate` 校验，只接受 UDP、component 1、数字 IPv4/IPv6、非零端口 `1..65535` 及其已校验扩展。DNS/mDNS hostname、括号/zone IPv6、TCP、服务名、注入字符及不完整候选会抛异常，校验过程不触发 DNS。
- 保留真实 juice 输出：`a=end-of-candidates`、`a=ice-options:ice2`、`a=ice-options:ice2,trickle`、`a=ice-lite`，也允许其他可打印 SDP 属性和记录；不会为了封装 schema 排斥库输出。每个 candidate 行都会校验，坏 candidate 绝不作为未知属性跳过。
- `src/ice.c::ice_generate_candidate_sdp` 给 srflx/relay 附加 `raddr 0.0.0.0 rport 0`。这组占位 related address/port 由候选解析器接受；主候选地址仍为数字地址且主端口必须非零。IPv4、IPv6 和多个候选可共存。

gather 完成后再创建手动 Offer/Answer；未收集到任何候选的半成品 SDP 会抛异常。本机 gather 的单个 host 候选足够通过；跨网连接仍由 ICE 根据实际候选和连通性选择。

## 单测覆盖

`tests/manual_code_tests.cpp` 使用固定、公开的测试字节，不调用 random_key，不打印 Key/PSK、完整码或 SDP。覆盖 SHA-256 和 Answer HMAC/framing 的独立 golden、双向 roundtrip、确定性、room、每列64字符及空白、截断所有长度、未重签篡改及重签错误帧头、SID/hash/key/角色误值、尾字节、base64 非 canonical、重复/缺失 markers、原始输入上限，以及凭据长度/字符、NUL、TCP、hostname、IPv4/IPv6、端口、related address、真实 juice 属性和4096字节边界。结果只输出 `suite/status/checks`。
