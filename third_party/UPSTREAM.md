# Third-party dependency records

## libjuice

- Upstream repository: https://github.com/paullouisageneau/libjuice
- Release: v1.7.0
- Base commit: `5948a4162d37bc213d6051b67ee2876ccc5a99a6`
- Main library license: Mozilla Public License 2.0; full text: [libjuice/LICENSE](libjuice/LICENSE).
- The optional [libjuice/fuzzer/fuzzer.c](libjuice/fuzzer/fuzzer.c) has its own 0x34d copyright notice and LGPL-2.1-or-later header. It is not built by the default project.
- Original copyright statements remain in their source files.

NativeP2P maintains this dependency as vendored source, without a nested Git repository. The complete working source is versioned in the main project repository.

Project-maintained changes:

- Windows dual-stack sockets unmap IPv4 addresses before local-address filtering and IPv6 prefix deduplication.
- A bounded callback interface for observing STUN mappings on the active ICE socket.
- Up to eight additional numeric STUN destinations per ICE agent.
- A relay-only policy enforced at the local candidate-pair creation boundary.
- A pre-gather per-agent PAC timeout (zero keeps the 39500 ms upstream default), without changing the connectivity-check retransmission schedule.
- Connection-locked ICE metadata snapshots: initial/triggered CHECK send attempts and errors, agent-wide Binding request authentication, transaction-matched CHECK response authentication, actual pair failures, effective PAC and first resolved HOST port. SERVER probes, TURN wrappers and consent/keepalive sends do not inflate the CHECK send counters. No addresses, credentials or packet content are included in this diagnostic API.
- Sensitive remote-description and Binding authentication log values are omitted.
- Negative socket errors are preserved through TURN permission/channel send helpers; CHECK attempt counters measure send operations, which can fail during TURN setup before an inner Binding request reaches the wire.
- Candidate and entry capacity adjustments for bounded predicted candidates.
- Darwin system CSPRNG support through `arc4random_buf`, without the weak random fallback on Apple platforms.

Related extension entry point: [../src/juice_ext.c](../src/juice_ext.c). Public extension header: [libjuice/include/juice/juice_ext.h](libjuice/include/juice/juice_ext.h).

## OpenSSL

OpenSSL3 is an external build/runtime dependency and is not vendored in this repository. Use a suitable development package when building. Runtime distribution must include the matching OpenSSL license and copyright notices.

## 可选 WebRTC SDK 和互通测试

[准备脚本](../scripts/prepare_webrtc.py) 在忽略目录 `build-deps/libdatachannel` 中检出以下源码。子模块版本由父仓库的 Git 记录固定。使用 `--sdk-only` 可省去仅探针需要的 nlohmann/json。SDK 复用本仓库的 libjuice 和构建环境的 OpenSSL 3.5+。未修改下列第三方源码，也不拉取 libdatachannel 自带的 libjuice 或 libsrtp。

| 组件 | 固定提交 | 用途 |
|---|---|---|
| [libdatachannel v0.25.0](https://github.com/paullouisageneau/libdatachannel) | `af4d275e6a61ba3da7ed83dec8d2edb63f51a2bc` | WebRTC DataChannel |
| [usrsctp](https://github.com/paullouisageneau/usrsctp) | `6a768c4618ca2442cfda21064075f84ff94c1863` | SCTP |
| [plog](https://github.com/SergiusTheBest/plog) | `94899e0b926ac1b0f4750bfbd495167b4a6ae9ef` | 上游日志依赖 |
| [nlohmann/json](https://github.com/nlohmann/json) | `55f93686c01528224f448c19128836e7df245f72` | 测试对端的控制消息 |

构建目标及互通边界见 [改造方案](../docs/webrtc-integration.md)。各版本的许可文件见 [第三方声明](../THIRD_PARTY_NOTICES.md)。
