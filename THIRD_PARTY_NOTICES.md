# 第三方依赖与许可声明

NativeP2P 自主实现 TLS 房间信令、同 socket STUN 采样扩展、受限预测调度、epoch、PSK 认证与 AEAD 消息协议及配套工具。ICE 基础能力使用 libjuice，TLS 与密码算法使用 OpenSSL；本声明保留这些组件各自的来源、版权和许可。

## libjuice

| 项目 | 内容 |
| --- | --- |
| 上游 | [paullouisageneau/libjuice](https://github.com/paullouisageneau/libjuice) |
| 版本 | v1.7.0 |
| 固定提交 | `5948a4162d37bc213d6051b67ee2876ccc5a99a6` |
| 源码 | [third_party/libjuice](third_party/libjuice/) |
| 版权 | Paul-Louis Ageneau 及各源文件列明的贡献者；以保留的文件头为准 |
| 主体许可 | Mozilla Public License 2.0（MPL-2.0），完整文本见 [LICENSE](third_party/libjuice/LICENSE) |

本地修改包括同 ICE UDP socket 的 STUN 观察回调、有界探测条目、relay-only 候选对约束、Windows 双栈地址去重修复及候选容量调整，详见 [扩展设计](docs/libjuice-extension.md)。[扩展头](third_party/libjuice/include/juice/juice_ext.h) 与 [扩展实现](src/juice_ext.c) 同样带有 MPL-2.0 声明；它们和修改后的 libjuice 源文件均随仓库提供。

分发时保留完整 MPL 文本、原源码版权与许可头，并按 MPL-2.0 提供其覆盖文件及修改的对应源码。发布包含该组件的二进制时，应明确对应源码的获取方式。文件适用的许可保持独立，不以项目定位替换第三方声明。

### 上游附带的模糊测试文件

[第三方 fuzzer 源文件](third_party/libjuice/fuzzer/fuzzer.c) 单独声明：

- Copyright (c) 2022 0x34d（[作者链接](https://github.com/0x34d)）。
- GNU Lesser General Public License version 2.1 or later（LGPL-2.1-or-later），以该文件保留的许可头为准；[完整许可证文本](third_party/libjuice/fuzzer/LICENSE.LGPL-2.1.txt)。

该文件作为上游源码保留，当前默认构建未启用 `FUZZER`。其单独许可不应被主体 MPL 声明覆盖。

## ngtcp2

| 项目 | 内容 |
| --- | --- |
| 上游 | [ngtcp2/ngtcp2](https://github.com/ngtcp2/ngtcp2) |
| 版本 | v1.19.0 |
| 源码 | [third_party/ngtcp2](third_party/ngtcp2/)（仅 `lib/`、`crypto/`、`cmake/`、`third-party/` 与顶层构建文件） |
| 主体许可 | MIT，完整文本见 [COPYING](third_party/ngtcp2/COPYING) |

用途：QUIC（RFC 9000）数据面状态机（`p2p_quic`），使用其 `crypto/ossl` 后端直接复用 OpenSSL 3.6.3 的主线 QUIC TLS 接口。本地修改仅限构建集成（根 `CMakeLists.txt` 静态 lib-only 配置），未改动上游协议实现。

## OpenSSL

- 上游：[OpenSSL](https://www.openssl.org/)，[源码仓库](https://github.com/openssl/openssl)。
- 用途：TLS、证书验证、随机数、HMAC-SHA256、HKDF-SHA256 与 AES-256-GCM 的基础实现。
- 依赖：OpenSSL 3 开发包；本项目的接口已在 OpenSSL **3.6.3** 环境测试。新构建实际链接的版本以所选开发包和构建结果为准。
- 许可：Apache License 2.0（Apache-2.0）；完整文本及版权声明见 [OpenSSL 3.6.3 LICENSE.txt](https://github.com/openssl/openssl/blob/openssl-3.6.3/LICENSE.txt)。
- OpenSSL 源码未内置到本仓库，由构建环境提供。分发其动态库、静态链接产物或源码时，随包保留对应版本要求的许可证、版权及 NOTICE 等声明，遵循实际开发包所附文件。

## 可选 WebRTC SDK 和互通测试

`NATIVEP2P_ENABLE_WEBRTC=ON` 的 SDK 和 `NATIVEP2P_BUILD_WEBRTC_PROBE=ON` 的测试使用 libdatachannel、usrsctp 和 plog，复用仓库内的 libjuice。仅测试对端需要 nlohmann/json。默认构建不下载这些组件。固定提交见 [依赖记录](third_party/UPSTREAM.md)。随二进制提供相关许可并保留获取对应源码的链接。

- [libdatachannel](https://github.com/paullouisageneau/libdatachannel/blob/af4d275e6a61ba3da7ed83dec8d2edb63f51a2bc/LICENSE)（MPL-2.0）
  构建时由 [ice_hooks.cmake](src/webrtc/ice_hooks.cmake) 在构建目录中的源码副本加入 ICE socket 生命周期通知和 TURN-only 策略。修改涉及 `include/rtc/configuration.hpp`、`src/impl/icetransport.hpp` 和 `src/impl/icetransport.cpp`，保留以上游 MPL-2.0 为准的文件头。对应源码由此脚本与上述固定版本生成。
- [usrsctp](https://github.com/paullouisageneau/usrsctp/blob/6a768c4618ca2442cfda21064075f84ff94c1863/LICENSE.md)（BSD-3-Clause）
- [plog](https://github.com/SergiusTheBest/plog/blob/94899e0b926ac1b0f4750bfbd495167b4a6ae9ef/LICENSE)（MIT）
- [nlohmann/json](https://github.com/nlohmann/json/blob/55f93686c01528224f448c19128836e7df245f72/LICENSE.MIT)（MIT）

## Windows 运行时

MSVC 构建的 Windows 程序需要匹配架构的 Microsoft Visual C++ 运行库。其来源和再分发条款由相应工具链或运行库发行包提供；本声明不为该运行库新增许可。

本文件记录第三方组件的作者、来源和许可；各组件及扩展的适用条款以对应许可证与文件头为准。
