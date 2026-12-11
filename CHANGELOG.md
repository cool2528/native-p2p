# 更新记录

## 0.2.0 — 2026-12-11

首个正式发布版本（含此前 `v0.2.0-rc.1` 的全部构建与验证，Win/macOS/Linux/Android/iOS 多平台 CI 全绿），主要内容：

- SDK 化第一步：新增 `p2p_sdk` 配置层（`SdkConfig` 与 8 个命名预置，经 `p2p_peer --preset` 切换），内置 Cloudflare/Google/Nextcloud 免费 STUN 池（原 Mozilla 端点已无 DNS 记录，2026 年实测替换）、托管 TURN 凭据回调校验与 fail-closed 能力门；新增 `scripts/test_free_schemes.py` 免费方案测试矩阵与 `sdk_config` 单元套件。
- SDK 引擎与移动绑定：新增 `p2p_session` 引擎（信令/LAN rendezvous、预测调度、NAT-PMP/UPnP 映射、TURN 凭据注入、信令中继兜底、Datagram+可靠 Stream）、协议 v2 身份（X25519+Ed25519+SAS）、C ABI 门面与 `p2p_sdk_demo`；broker 升级 poll 并发泵、短时 HMAC token 与 HELLO 限流，客户端支持 HTTPS CONNECT 代理；新增托管 TURN 凭据拉取与签发参考服务（coturn/Cloudflare）、Android(JNI/Java) 与 iOS(Swift) 绑定源码。详见 `docs/public-sdk-design.md` §12 的完成状态与外部验证边界。
- P0 生产化：relay 心跳帧 + broker 空闲超时可配置、Stream 背压上限、结构化错误码（`SessionError`）与诊断快照（`Session::diagnostics` / C ABI JSON）、`Session::restart` 同房间重配对（broker 重复角色绑定改为踢旧连接）、CI 新增 ASan/UBSan job 与 tag 直传 GitHub Release 附件发布（不使用 Actions artifacts）；新增根目录 MIT LICENSE 与 SECURITY.md。
- 新增 `--version` 版本辨识，默认手动配对自动等待回应导入，不再要求 `go`；显式 `--wait-go` 保留旧流程。
- 增加 per-agent PAC 等待配置和无凭据 ICE 检查计数，默认手动模式使用 IPv4；增加超过 60 秒复制等待回归。
- 新增 `--manual` 手动配对：保持同一个 ICE socket，通过私下交换 OFFER/ANSWER 码直接配对，无需信令服务。
- 配对码与会话绑定，增加有界终端输入、加密往返、UDP 收尾重试及无信令回归验证。
- 新增 `p2p_peer --stun-test` 独立检测，无需角色、房间、密钥或信令，默认测试 Cloudflare 免费 STUN。
- 新增七项独立 STUN 回归，覆盖正确映射、无响应、错误事务、错误源、畸形响应、DNS 错误及 peer 参数误用。
- 新增 GitHub Actions 五平台原生构建：Windows x64、macOS ARM64/x64、Linux x64/ARM64。
- 固定并核对 OpenSSL 源码提交，使用静态 TLS 依赖生成便携测试包。
- 自动执行 CTest、11 项本机集成、归档校验及解包后的运行测试。
- 补充 macOS socket 与系统随机数适配，以及跨系统双机联调文档。

## 0.1.0 — 2026-12-08

首个 Git 管理版本。

- 自主实现 TLS 房间信令、双端角色配对和有界资源管理。
- 提供同 ICE UDP socket 的 STUN 采样、有限端口预测与 epoch 取消。
- 提供 PSK 会话认证、方向和通道分离的 AEAD 消息封装及重放检查。
- 在候选对创建层实现 relay-only 策略。
- 随附 CMake、Windows 构建脚本、本机集成测试和源码打包工具。
- 固定 libjuice 源码版本，保留依赖许可、原作者声明和项目维护的扩展。
