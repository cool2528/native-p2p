# 开发与版本管理

主分支为 `main`。源码、测试、构建脚本、设计文档和固定的第三方源码由同一个 Git 仓库管理。

## 日常开发

```powershell
git status
git switch -c feature/topic
```

修改后检查差异并构建：

```powershell
git diff --check
pwsh -File .\scripts\build.ps1 -OpenSSLRoot "[OpenSSL开发包根目录]"
ctest --test-dir build -C Release --output-on-failure
```

涉及会话协议、候选调度、消息加密或 relay-only 策略时，再运行 [本机集成测试](scripts/integration.py)。测试命令和覆盖范围见 [README](README.md)。

提交时说明功能变化和已完成的验证。第三方代码的修改同时更新 [依赖记录](third_party/UPSTREAM.md) 及对应接口文档，保留原始版权和许可头。

## 本地生成物

`build/`、`reports/`、`dist/`、IDE 缓存、临时证书、私钥及本机环境文件由 [.gitignore](.gitignore) 排除。提交前检查 `git status`，仅纳入与功能相关的源文件。

## 打包

从已提交且工作区干净的版本生成源码包：

```powershell
python .\scripts\package.py
```

额外生成 Windows 程序包：

```powershell
python .\scripts\package.py --runtime --openssl-license "[OpenSSL许可证文件]"
```

输出位于 `dist/`。包内清单记录 Git 提交号、文件长度和 SHA-256；源码包仅包含 Git 跟踪文件。打包工具遇到同名产物会停止，以保留已有版本。

远程地址按部署需要自行配置；本地构建、测试和打包不依赖远程仓库。
