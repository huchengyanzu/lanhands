# LanHands

[English](README.md) · **简体中文** · [用户手册](docs/USER_GUIDE.md) · [升级说明](docs/UPGRADE.md)

**让 AI 跨电脑干活，权限由你掌控。**

LanHands 让 AI Agent 在用户授权后，通过局域网直接访问另一台电脑上的 MCP 工具。可以查询系统信息、在指定目录读写文件、运行受控命令、提交后台任务和查看审计记录。每台电脑可以同时扮演两个角色。

| 程序 | 在哪里运行 | 负责什么 |
| --- | --- | --- |
| `lanctld` | 被控端 | 提供 `/mcp` 和本机管理页，保存授权、任务与审计 |
| `lanctl` | 控制端或被控端本机 | 管理签名密钥、生成配对码、签发访问凭证、查询任务和执行吊销 |

**网络边界**　数据面默认监听 `0.0.0.0:8765`，使用明文 HTTP。初次试用建议只监听回环地址。接入局域网时请限制访问来源，使用低权限账户，避开包含私钥和个人资料的工作区。管理页默认在 `http://127.0.0.1:8766/`，只允许回环绑定。

## 第一次试用

以下命令适用于 macOS 和 Linux。已安装二进制时，将 `target/debug/lanctl` 和 `target/debug/lanctld` 换成实际路径。升级现有安装请先阅读[升级说明](docs/UPGRADE.md)。

1. 安装支持 Rust 2024 的当前稳定版 Rust。克隆项目，在独立目录中启动服务，保留终端以便读取首次启动口令。如果已有本地源码，可在项目根目录跳过前两行。

```bash
git clone https://github.com/huchengyanzu/lanhands.git
cd lanhands
cargo build --locked --bins
DEMO="$(mktemp -d)"
printf '[data_plane]\nbind = "127.0.0.1"\n[storage]\ndata_dir = "%s/data"\n' "$DEMO" > "$DEMO/config.toml"
LANCTLD_CONFIG="$DEMO/config.toml" target/debug/lanctld
```

2. 在浏览器打开 [本机管理页](http://127.0.0.1:8766/)，使用终端打印的口令登录，在「口令」页改密后重新登录。
3. 在另一个终端进入项目根目录，初始化控制端身份，生成仅请求系统信息权限的配对码。有现成密钥时跳过 `init`，在配对和签发时用相同的 `--kid`。

```bash
target/debug/lanctl init
target/debug/lanctl pair-code --scopes sysinfo --ttl 300
```

4. 将配对码最后一行粘贴到管理页「配对授权」，核对公钥和权限后确认。随后签发两小时的访问凭证。

```bash
target/debug/lanctl issue --host 127.0.0.1 --scopes sysinfo --hours 2
```

5. 将最后一行作为 Bearer 令牌，配置支持 Streamable HTTP 和 MCP `2026-07-28` 的客户端连接 `http://127.0.0.1:8765/mcp`，调用 `sysinfo`。访问令牌应按密码保管。`init` 和 `keygen` 只显示公钥及其标识，私钥加密后保存在控制端账本中。

配对决定被控端允许的最大范围。新签发的令牌只能在这个范围内使用。[用户手册](docs/USER_GUIDE.md)给出了带工作区的示例、撤销单张凭证的方法和常见错误处理。

## 开发验证

```bash
cargo fmt --all -- --check
cargo clippy --locked --all-targets -- -D warnings
cargo test --locked --all --no-fail-fast
bash packaging/check_deps.sh
node --test tests/web_api.mjs
python3 tests/packaging_test.py
cargo build --locked --bins
python3 -B tests/release_smoke.py target/debug --ipv6 --long
python3 -B tests/local_acceptance.py target/debug
```

前端测试使用 Node 22.7 或更新版本。Unix 端到端测试在临时 HOME 中使用独立文件密钥和回环监听，`--long` 会执行一次 32 秒的等待任务。`local_acceptance.py` 使用 20 个测试身份和 10 万条临时审计记录，性能复验请优先使用 release 程序。发布打包使用 Python 3 标准库，运行两个程序无需安装 Python 或 Node。

## 兼容性与许可

旧版安装可以保留 `~/.lanlink` 和已有系统钥匙串条目。管理页和任务输出使用轮询。Windows 当前只终止直接子进程。更多授权示例、平台差异与回退步骤见[用户手册](docs/USER_GUIDE.md)和[升级说明](docs/UPGRADE.md)。

本项目采用 [MIT 许可证](LICENSE)。
