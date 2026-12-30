# LanHands 用户手册

LanHands 可让 AI 客户端调用另一台计算机上的工具。控制端运行 `lanctl` 管理签名身份。被控端运行 `lanctld`，由本机用户决定允许哪个身份访问哪些工具和目录。两端也能在同一台机器上试用。

第一次运行请按[中文快速入门](../README.zh-CN.md)做一次仅读取系统信息的回环测试。已有旧版数据请先阅读[升级说明](UPGRADE.md)。

## 1. 选择安装包

以下文件名以 0.1.0 为例，每个安装包都包含 `LICENSE`。请按系统和 CPU 选择一个压缩包，核对来源可信的 `SHA256SUMS` 中对应行。macOS 可用 `shasum -a 256 文件名`，Linux 可用 `sha256sum 文件名`，PowerShell 可用 `Get-FileHash 文件名 -Algorithm SHA256`。

| 系统 | 包名 | 解压后 |
| --- | --- | --- |
| macOS 通用版 | `lanhands-0.1.0-universal-apple-darwin.tar.gz` | `lanctl` 和 `lanctld` |
| macOS Apple Silicon | `lanhands-0.1.0-aarch64-apple-darwin.tar.gz` | 同上 |
| macOS Intel | `lanhands-0.1.0-x86_64-apple-darwin.tar.gz` | 同上 |
| Linux x86-64 | `lanhands-0.1.0-x86_64-unknown-linux-musl.tar.gz` | 同上 |
| Windows x64 | `lanhands-0.1.0-x86_64-pc-windows-msvc.zip` | `lanctl.exe` 和 `lanctld.exe` |

Unix 使用 `tar -xzf 文件名`，Windows 使用 `Expand-Archive` 解压到独立目录。从源码构建可在项目根目录运行 `cargo build --locked --release --bins`，程序在 `target/release/`。以下示例在程序所在目录执行，PowerShell 下将 `./lanctl` 和 `./lanctld` 换成 `.\lanctl.exe` 和 `.\lanctld.exe`，使用一行命令。

## 2. 启动被控端

**先确定网络和数据存放位置。** 默认数据面提供明文 HTTP，绑定 `0.0.0.0:8765`，同一网络内可达的设备能向它发请求。持有有效 Bearer 令牌的人可以使用授权能力。建议先绑定回环地址，跨机时使用受保护的隧道，或在可信局域网中通过系统防火墙限制来源。避免直接暴露到公网。用低权限账户启动，只授权专用目录。

在准备作为工作目录的文件夹内，新建 `config.toml`。下面的配置仅供本机试用。

```toml
[data_plane]
bind = "127.0.0.1"
port = 8765

[admin_plane]
bind = "127.0.0.1"
port = 8766

[storage]
data_dir = "data"
device_db = "device.sqlite"

[security]
allowed_hosts = []
allowed_origins = []
allow_destructive = false
allowed_interpreters = []
allowed_commands = []
```

启动 `./lanctld`。也可通过环境变量 `LANCTLD_CONFIG` 指定配置文件的绝对路径。启动前检查文件存在，缺少配置文件时程序使用默认值。相对路径按进程工作目录解析。手工启动与开机自启若使用不同工作目录，可能会打开不同的数据库。建议为长期运行的服务填写绝对 `data_dir`。

- 数据面地址为 `http://127.0.0.1:8765/mcp`。`allowed_hosts` 为空时不限制 Host 请求头，`allowed_origins` 为空时拒绝携带 Origin 头的请求。两项都不能代替防火墙和令牌。
- 管理面只允许回环绑定。在本机打开 [管理页](http://127.0.0.1:8766/)。改过端口时使用实际端口。IPv6 回环地址写成 `http://[::1]:8766/`。
- 新数据库首次启动时在终端输出初始口令。妥善保存，在「口令」页改密并重新登录。改密后所有旧会话失效。管理会话空闲 30 分钟到期，连续 5 次登录失败会锁定 15 分钟。请保护包含首次启动记录的日志。
- `./lanctl probe 127.0.0.1` 会测试数据端口的 TCP 连接并尝试读取管理面 `/health`。从远端读不到管理健康信息是预期行为。TCP 通畅后仍需通过配对和鉴权。
- 可选开机启动。在服务目录预先准备 `config.toml`，确认程序和数据的绝对路径，再执行 `./lanctl install-service --exec /绝对路径/lanctld`。默认服务目录为 `~/.lanlink`。macOS 会尝试装载 LaunchAgent，Linux 与 Windows 会输出注册命令供核对、执行。卸载入口为 `./lanctl uninstall-service`。首次试用建议前台启动。

## 3. 配对和签发

### 3.1 选择控制端身份

在控制端执行 `./lanctl init`，保存输出中的 `kid` 和公钥，确认本机密钥存储方式。这个命令每次都会创建新身份。已初始化过的控制端直接使用原 `kid`。需要多个身份时用 `./lanctl keygen`。私钥加密存入本机账本，避免将私钥、配对码或令牌放进聊天记录、截图和版本库。

### 3.2 让被控端确认权限上限

仅查看系统信息时在控制端运行以下命令。`--ttl` 是配对码的有效秒数，范围 1 到 300，默认 300。省略申请的权限时预览页采用 `sysinfo`。

```bash
./lanctl pair-code --scopes sysinfo --ttl 300
```

要读写文件和提交任务，先在被控端创建一个专用目录。下例在控制端使用**被控端已有的绝对目录**，请把示例路径和 `kid` 换成实际值。下面两组方案选择一种即可。

```bash
KID='替换为控制端的 kid'
WS='/Users/example/lanhands-work'
./lanctl pair-code --kid "$KID" --scopes sysinfo,fs.read,fs.write,shell,tasks --ws "$WS" --ttl 300
```

通过可信渠道把输出最后一行带到被控端管理页，打开「配对授权」，预览并核对控制端标识、公钥和实际目录。确认成功后该码失效。预览和确认间目录改变时需重新核对。配对未成功且配对码仍有效时可以重试。同一身份重新配对会更新授权范围，旧凭证下次请求也受新范围限制。

### 3.3 签发短期凭证

访问时长使用 `issue --hours`，单位小时，支持 0.01 到 2160，最多两位小数。仅申请了系统信息时使用下面的命令。

```bash
./lanctl issue --host 127.0.0.1 --scopes sysinfo --hours 2
```

已确认工作区权限的控制端可以给本次会话签发更小的范围。例如只读文件、运行受限命令和查询任务。

```bash
./lanctl issue --host 127.0.0.1 --kid "$KID" --scopes fs.read,shell,tasks \
  --ws "$WS" --hours 2 --max-jobs 1 --job-ttl 3600
```

`--host` 用于控制端的主机登记和凭证描述。签发过程在本机完成，不会自动发现目标、向目标授予权限或将凭证锁定到唯一主机。需要隔离不同目标时，建议为每个目标生成独立的签名身份，并在配对和签发两步指定同一 `--kid`。

最后一行是数据面的 Bearer 令牌。机器可读输出使用 `./lanctl --json issue ...`，妥善保管返回的 `token`，记下用于单条吊销的 `jti`。`./lanctl --json list` 可查看账本状态。

## 4. 连接客户端和调用工具

在支持 Streamable HTTP 的 MCP 客户端中设置服务地址 `http://127.0.0.1:8765/mcp` 和请求头 `Authorization: Bearer <访问令牌>`。远程访问时将地址改成可达的被控端地址或受保护的隧道入口。优先使用客户端提供的密钥存储，不要把令牌提交到共享配置。

如果当前令牌含 `sysinfo`，也可用下面的命令验证。先将访问令牌安全地放入当前终端的 `TOKEN` 变量。命令行参数可能被本机进程查看，避免在共享终端中展示令牌。

```bash
curl --fail-with-body -sS http://127.0.0.1:8765/mcp \
  -H "Authorization: Bearer $TOKEN" \
  -H 'Content-Type: application/json' \
  -H 'Accept: application/json, text/event-stream' \
  -H 'Mcp-Protocol-Version: 2026-07-28' \
  -H 'Mcp-Method: tools/call' -H 'Mcp-Name: sysinfo' \
  --data '{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"sysinfo","arguments":{},"_meta":{"io.modelcontextprotocol/protocolVersion":"2026-07-28","io.modelcontextprotocol/clientCapabilities":{}}}}'
```

| 权限 | MCP 工具 | 使用范围 |
| --- | --- | --- |
| `sysinfo` | `sysinfo` | 查看主机名、系统、架构与运行时间 |
| `fs.read` | `fs_read`、`fs_list` | 读取文件和列目录，单次读取最多 8 MiB，可按字节偏移继续 |
| `fs.write` | `fs_write` | 在已有父目录下写入文件，单次解码后最多 32 MiB |
| `shell` | `shell_exec` | 同步等待命令，最多等 30 秒，超出后返回任务 ID |
| `tasks` | `tasks_submit`、`tasks_get`、`tasks_list`、`tasks_cancel` | 提交、查询、列出和取消本身份的任务。允许提交命令，授予前请核对工作区 |
| `audit.read` | `audit_query` | 读取被控端审计事件，可能含其他控制端的信息 |

`pair` 仅用于配对。`./lanctl list-scopes` 列出合法值。工具名和权限名需区分，例如 `tasks_get` 使用 `tasks`。

### 工作区与执行限制

- 文件、命令和新任务应在配对和签发两步指定被控端目录。`--ws` 可接受用逗号分隔的路径，`--ws-all` 与之互斥。指定目录必须实际存在。目标文件可尚未创建，但父目录必须存在。目录变动后请重新核对。
- 建议用 `argv` 传递命令，例如 `{"argv":["hostname"]}`。`shell_exec` 的 `cmd` 只拆分单词，不展开通配符、不解释管道。有限工作区缺省使用首个获准目录作为工作目录。调用时可指定获准的 `cwd`。
- 有限工作区只允许少数系统程序和参数组合，包括 `echo`、无参数的 `pwd`、`whoami`、`id`、`hostname`、`uptime`、`true`、`false`，以及 `uname`、`uname -a` 和带一个非负数参数的 `sleep`。仅当系统有对应的独立程序时可用。Windows 可优先尝试 `hostname`。读目录或文件请用 `fs_list` 和 `fs_read`。
- **授予全部工作区意味着更高风险。** 只有双方均明确允许 `--ws-all` 时才能使用更广的内置程序集合和本机 `security.allowed_commands` 列出的额外程序绝对路径。破坏性命令和解释器还有单独的限制。外部程序继承服务账户的系统权限，工作区校验不能提供操作系统级隔离。避免放开通用解释器、任意脚本及可由普通用户替换的程序。
- 写文件时提供 `content` 或 `content_b64` 其中之一。请求体必须能容纳在 HTTP 上限内，该上限为 32 MiB 数据的 Base64 编码大小再加 1 MiB。大量 JSON 转义可能使文本提前达到请求体上限。

### 长任务

命令默认执行时限为 30 分钟，可用 `timeout_ms` 指定执行期限。同步等待结束时仍在运行的命令返回 `convertedToTask` 和 `taskId`，执行期限继续计算。需要后续查询时，请预先申请 `tasks`。当前进度通过轮询获取。

```bash
./lanctl task-status "$TASK_ID" --host 127.0.0.1 --token "$TOKEN"
```

`tasks_get` 和 `tasks_cancel` 接受 `{"task_id":"任务 ID"}`。同一控制端重试相同操作可以复用 `idem_key`，更改参数应使用新的幂等键。`--max-jobs` 控制单张凭证的运行并发数，默认 1，达到上限后任务排队。每个任务滚动保留最新的 10 万行、最多 20 MiB 输出，旧内容被淘汰时会标明截断。

凭证到期后，新操作受限。`--job-ttl` 默认 3600 秒，用于原凭证查询或取消它已提交的任务，不会延长签发时长。请保持两端时钟同步。工具调用若返回 JSON-RPC 错误或 `isError`，`task-status` 会以非零状态退出。

## 5. 管理、审计和吊销

管理页可查看最近活动、受信密钥、任务历史和输出，按条件筛选审计记录。CSV 和 JSON 单次导出最多 5000 条，超出时缩小时间范围或按密钥筛选。日志、任务输出和导出文件都可能含本机路径和敏感信息。

**区分三种操作。**

| 目的 | 操作 | 何时生效 |
| --- | --- | --- |
| 在控制端登记一张凭证已撤销 | `./lanctl revoke --jti "$JTI"` | 仅修改本地记录，目标可能继续接受这张凭证 |
| 让被控端拒绝这一张凭证 | 在同一条命令中加上目标管理地址、端口和管理会话令牌 | 指定被控端确认后生效，同一密钥下的其他票据可继续使用 |
| 停止信任一个控制端 | 在被控端管理页核对密钥后吊销 | 后续使用该身份发来的请求都会受影响 |

CLI 管理命令使用被控端**管理会话令牌**。在被控端回环地址通过 `POST /admin/login` 发送 JSON `{"password":"管理口令"}`，响应中的 `token` 即为会话令牌。写请求附带 `X-LanCtl-Client: lanctl` 和 `Authorization: Bearer <会话令牌>`。登录请求无需 Bearer。示例中的 `SESSION` 表示这份会话，`JTI` 是控制端账本中的凭证 ID。避免在历史命令中直接写入口令。

```bash
./lanctl audit --host 127.0.0.1 --port 8766 --token "$SESSION" --limit 20
./lanctl --json revoke --jti "$JTI" --target-host 127.0.0.1 \
  --target-port 8766 --target-admin-token "$SESSION"
./lanctl --json list
```

控制端与被控端分离时，请将被控端回环管理端口安全转发到控制端本机，指定实际转发端口。CLI 管理请求只接受回环地址。核对返回结果中的 `pushed` 与账本的 `pushedToTarget`。网络中断、登录过期或未收到确认时，用同一个 `jti` 和正确的目标参数重试。若多台被控端信任同一身份，需要分别通知并保存每台的回执。账本的布尔值无法表示逐台确认状态。

`revoke --all` 只把本地活跃凭证标为过期。紧急批量吊销属于另一条管理命令。下例只预览受影响的密钥，`except_local` 默认排除本机标识，`all` 可包含本机。

```bash
./lanctl emergency-revoke-all --scope except_local --token "$SESSION" --dry-run --yes
```

实际执行前核对目标和数量。去掉 `--dry-run` 将改变被控端信任关系，交互执行时省略 `--yes` 并输入 `REVOKE` 确认。已受理任务不会因吊销自动停止，必要时另在被控端任务页取消。退出后清除终端中临时使用的令牌变量。

## 6. 故障排查

| 现象 | 建议检查 |
| --- | --- |
| 启动失败或提示数据库正被使用 | 核对端口、数据目录权限和现有实例。避免同时启动服务版与前台版。不要手工删除锁文件或数据库 |
| 找不到初始口令 | 查看创建该数据库时的终端或受保护的启动日志，核对实际工作目录。需要恢复时保留完整备份 |
| 登录或写操作出现 `origin_denied` | 使用和 `admin_plane.bind`、`port` 一致的浏览器地址。不要交替使用 `localhost`、`127.0.0.1` 与 `[::1]` |
| 配对预览或确认失败 | 检查时钟和配对码秒数、目录是否存在、目录解析结果是否变化，核对是否已确认过该码 |
| HTTP 401 或 403 | 先区分管理会话和访问令牌，再查有效期、吊销状态、配对上限、当前凭证、目录和命令限制 |
| HTTP 413 或文件超限 | 减小请求，读取时用偏移量，写入时考虑编码后的请求长度 |
| 查不到任务或只看到部分输出 | 核对当前身份、任务 ID、宽限期、是否已被清理，以及输出是否滚动截断 |
| 账本密钥不可用 | 解锁当前用户的系统钥匙串，检查原机器的密钥文件与来源标记，按[升级说明](UPGRADE.md)恢复 |
