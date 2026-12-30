# LanHands

**English** · [简体中文](README.zh-CN.md) · [User guide (中文)](docs/USER_GUIDE.md) · [MIT license](LICENSE)

**Give your AI hands across your LAN.**

LanHands lets an AI agent use tools on another computer over the Model Context Protocol (MCP). Pair the controller on the target machine, choose the tools and directories it may use, then issue a short-lived token for the agent. Both machines communicate directly over your network.

For example, an agent on a laptop can read a project folder on a workstation, submit a task there, and check its progress. The workstation keeps a local audit log. You can revoke a single token or stop trusting a controller.

| Program | Where it runs | What it does |
| --- | --- | --- |
| `lanctld` | Target computer | Hosts the MCP endpoint and a loopback-only admin UI. Stores grants, tasks, and audit events. |
| `lanctl` | Controller or target | Manages signing keys, generates pairing codes, issues tokens, checks tasks, and handles revocation. |

> [!IMPORTANT]
> The default MCP listener uses **plain HTTP on `0.0.0.0:8765`**. The example below binds to loopback. For access across machines, use a protected tunnel or a trusted network with restricted ingress. Run the daemon as a low-privilege user and keep credentials outside shared directories.

## Try it on one machine

Install the current stable Rust toolchain. The following commands use a macOS or Linux shell. The admin UI is embedded in the daemon. Node and Python are only used for development and packaging.

### 1. Start the daemon

```bash
git clone https://github.com/huchengyanzu/lanhands.git
cd lanhands
cargo build --locked --bins
DEMO="$(mktemp -d)"
printf '[data_plane]\nbind = "127.0.0.1"\n[storage]\ndata_dir = "%s/data"\n' "$DEMO" > "$DEMO/config.toml"
LANCTLD_CONFIG="$DEMO/config.toml" target/debug/lanctld
```

Keep this terminal open. Visit the [local admin UI](http://127.0.0.1:8766/), sign in with the initial password shown in the terminal and change it under **口令**. Sign in again after the change.

### 2. Pair a controller

In a second terminal at the project root, create a controller identity and request permission to read basic system information.

```bash
target/debug/lanctl init
target/debug/lanctl pair-code --scopes sysinfo --ttl 300
```

The controller keeps its identity in `~/.lanlink`. If you already have an identity, skip `init` and specify its `--kid` when pairing and issuing a token. Each `init` creates a new key.

Copy the last line into **配对授权** in the admin UI. Verify the controller's public key and the `sysinfo` scope before confirming. The pairing code is single-use and expires after five minutes.

### 3. Connect the agent

```bash
target/debug/lanctl issue --host 127.0.0.1 --scopes sysinfo --hours 2
```

Use the last line as the Bearer token in your MCP client's secret store. Keep it out of source control. This build supports Streamable HTTP with protocol version `2026-07-28`.

| Client setting | Value |
| --- | --- |
| Endpoint | `http://127.0.0.1:8765/mcp` |
| Authorization header | `Bearer <access-token>` |
| First tool to call | `sysinfo` |

Ask the agent to report the target's hostname and operating system. Check **审计** in the admin UI for the matching event. Stop the demo daemon with Ctrl+C.

## Available tools

| Scope | Tools | Access |
| --- | --- | --- |
| `sysinfo` | `sysinfo` | Hostname, OS, architecture, and uptime |
| `fs.read` | `fs_list`, `fs_read` | Directory listings and file reads |
| `fs.write` | `fs_write` | File creation, overwrite, and append |
| `shell` | `shell_exec` | Controlled command execution with up to 30 seconds of foreground waiting |
| `tasks` | `tasks_submit`, `tasks_get`, `tasks_list`, `tasks_cancel` | Background command submission and task management |
| `audit.read` | `audit_query` | Target audit events, including activity by other controllers |

The target enforces the intersection of the pairing grant and the current token. Supply the target's existing absolute workspace path with `--ws` at both steps for file and command access. The `tasks` scope permits command execution. Keep grants narrow and use dedicated workspaces. External programs inherit the daemon account's OS privileges.

Tasks use polling for progress. Windows cancellation currently stops the direct child process. A local `lanctl revoke --jti` only updates the controller ledger. To enforce revocation on a target, obtain confirmation from its admin endpoint. See the [user guide](docs/USER_GUIDE.md) for examples and the [upgrade guide](docs/UPGRADE.md) for existing installations.

## Development

```bash
cargo fmt --all -- --check
cargo clippy --locked --all-targets -- -D warnings
cargo test --locked --all --no-fail-fast
bash packaging/check_deps.sh
node --test tests/web_api.mjs
python3 -B tests/packaging_test.py
cargo build --locked --bins
python3 -B tests/release_smoke.py target/debug --ipv6 --long
```

The web tests use Node 22.7 or later. The Unix smoke test creates a temporary home and a separate file key, starts loopback listeners, and runs a 32-second command to verify background execution. For a larger local test, run `python3 -B tests/local_acceptance.py target/release` after building with `cargo build --release --locked --bins`.

## License

[MIT](LICENSE) © 2026 huchengyanzu
