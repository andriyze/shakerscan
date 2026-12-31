# Connect your agent to ShakerScan MCP

**Status:** maintained setup guide for the open-source engine. The client introduced
`shakerscan mcp install` in 0.15.0. Run `shakerscan mcp install --help` to see which agents
your installed version supports.

This page registers the ShakerScan MCP server in your coding agent once, permanently, so every
session you open has the ShakerScan tools: list targets and findings, read evidence, and drive
target-bound Hunts. What the tools do and the rules they enforce are in [MCP](mcp.md).

`shakerscan agent <name>` prepares a dedicated workspace and starts the agent there for one
session. You can use both approaches. See the
[comparison](#how-this-differs-from-shakerscan-agent) below.

## Register it with one command

The client writes the entry for you (`pipx install shakerscan`, `uv tool install shakerscan` or
`brew install andriyze/shakerscan/shakerscan`; see [Client](client.md)):

```bash
shakerscan mcp install opencode                                  # an engine on this machine
shakerscan mcp install claude --url http://127.0.0.1:8080        # an engine reached through an SSH tunnel
shakerscan mcp install all --url http://192.168.1.50:8080 --lan  # an engine on a trusted LAN
shakerscan mcp status                                            # where it is registered, and what it runs
shakerscan mcp uninstall cursor
```

Choose `opencode`, `claude`, `codex`, `cursor`, `vscode`, `pi`, `omp`, or `all` for detected clients.
By default the entry applies to all your projects. Use `--project DIR` for one project or
`--dry-run` to preview the changes.

| Agent | `--user` (default) | `--project DIR` |
|---|---|---|
| OpenCode | `~/.config/opencode/opencode.json` (or `.jsonc`) | `DIR/opencode.json` (or `.jsonc`) |
| Claude Code | user scope, written with `claude mcp add-json --scope user` | `DIR/.mcp.json` |
| Codex CLI | `~/.codex/config.toml` | `DIR/.codex/config.toml` |
| Cursor | `~/.cursor/mcp.json` | `DIR/.cursor/mcp.json` |
| VS Code (Copilot) | `~/.copilot/mcp-config.json` | `DIR/.vscode/mcp.json` |
| Pi | `~/.pi/agent/mcp.json` | `DIR/.pi/mcp.json` |
| Oh My Pi (OMP) | `~/.omp/agent/mcp.json` | `DIR/.omp/mcp.json` |

Pi and OMP use the paths above with their default settings. See [Pi and OMP](#pi-and-omp)
for project trust and profile settings.

What the command does, and refuses:

- **It checks first.** It runs the local server command or contacts the HTTPS endpoint to check
  the tool list (`checked: … lists N tools`). It refuses when no engine is configured (the server
  would offer only the public check), when the engine cannot be reached, and when the URL is plain
  `http://` on another host unless you pass `--lan` (see [Security](#security-the-open-source-engine-has-no-login)).
  Nothing is written when a check fails.
- **It changes only ShakerScan entries.** Everything else in the file stays as it was,
  comments, trailing commas and other MCP servers included, and the file is backed up beside
  itself (`.shakerscan-<name>-<id>.bak`) before it changes. Running it again changes nothing.
  A file that is not valid JSON, JSONC or TOML, a symbolic or hard link, or an entry written in a
  form it does not edit is refused with nothing written; fix or move the file and run it again.
- **It writes this client's absolute path**, as found on your `PATH`, so editors with a shorter
  `PATH` still start it. It never writes a token: an entry reads the saved `shakerscan connect`
  instance, or names a token file (`--token-file`, https only).
- **It prints each agent's own check** (for example `claude mcp list`, `codex mcp list`, or `/mcps`
  in OpenCode). Codex gets the longer timeouts described [below](#codex-cli).

For an MCP endpoint that requires a bearer token (an authenticating deployment can serve one),
register the endpoint instead of this client: `shakerscan mcp install claude --http
https://scanner.example.com --token-env SHAKERSCAN_API_TOKEN`. The endpoint's own URL works, and so
does the deployment's address, whose discovery document (`/.well-known/shakerscan`, fetched without
credentials) names what to register. A native HTTP entry names the environment variable, never its value, so
set it in the environment the agent starts from; the check before writing uses the variable,
`--token-file`, or the saved connection of that host.

### An Enterprise deployment: both MCP servers

An Enterprise deployment offers two MCP servers, and an agent needs both to control everything:

| Server | Entry name | What it serves | How it runs |
|---|---|---|---|
| The engine's | `shakerscan` | Scans, findings, Hunts, targets, schedules, ASM, credentials metadata, the catalog: everything in the open-source engine, through the gateway's authorization | this client over stdio, `shakerscan mcp`, reading the token from its file |
| The deployment's own | `shakerscan-enterprise` (the name its discovery document publishes) | the paid features (projects, reports, tickets, alerts and the rest) | its streamable HTTP endpoint, bearer token |

Given the deployment's address, `shakerscan mcp install <agent> --http https://scanner.example.com`
registers both when the discovery document names the engine API (`api_url`) beside its own server:
the engine's entry uses the saved `shakerscan connect` instance of that host, or `--token-file`; with
neither, it is left out and the command says so (`engine: not registered: …`). Each is checked
before anything is written, and the two entries are one write per file. Without `api_url` (an older
deployment) only the server the document lists is registered, as before. Next to a local
`shakerscan` entry, the HTTP entry is named `shakerscan-enterprise`, so both stay available;
`mcp uninstall` removes both.

For a saved Enterprise connection, `shakerscan agent` registers the engine and the deployment's
own servers in `.mcp.json`, `opencode.json`, managed `.omp/mcp.json` files, and Codex when selected.
The deployment's servers use `shakerscan mcp --remote <endpoint>`. That bridge relays the
deployment's server over stdio with the connection's token from its file, so no agent configuration
and no agent environment ever holds the token. An open-source engine publishes no discovery
document, so its workspace has the one server.

Ask the engine's server what ShakerScan can do: `shakerscan_catalog` lists every tool, command and
REST route, the Hunt capabilities and the decisions only a person makes; `shakerscan catalog` prints
the same in a terminal.

On a machine that has only the engine installer, `shakerscan` is the engine launcher, which has no
`mcp install`; install the client as above.

The rest of this page is the reference for writing the entries by hand.

## What you register

The server is a local stdio process, `shakerscan mcp`, which your agent starts itself. There is no
MCP port to open: the process talks to the engine's REST API (port 8080 by default) and to the
agent over its standard input and output.

Pick the line that matches where the engine runs:

| Engine | Server command | Needs |
|---|---|---|
| On this machine | `shakerscan mcp` | the engine install (`curl -fsSL https://install.shakerscan.com \| sh`) |
| On another host in LAN mode | `shakerscan mcp --url http://192.168.1.50:8080` | the client on this machine, the address the server printed |
| On another host, through an SSH tunnel | `shakerscan mcp --url http://127.0.0.1:8080` | the client on this machine, the tunnel below |

The client is `pipx install shakerscan` (or `uv tool install shakerscan`, or
`brew install andriyze/shakerscan/shakerscan`); see [Client](client.md). On the engine host the
installer's own `shakerscan` command already runs the server, with no client needed.

Two things to settle before writing any configuration:

1. **Use the absolute path.** Editors started from a dock or menu often have a shorter `PATH` than
   your terminal, and another program may own the name `shakerscan`. Find the right one with
   `command -v shakerscan` (and `which -a shakerscan` if `shakerscan version` does not print a
   ShakerScan client or engine version), then use that path wherever the examples below say
   `shakerscan`. Typical paths are `~/.local/bin/shakerscan` (installer, pipx, uv) and
   `/opt/homebrew/bin/shakerscan` (Homebrew on Apple silicon). Write it out in full; MCP
   configuration files do not expand `~`.
2. **Check the connection first.** Run the same command the agent will run, as `doctor`:

   ```bash
   shakerscan doctor                                     # engine on this machine
   shakerscan doctor --url http://192.168.1.50:8080      # engine on another host
   ```

   It should say `engine: reachable (healthy)` and `mcp: N tools`. A client with no engine on the
   machine, no `--url` and no saved `shakerscan connect` uses the public check service instead, which
   offers a single tool, `shakerscan_public_check`. That is the usual reason an agent sees only
   one ShakerScan tool.

Instead of `--url` you may save the address once with `shakerscan connect http://192.168.1.50:8080`;
then `shakerscan mcp` alone uses it. The examples keep `--url` so each configuration says which
engine it reaches.

## Security: the open-source engine has no login

The open-source API has no authentication and no per-person identity. Anyone who can reach port
8080 can do everything the MCP tools can, including starting Hunts. The MCP server adds no login
of its own.

- **Same machine:** the engine listens on loopback only; nothing else is needed.
- **LAN mode** (`shakerscan start --lan`): only on a network whose users and devices you trust
  to operate ShakerScan. Traffic is unencrypted. Restrict ports 8080 and 3000 to your own
  machines with a firewall, and never forward them from a router. See [LAN access](lan-access.md).
- **Anywhere else** (a VPS, a cloud host, a shared or untrusted network): keep the engine on
  loopback and reach it through an SSH tunnel. Do not bind it to a public address.

The tunnel, run on your laptop and kept open while you work (`-N` runs no remote command):

```bash
ssh -N -L 8080:127.0.0.1:8080 -L 3000:127.0.0.1:3000 you@scanner-host
```

Port 3000 is the UI, so the links the tools return open in your browser. If this laptop runs its
own engine on 8080, forward another local port (`-L 18080:127.0.0.1:8080`) and use
`--url http://127.0.0.1:18080`. The MCP server refuses a non-loopback API address unless `--url`
names it, and it never sends a bearer token over plain `http://`.

## OpenCode

OpenCode reads `opencode.json` (or `opencode.jsonc`) from the project directory and
`~/.config/opencode/opencode.json` for every project. Add the server under `mcp.servers`:

```json
{
  "$schema": "https://opencode.ai/config.json",
  "mcp": {
    "servers": {
      "shakerscan": {
        "type": "local",
        "command": ["/home/me/.local/bin/shakerscan", "mcp"]
      }
    }
  }
}
```

For an engine on another host, extend `command`:
`["/home/me/.local/bin/shakerscan", "mcp", "--url", "http://192.168.1.50:8080"]`.

OpenCode 1.x put each server directly under `mcp` (`"mcp": {"shakerscan": {"type": "local", …,
"enabled": true}}`); OpenCode 2 still reads that shape. `opencode mcp add shakerscan --
/home/me/.local/bin/shakerscan mcp` writes the entry for you (add `--global` for every project).

Check: start `opencode` and type `/mcps`; `shakerscan` should be connected. A scripted run shows
it in the log: `opencode run --print-logs "list the ShakerScan tools"` prints
`mcp connected server=shakerscan tools=N`.

## Claude Code

Every project, for your user only:

```bash
claude mcp add --scope user shakerscan -- /home/me/.local/bin/shakerscan mcp
claude mcp add --scope user shakerscan -- /home/me/.local/bin/shakerscan mcp --url http://192.168.1.50:8080
```

Use one of the two lines. Everything after `--` is the server command. `--scope user` stores the
entry in `~/.claude.json`; without `--scope` it is added for the current project only, also in
`~/.claude.json`. `claude mcp remove --scope user shakerscan` takes it out again.

One project, shared through version control: `.mcp.json` in the project root (or
`claude mcp add --scope project …`, which writes it):

```json
{
  "mcpServers": {
    "shakerscan": {
      "type": "stdio",
      "command": "/home/me/.local/bin/shakerscan",
      "args": ["mcp", "--url", "http://192.168.1.50:8080"]
    }
  }
}
```

Claude Code asks once, in an interactive session, before it starts a server from a project's
`.mcp.json`. Until then `claude mcp list` shows it as pending approval.

Check: `claude mcp list` shows `shakerscan: … ✔ Connected`; inside a session, `/mcp` lists the
server and its tools. A scripted run can name the file directly:
`claude -p --mcp-config .mcp.json "…"`.

## Codex CLI

Codex keeps MCP servers in `~/.codex/config.toml` (or `.codex/config.toml` in a trusted project):

```bash
codex mcp add shakerscan -- /home/me/.local/bin/shakerscan mcp --url http://192.168.1.50:8080
```

That writes:

```toml
[mcp_servers.shakerscan]
command = "/home/me/.local/bin/shakerscan"
args = ["mcp", "--url", "http://192.168.1.50:8080"]
```

For an engine on this machine, `args = ["mcp"]`. Codex waits 10 seconds for a server to start
and 60 for a tool call. A Hunt action can keep a call open for up to two minutes before it answers
`outcome: "running"` (see [MCP](mcp.md)), so add a longer tool timeout to the table, and a longer
start-up one if the first start is slow:

```toml
tool_timeout_sec = 180
startup_timeout_sec = 30
```

Check: `codex mcp list` shows `shakerscan` as `enabled`; in a Codex session, `/mcp` lists the
connected server and its tools.

## Cursor

`~/.cursor/mcp.json` for every project, or `.cursor/mcp.json` in one project:

```json
{
  "mcpServers": {
    "shakerscan": {
      "type": "stdio",
      "command": "/home/me/.local/bin/shakerscan",
      "args": ["mcp", "--url", "http://192.168.1.50:8080"]
    }
  }
}
```

For an engine on this machine, `"args": ["mcp"]`. The Cursor CLI (`cursor-agent`) reads the same
files.

Check: the MCP section of Cursor's settings lists `shakerscan` with its tools; connection errors
are under Output, `MCP Logs`. The Cursor CLI lists them with `cursor-agent mcp list-tools shakerscan`.

## VS Code (GitHub Copilot)

Current Copilot reads `~/.copilot/mcp-config.json` for every workspace, or `.mcp.json` at a
workspace root (still experimental: the `chat.mcp.workspaceRootConfig.enabled` setting), both with the `mcpServers` shape shown for Cursor above (`"type": "stdio"`,
`command`, `args`).

The older editor-managed files, `.vscode/mcp.json` in a workspace or the profile file opened with
**MCP: Open User Configuration**, use `servers` instead:

```json
{
  "servers": {
    "shakerscan": {
      "type": "stdio",
      "command": "/home/me/.local/bin/shakerscan",
      "args": ["mcp", "--url", "http://192.168.1.50:8080"]
    }
  }
}
```

VS Code says those files belong to its deprecated local harness; prefer the `mcpServers` files
for a new setup.

Check: **MCP: List Servers** in the Command Palette shows `shakerscan` running; in Copilot Chat's
agent mode its tools appear in the tools picker.

## Pi and OMP

- **Pi** uses `PI_CODING_AGENT_DIR` when set. Run `shakerscan mcp install pi` at user scope for
  `shakerscan pi`, which starts Pi with `--no-approve`. A project registration requires Pi to
  trust that project. Check the registration with `pi mcp list` or `/mcp` in Pi.
- **OMP** uses `PI_CONFIG_DIR` for its configuration root under your home directory and
  `OMP_PROFILE` (falling back to `PI_PROFILE`) for a profile. A named, non-default profile uses
  `profiles/<name>/agent/mcp.json` under that root. Run `shakerscan mcp install omp` for permanent
  registration. The `shakerscan omp` launcher manages the workspace's `.omp/mcp.json`, which takes
  precedence over user settings. Check with `/mcp list` in OMP.

If `PI_CODING_AGENT_DIR` points both clients at the same file, `shakerscan mcp install all`
writes one entry and leaves each client on its default timeout. For user-scope Pi registrations
with `--http` and the default token variable, ShakerScan uses its HTTPS bridge so a saved token
can stay in its file.

## Any other MCP client

Any client that starts a stdio server needs only the command and its arguments. Most accept this
shape:

```json
{
  "mcpServers": {
    "shakerscan": {
      "command": "/home/me/.local/bin/shakerscan",
      "args": ["mcp", "--url", "http://192.168.1.50:8080"]
    }
  }
}
```

The server reads these optional environment variables: `SHAKERSCAN_API_URL` (instead of `--url`;
a non-loopback address then also needs `SHAKERSCAN_MCP_ALLOW_REMOTE_API=true`),
`SHAKERSCAN_MCP_CALL_SECONDS` and `SHAKERSCAN_MCP_ACTION_WAIT_SECONDS` (see [MCP](mcp.md)).

For a ShakerScan Enterprise instance, run `shakerscan connect` with the link the console gives you
and register `shakerscan mcp` with no `--url`: the saved connection carries the address and the
token, and the token never goes into the agent's configuration. See [Client](client.md).

## Check it works

1. `shakerscan doctor` (with the same `--url`) reports `engine: reachable (healthy)` and
   `mcp: N tools`.
2. Your client's list (above) shows `shakerscan` connected with the same number of tools, all named
   `shakerscan_…`: read-only ones such as `shakerscan_targets`, `shakerscan_findings` and
   `shakerscan_tool_status`, and the Hunt ones (`shakerscan_hunt_start`, `shakerscan_hunt_get`, …).
   Only `shakerscan_public_check` means the server is not connected to your engine; see step 2 of
   [What you register](#what-you-register).
3. Ask the agent something read-only first:

   > Use the ShakerScan tools: how many targets does the engine have, which scanner tools are
   > ready (`shakerscan_tool_status`), and what are the five most severe open findings?

   Then, on a target you are authorized to test and have already added to ShakerScan:

   > Start a ShakerScan Hunt on target `<target name>` with the goal "check the login and session
   > handling", tell me the budget it was given, and stop after the first capability call.

When a Hunt needs something only a person can allow (a larger budget, a state-changing
capability), the agent gives you a `shakerscan approve <id>` command. Run it in your own
terminal, never inside the agent; see [Hunt permission requests](hunt-permission-requests.md).

### Decisions only a person makes

An agent registered this way was not started by `shakerscan agent`, so nothing in its environment
says it is an agent. It can still run `shakerscan api` from its shell tool. For the requests that
record a person's decision (authorizing a target, an approval receipt, dismissing a finding,
sharing a credential, changing a trust anchor or an operator setting; `shakerscan catalog` lists
them), `shakerscan api` therefore sends the request only when **stdin and stdout are both a
terminal**, as `shakerscan approve` already requires. Anywhere else (an agent's shell tool, a pipe,
a script) it sends nothing, prints the command for you to run in your own terminal and exits 3.
Reads and the agent's own work (scans, Hunt capability calls, a `resolved` status) are unaffected.

#### A person's own scripts

A script of your own that records such a decision without a terminal (cron, CI, a pipeline that
pipes the answer into `jq`) states that it is yours:

```bash
SHAKERSCAN_PERSON_SCRIPT=1 shakerscan api POST /targets/<target-id>/authorization '{"approved_by":"ci"}'
```

Set it on that command only, never in the environment an agent starts from. It has no effect
inside an agent that `shakerscan agent` launched, which is always refused. On an open-source
engine without authentication all of this is a guard rail for an agent that follows its
instructions, not a security boundary: any process on the host can call the API directly.
ShakerScan Enterprise enforces person decisions on the server.

## How this differs from `shakerscan agent`

| | Permanent registration (this page) | `shakerscan agent opencode` |
|---|---|---|
| Where it applies | every session of the client, or one project you chose | one workspace the client prepares (`~/.local/share/shakerscan/agent` by default, or `--here`) |
| What the agent gets | the MCP tools | the MCP tools, plus the operating guide (`AGENTS.md`), the skills, the `/scan`, `/findings` and `/deep-hunt` commands and the Hunt skill as instructions |
| Your own projects and settings | unchanged; ShakerScan sits next to your other MCP servers | the client merges its own entries into the workspace's configuration and reports what else changed between launches |
| Launch bounds | none: bounds the agent proposes become one permission request you approve | `--allow budget.raise:2x` and similar pre-authorize requests inside the bounds you set |
| Kept up to date | the tools come from the engine's live contracts on every start | the guide and skills are refreshed on every launch |
| Agents | Any MCP client. The installer supports the seven clients listed above. | Codex, Claude Code, OpenCode, Pi, OMP, and Antigravity (`agy`) |

Register the server permanently when you want the ShakerScan tools beside your own code and
agents; start `shakerscan agent` for a security session in which the agent should follow the
ShakerScan operating guide. They do not conflict.
