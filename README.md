# Watchtower

<!-- product-intro-video -->
<a href="https://github.com/awdemos/opencode-watchtower/releases/download/intro-video/awdemos-opencode-watchtower-intro.mp4?v=3"><img src="https://github.com/awdemos/opencode-watchtower/releases/download/intro-video/awdemos-opencode-watchtower-preview.gif?v=3" alt="Watchtower intro video preview (click for full video with sound)" width="100%"></a>

<p align="center"><a href="https://github.com/awdemos/opencode-watchtower/releases/download/intro-video/awdemos-opencode-watchtower-intro.mp4?v=3">Watch or download the intro video with sound (MP4)</a> | <a href="https://github.com/awdemos/opencode-watchtower/releases/download/intro-video/awdemos-opencode-watchtower-poster.jpg?v=3">Poster image</a></p>
<!-- /product-intro-video -->


Watchtower is a Python package that sits in front of shell operations (filesystem changes, ssh, kubectl, search tools), checks each request against a JSON policy, runs approved commands in restricted subprocesses, and appends the result to a hash-chained audit log. It ships wrapper binaries for those commands plus a `watchtower.json` tool manifest so an agent framework such as opencode can call them over UTCP (the tool-calling protocol opencode uses).

Package version: 2.0.0 (declared in `pyproject.toml`). License: MIT.

## What it does

1. A command is invoked through one of the safe wrappers, or through the `watchtower` CLI.
2. The request is turned into an intent record (domain, operation, target) and matched against the policy file.
3. The policy returns a verdict: allow, deny, escalate, or shadow.
4. Approved commands run in a restricted subprocess.
5. Every request, including denied ones, is appended to an append-only JSON Lines ledger. Each entry stores the SHA-256 hash of the previous entry, so editing or removing an entry breaks the chain and shows up when you verify the ledger. "Tamper-evident" means exactly that: changes are detectable, not prevented.

When a call is denied or escalated, the caller gets no command output; the decision and the reason are recorded in the ledger instead.

## Requirements

- Python 3.8 or newer
- Bash or Zsh, for the `wt_*` shell functions

The core package uses the Python standard library. `requirements.txt` in the repo root covers test tooling rather than runtime imports.

The safe wrappers shell out to external CLIs, so those tools must be installed for the matching commands to work:

| Command group | Needs on PATH |
|---|---|
| `safe-rm`, `safe-cp`, `safe-mv`, `safe-mkdir`, `safe-touch`, `safe-chown`, `safe-chmod`, `safe-ln` | coreutils |
| `ssh-ls`, `ssh-cat`, `ssh-ps` | `ssh` and a working remote shell |
| `kubectl-exec-read`, `kubectl-get-yaml`, `kubectl-logs` | `kubectl` and a configured context |
| `rg-search` | `rg` (ripgrep) |
| `jq-query` | `jq` |

If the underlying tool is missing, the wrapper fails at execution time; the policy check and the ledger entry still happen.

Optional, and not covered by the test suite: syscall filtering via a seccomp binding, and the Landlock LSM (Linux 5.13+) for filesystem sandboxing. Treat these as untested extras.

## Install

```bash
git clone https://github.com/awdemos/opencode-watchtower.git
cd opencode-watchtower
./install.sh
```

Or install the package directly:

```bash
pip install -e .
# On systems with PEP 668 (externally managed environments, e.g. Homebrew Python, Debian 12+):
pip install -e . --break-system-packages
```

`pip install -e .` puts the console scripts on PATH: `watchtower`, `watchtower-safe`, and the `safe-*`, `ssh-*`, `kubectl-*`, `rg-search`, `jq-query` wrappers.

The `wt_*` commands are shell functions defined in `watchtower.sh` at the repo root. Source that file from your shell startup file to use them:

```bash
source /path/to/opencode-watchtower/watchtower.sh
```

## Quick start

```bash
wt_init                       # create the ledger directory and install the default policy
wt_status                     # show initialization status
wt_tail                       # recent ledger entries
wt_verify                     # check the ledger hash chain
wt_export ./audit-report.json # export the ledger as JSON
```

## Shell commands

| Command | Purpose |
|---------|---------|
| `wt_init` | Create ledger directory and default policy |
| `wt_clean` | Clear ledger files |
| `wt_stats` | Usage statistics by domain and verdict |
| `wt_watch` | Refreshing dashboard view of the ledger |
| `wt_tail` | Recent ledger entries |
| `wt_alert` | Alert on filesystem mutations |
| `wt_gtfo` | GTFOBins monitoring and alerting |
| `wt_export` | Export ledger as JSON |
| `wt_report` | Usage frequency report |
| `wt_recent` | Show last N entries |
| `wt_status` | Initialization status |
| `wt_verify` | Verify ledger hash chain |

## Safe commands

All of these route through the same guard and ledger.

Filesystem: `safe-rm`, `safe-cp`, `safe-mv`, `safe-mkdir`, `safe-touch`, `safe-chown`, `safe-chmod`, `safe-ln`

SSH: `ssh-ls`, `ssh-cat`, `ssh-ps`

Kubernetes: `kubectl-exec-read`, `kubectl-get-yaml`, `kubectl-logs`

Search: `rg-search`, `jq-query`

## Opencode / UTCP integration

After `pip install -e .`, the safe commands are on PATH. Point opencode at the manifest in this repo:

```json
{
  "imports": ["/path/to/opencode-watchtower/watchtower.json"]
}
```

`watchtower.json` describes the tools an agent can call:

- SSH: `ssh_ls`, `ssh_cat`, `ssh_ps`
- Kubernetes: `kubectl_exec_read`, `kubectl_get_yaml`, `kubectl_logs`
- Search: `rg_search`, `jq_query`
- Filesystem: `safe_rm`, `safe_mkdir`, `safe_touch`, `safe_mv`, `safe_cp`, `safe_chown`, `safe_chmod`, `safe_ln`

`watchtower.installed.json` is the copy written during installation. The flow from the agent's point of view is: call a tool, Watchtower evaluates policy, and the agent gets either the command output or a refusal, with the decision recorded either way.

## Policies

The bundled default policy is `policies/default.json`. `wt_init` copies it to the runtime location, `~/.watchtower/policy.json`, which is the file the guard reads.

```json
{
  "version": "2.0.0",
  "policies": [
    {
      "name": "allow-tmp-read",
      "priority": 100,
      "match": {
        "domain": "filesystem",
        "operation": "read"
      },
      "condition": "target.path.startswith('/tmp/')",
      "action": "allow",
      "audit": "standard",
      "risk_level": "low"
    }
  ]
}
```

Rules are matched in `priority` order.

| Action | Behavior |
|--------|----------|
| `allow` | Execute and log |
| `deny` | Block and log |
| `escalate` | Hold for approval |
| `shadow` | Execute with extra logging |

Conditions are a restricted subset of Python expressions evaluated against the intent and identity records:

```python
target.path.startswith('/home/') and '..' not in target.path
identity.capabilities.count('fs:read') > 0
any(target.path.startswith(p) for p in ('/etc', '/usr'))
```

## Audit ledger

Ledger files live in `~/.watchtower/` as `ledger-*.jsonl`, one JSON object per line. A simplified entry looks like this (illustrative, not a fixed format):

```json
{
  "seq": 1,
  "timestamp": "2024-01-15T10:30:00Z",
  "data": {
    "identity": {"principal": "user:alice", "capabilities": ["fs:read"]},
    "intent": {"domain": "filesystem", "operation": "read", "target": {"path": "/tmp/test.txt"}},
    "decision": {"verdict": "allow", "matched_rules": ["allow-tmp-read"]}
  },
  "prev_hash": "...",
  "hash": "..."
}
```

`wt_verify` walks the chain and reports the first entry whose stored hash does not match its contents.

## GTFOBins monitoring

GTFOBins is a public list of Unix binaries that can be abused for privilege escalation or shell access. Watchtower bundles a GTFOBins dataset in `gtfo.json`, with its shape described by `gtfo.schema.json`, and checks executed commands against it.

For each command the check looks at:

- whether the binary appears in the dataset
- which flags were passed (for example `-c`, `-exec`, `-p`)
- the execution context (sudo, SUID, file capabilities)

Detections are attached to the ledger entry as annotations, and they can influence the verdict: critical findings escalate for approval, high-risk findings run in shadow mode with extra logging.

```bash
wt_gtfo --list     # list binaries in the dataset
wt_gtfo            # scan the ledger for GTFOBins usage
wt_gtfo --monitor  # watch for new detections
```

An annotation looks roughly like this:

```json
{
  "annotations": {
    "gtfo_alerts": [
      {"binary": "bash", "risk": "critical", "flags": ["shell:-c"]}
    ]
  }
}
```

Risk levels used in policies (`critical`, `high`, `medium`, `low`) are derived from the GTFOBins functions recorded for a binary, such as shell, command execution, file read, file write, SUID, sudo, and capabilities.

## Environment variables

| Variable | Default | Purpose |
|----------|---------|---------|
| `WATCHTOWER_DIR` | `~/.watchtower` | Ledger and policy directory |
| `WT_PYTHON` | `python3` | Python interpreter used for subprocesses |

## Tests

The `tests/` directory holds test modules for the policy engine, guard, ledger, and GTFOBins matching:

```bash
python -m pytest tests
```

## Architecture

See [ARCHITECTURE.md](ARCHITECTURE.md) for the design, trade-offs, and where the project is headed.

## License

MIT
