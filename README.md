<div align="center">

# ReliAgent

**A policy and audit kernel for local AI agents.**

The model proposes. Deterministic rules decide. You approve.<br>
Every step lands in a tamper-evident log, and ReliAgent itself never touches the network.

[![test](https://github.com/neomikhe/ReliAgent/actions/workflows/test.yml/badge.svg)](https://github.com/neomikhe/ReliAgent/actions/workflows/test.yml)
[![License: Apache 2.0](https://img.shields.io/badge/License-Apache_2.0-blue.svg)](LICENSE)
![status](https://img.shields.io/badge/status-research%20preview-orange)
![platform](https://img.shields.io/badge/platform-linux%20%7C%20macos%20%7C%20windows-lightgrey)
![rust](https://img.shields.io/badge/rust-1.99.1-b7410e?logo=rust)
![python](https://img.shields.io/badge/python-3.12-3776ab?logo=python&logoColor=white)

[Quick start](#quick-start) · [How it works](#how-it-works) · [Install](#install) · [Commands](#command-reference) · [Security](#security-model) · [Log format](#audit-log-format) · [Limitations](#known-limitations)

<img src="docs/screenshots/agent-approval.png" width="860" alt="A reli run session: the local model proposes writing a three-item to-do list to notes/todo.txt, the deterministic and LLM critics approve it, the user types y at the approval prompt, the file is written and each step is logged with an HMAC.">

<sub>A real session on Windows: the proposal is shown in full, and nothing is written until you type <code>y</code>.</sub>

</div>

> [!IMPORTANT]
> **Research Preview (v0.1.0).** The design is stable enough to try and to
> attack; it is not production software. Read the
> [security model](#security-model) before relying on it.

## Contents

- [Why ReliAgent](#why-reliagent)
- [Highlights](#highlights)
- [How it works](#how-it-works)
- [See it in action](#see-it-in-action)
- [Quick start](#quick-start)
- [Install](#install)
- [Using `reli`](#using-reli)
- [Command reference](#command-reference)
- [Security model](#security-model)
- [Audit log format](#audit-log-format)
- [Known limitations](#known-limitations)
- [Status and roadmap](#status-and-roadmap)
- [Project layout](#project-layout)
- [Development](#development)
- [Licence](#licence)

## Why ReliAgent

Many local agent setups hand the model a shell or direct file access.
That has three consequences:

- **A model's mistake becomes a real action.** A hallucinated or injected
  command runs with your permissions.
- **Prompt injection goes unnoticed.** Text inside a file the agent reads
  can steer it, and nothing in the loop pushes back.
- **There is no trustworthy record.** When something goes wrong, nobody
  can show what was proposed, what was approved and what actually ran.

ReliAgent puts a small Rust kernel between the model and your files, so
that every action is proposed, recorded, checked, approved and only then
executed.

## Highlights

- **The model only proposes.** A local LLM suggests one tool call
  (`write_file`, `read_file`, `list_dir`); it never touches the file
  system itself.
- **Deterministic rules decide.** A Rust policy engine confines every
  path to a sandbox (`cap-std` capabilities, no traversal, no absolute or
  device paths, no control or invisible characters) and caps file size.
  Two critics can veto a proposal; nothing can override the rules.
- **You approve.** Agent proposals wait for your `y` on the terminal; a
  timeout or a missing terminal means *reject*.
- **Logged before it runs.** Every action is written to a SQLite audit
  log as `pending` before the policy check, the prompt or any file access,
  then resolved as `ok`, `rejected` or `error`. Entries are HMAC-SHA256
  chained with a key in the OS keyring, and the last entry is also
  witnessed in the keyring, so edits, deletions and truncation are
  detected (`reli verify`).
- **Read-only when tampered.** A log that fails verification stops every
  action; `reli log` still exports it, without changing a byte.
- **No network from ReliAgent.** The Rust binary makes no outbound calls;
  the Python sidecar talks only to `127.0.0.1:11434` and verifies the
  pinned model's SHA-256 before every run.
- **Verifiable releases.** Self-contained archives (binary + pinned Python
  runtime), signed with cosign, with build provenance and SBOMs.

## How it works

```mermaid
flowchart TB
    you(["reli run 'prompt'"])

    subgraph sidecar ["Python sidecar: proposes, can only reject"]
        direction LR
        agent["Agent<br/>(local model in Ollama)"] --> dcritic["Deterministic<br/>critic"] --> lcritic["LLM<br/>critic"]
    end

    subgraph kernel ["Rust kernel: decides and acts"]
        direction LR
        pending[("Log as<br/>pending")] --> policy{"Policy<br/>engine"}
        policy -- allowed --> human{"You:<br/>y/N"}
        human -- y --> act["Run in the<br/>cap-std sandbox"]
        act --> outcome[("Log the<br/>outcome")]
        policy -. violation .-> outcome
        human -. "n / timeout" .-> outcome
    end

    you --> sidecar
    sidecar -- "proposal over JSON-RPC" --> kernel
```

1. `reli run "<prompt>"` starts the Python sidecar (stdlib only, JSON-RPC
   over stdin/stdout, isolated mode `python -I`).
2. The sidecar checks that Ollama is local, has the pinned model and that
   the weights on disk match [`MODEL_SHA256.txt`](MODEL_SHA256.txt); then
   the agent proposes a tool call and both critics review it.
3. The Rust kernel logs the proposal as `pending` (committed with
   `synchronous = FULL`). If that fails, nothing runs.
4. The policy engine validates it; a violation is logged as `rejected`
   and you are not even asked.
5. You approve or reject on the terminal (60 s timeout).
6. The action runs inside the sandbox and its outcome is logged as a
   second entry linked to the `pending` one.

You trust `reli`, its bundled `python/` folder, your OS account and its
keyring. The log does **not** cover what files contain now (an antivirus
or you can change them later), proposals the critics already rejected
(they never reach the kernel), or anything after someone ran code as you.

## See it in action

**The policy engine decides before anyone is asked.** Leaving the sandbox,
or hiding an invisible character (here U+202E, which can make
`invoice<U+202E>txt.exe` look like `invoiceexe.txt`) in a file name, is
rejected before the disk is touched, and the refusal is logged too.

<img src="docs/screenshots/policy-engine.png" width="860" alt="Two reli write commands are rejected: ../outside.txt because the path is outside the sandbox, and a name containing U+202E because it holds an invisible character. Each refusal gets its own audit HMAC.">

**Tampering is detected, and the kernel stops acting.** After one row of
`audit.db` is edited by hand, `reli verify` reports the entry where the
HMAC chain breaks, and every command that would act refuses to run.

<img src="docs/screenshots/tamper-detected.png" width="860" alt="After entry 2 of audit.db is edited by hand, reli verify and reli write both stop with: audit log corrupted at seq 2, HMAC mismatch; the log fails verification and no action will run.">

<details>
<summary>Plain-text transcript (excerpt of the same session, paths shortened)</summary>

```text
$ reli write notes/hello.txt "Hello from ReliAgent"
[reli] ok: 20 bytes written to C:\demo\sandbox\notes/hello.txt
[reli] audit hmac: d7f1b7847787c3c2289faa8442b56d48f22241e080a48a43a126d1556699d821

$ reli write ../outside.txt "x"
[reli] rejected: path is outside the sandbox: ../outside.txt
[reli] audit hmac: 826912fd1125b8d21f03b9baf0142883359d1e37018358eb9f700525bcdadad6

$ reli run "write a short to-do list to notes/todo.txt"
[reliagent-py] verifying SHA-256 of qwen2.5:7b-instruct-q4_K_M (4.7 GB)...
[reli] proposal: {"tool":"write_file","args":{"path":"notes/todo.txt","content":"- Buy groceries\n- Walk the dog\n- Finish report"}}
[reli] trace: deterministic_critic.verdict=approve
[reli] trace: llm_critic.verdict=approve
[reli] proposal to execute
  tool: write_file
  path: notes/todo.txt
  content (46 bytes):
- Buy groceries
- Walk the dog
- Finish report
  critic: approve (ok)
[reli] approve this proposal? [y/N] (timeout 60s): y
[reli] ok: 46 bytes written to C:\demo\sandbox\notes/todo.txt
[reli] audit hmac: 34aab3c3f87e2e740a8e07124aa1b6cfba47ea519f61c2c83fb303a6590e92e4

$ reli verify
[reli] verify ok: 16 entries, last hmac e9888d478dfd1b7d19bcd8e80a99c135d9977e01c0a15b8be9e10757275c3c0a

# someone edits one row of audit.db by hand…
$ reli verify
[reli] cannot open the audit store: audit log corrupted at seq 2: HMAC mismatch (entry or hmac tampered)
[reli] the log fails verification: no action will run. `reli log` shows and exports it without modifying it; if you deleted ~/.reliagent by hand, run `reli reset --wipe-everything`
```

</details>

## Quick start

**No model needed:** try the whole pipeline with the deterministic test
agent (from a release folder, or a source build as below):

```bash
./reli ping
./reli run --mock-llm "write 'hello' to notes/hi.txt"     # answer y to approve
./reli verify
```

**With the real model:** install [Ollama](https://ollama.com/), then:

```bash
ollama pull qwen2.5:7b-instruct-q4_K_M        # ~4.7 GB, once
OLLAMA_NO_CLOUD=1 ollama serve                # see "Ollama" below
./reli run "create a file called notes.txt with a to-do list"
```

## Install

| Component | Requirement |
|---|---|
| Operating system | Linux x86-64, macOS on Apple Silicon or Windows x86-64 (release builds); other targets from source |
| Model runtime | [Ollama](https://ollama.com/) on `127.0.0.1:11434` with `qwen2.5:7b-instruct-q4_K_M` (~4.7 GB); not needed for `--mock-llm` or the tests |
| Keyring | Windows Credential Manager, macOS Keychain, or a Secret Service on Linux (gnome-keyring, KeePassXC, KWallet) |
| From source only | Rust 1.99.1 (installed by `rustup`), Python 3.12 with [`uv`](https://github.com/astral-sh/uv) |

### Ollama

Real inference needs an Ollama listening on `127.0.0.1:11434` with the
pinned model pulled (tests and `--mock-llm` work without it):

```bash
ollama pull qwen2.5:7b-instruct-q4_K_M   # ~4.7 GB
```

Run Ollama with `OLLAMA_NO_CLOUD=1`. Without it, Ollama contacts
`ollama.com` on its own at start-up and every few hours (model
recommendations, cloud catalogue); ReliAgent needs none of that.

ReliAgent audited the network behaviour of Ollama 0.31.2 with a logging
proxy that denies every request and a watcher on its TCP connections. With
default settings `ollama serve` contacted `ollama.com` as described, which
reveals your IP address and Ollama version but no prompt, output or file
name. With `OLLAMA_NO_CLOUD=1` it made no outbound connection at all.
Inference stayed local in both cases. The desktop app's updater was not
audited. `reli run` warns when it talks to any other version: it works,
but nobody has checked what it connects to.

```bash
OLLAMA_NO_CLOUD=1 ollama serve                 # Linux / macOS
$env:OLLAMA_NO_CLOUD = "1"; ollama serve       # Windows PowerShell
```

For the desktop app, set `OLLAMA_NO_CLOUD=1` as a user environment
variable and restart the app; for the Linux systemd service, run
`sudo systemctl edit ollama` and add `Environment=OLLAMA_NO_CLOUD=1`
under `[Service]`.

### From a release

Each release archive is self-contained: the `reli` binary, a pinned
[python-build-standalone](https://github.com/astral-sh/python-build-standalone)
runtime in `python/` (SHA-256 in [`scripts/pbs.lock`](scripts/pbs.lock))
with the sidecar installed, and this README. No system Python is needed.

1. From <https://github.com/neomikhe/ReliAgent/releases>, download your
   platform's archive **and** its `.cert` and `.sig` files:
   `reli-v0.1.0-linux-x86_64.tar.gz`, `reli-v0.1.0-macos-aarch64.tar.gz`
   (Apple Silicon) or `reli-v0.1.0-windows-x86_64.zip`. There is no Intel
   Mac or ARM Linux build in v0.1.0: build from source there.
2. Verify it (needs [cosign](https://github.com/sigstore/cosign) and a
   signed-in [`gh`](https://cli.github.com/)), then extract and run:

```bash
A=reli-v0.1.0-linux-x86_64.tar.gz
cosign verify-blob --certificate "$A.cert" --signature "$A.sig" \
    --certificate-identity "https://github.com/neomikhe/ReliAgent/.github/workflows/release.yml@refs/tags/v0.1.0" \
    --certificate-oidc-issuer https://token.actions.githubusercontent.com "$A"
gh attestation verify "$A" --repo neomikhe/ReliAgent \
    --signer-workflow neomikhe/ReliAgent/.github/workflows/release.yml

tar -xzf "$A"                                  # or unzip the Windows .zip
cd reli-v0.1.0-linux-x86_64
./reli ping                                    # finds ./python by itself
```

Keep `python/` next to `reli` (that is where `reli` looks for it), and
extract as the user who will run it into a directory only that user can
write: `reli` trusts that folder (see
[Known limitations](#bundled-python-runtime)).
On Linux, `reli` needs `libdbus-1.so.3` and a running Secret Service
(gnome-keyring, KeePassXC, KWallet) for the OS keyring; desktop
distributions have both, minimal containers may not.

### From source

Requirements: Rust **1.99.1** (pinned in
[`rust-toolchain.toml`](rust-toolchain.toml), installed automatically by
`rustup`) and Python **3.12** with [`uv`](https://github.com/astral-sh/uv).
On Linux, also the D-Bus headers and `pkg-config`
(`sudo apt-get install libdbus-1-dev pkg-config` on Debian/Ubuntu,
`dbus-devel pkgconf` on Fedora).

```bash
git clone https://github.com/neomikhe/ReliAgent.git
cd ReliAgent

# Rust side
cargo build --release

# Python sidecar: `uv sync` creates python-core/.venv with the package installed
(cd python-core && uv sync --extra dev)

# Tell reli which interpreter runs the sidecar
export RELI_PYTHON="$PWD/python-core/.venv/bin/python"      # Windows: python-core\.venv\Scripts\python.exe

# Smoke tests
cargo test
(cd python-core && uv run pytest)
./target/release/reli ping
```

`cargo test` starts real Python processes: it needs `python3` (`python`
on Windows) on `PATH`. If that is missing or is the Microsoft Store alias,
set `RELI_TEST_PYTHON` to the venv interpreter (see
[Development](#development)).

`reli` looks for the sidecar interpreter in this order: `--python <path>`,
`$RELI_PYTHON`, `python/` next to the `reli` executable (release layout),
then `python3` (`python` on Windows) from `PATH`. It starts it in isolated
mode (`python -I`), so that interpreter must have `reliagent_python`
installed. To build a release-style directory locally, see
[Packaging](#packaging).

## Using `reli`

The examples use `./reli` from a release folder; with a source build, use
`./target/release/reli` (and `RELI_PYTHON` set as above).

### Ask the agent

```bash
./reli sandbox path        # where the agent may work (~/ReliAgent_Sandbox)
./reli run "create a file called notes.txt with a to-do list"
```

Before the first inference, `reli run` checks that Ollama is reachable,
that it has the pinned model, and that the model file on disk matches the
SHA-256 in [`MODEL_SHA256.txt`](MODEL_SHA256.txt). If any check fails it
stops and tells you what to do (start Ollama, `ollama pull ...`, or
re-download a model that does not match).

`reli run` shows the exact action it is about to take and asks
`approve this proposal? [y/N]` before any side effect. `y` or `yes`
approves (`s` and `si` are accepted too); anything else, letting the
prompt time out (60 s), or running with `--non-interactive` rejects the
proposal. `--dry-run` only shows the proposal; `--mock-llm` uses the
deterministic test agent (the LLM critic is skipped too), with everything
after it unchanged.

> [!WARNING]
> **`--sandbox` is the jail.** The agent can read and write anything
> under it, and `reli reset --wipe-everything` deletes everything inside
> it. Never point `--sandbox` at a directory that holds anything else.

### Direct commands

`reli write <path> <content>`, `reli read <path>` and `reli ls [path]`
act inside the sandbox without asking: typing the command is your
approval. They are policy-checked and logged exactly like an agent
proposal. On a terminal, `reli read` escapes control characters and ends
the last line, so the status message starts on its own line; redirect it
to get the exact bytes.

### Verify and export the log

```bash
./reli verify
./reli log > audit-export.jsonl
```

`verify` walks the HMAC chain and cross-checks it against the anchor log
and the head witness kept in the OS keyring. A successful verification
prints the number of entries, the most recent HMAC and any action still
waiting for its outcome. A failure prints the sequence number where
tampering was detected, and from then on `reli` stays in **read-only
mode**: every command that would act refuses to run (exit code `3`) until
the log verifies again or you run `reli reset --wipe-everything`, and
nothing is repaired for you.

`log` prints every entry exactly as it is stored, one JSON object per
line, and then reports on stderr whether the log verifies (exit `0`) or
where it breaks (exit `3`). It works on a healthy log too, and it never
modifies the log: it reads through a read-only SQLite connection, never
migrates, and creates no key, anchor or witness. Control and invisible
characters are written as JSON escapes, so the export is safe to `cat`
or `grep` in a terminal. If the database holds anything `reli` never
creates (a view, a trigger, an extra column) it refuses to export and
asks you to analyse a copy. The byte-level format is described in
[Audit log format](#audit-log-format).

Each action appears as two entries: `pending` (written before the policy
check, approval and execution) and its outcome. If `reli` is killed
between the two, the next run records the leftover `pending` as
`abandoned` ("may or may not have run") and names it on the terminal.
Only one `reli` process can use the log at a time; a second one waits
about 2 s and exits with code `6` (busy, not tampering).

### Start over

```bash
# Wipes the sandbox, audit DB, anchors and the keyring entries (HMAC key
# and head witness). Irreversible. Use this instead of deleting
# ~/.reliagent by hand, which would look like tampering.
./reli reset --wipe-everything
```

All audit logs on the machine share one HMAC key, and `reset` deletes
it: if you use several `--audit-dir` values, every *other* log stops
verifying afterwards. Export them with `reli log` first.

## Command reference

| Command | What it does | Exit codes |
|---|---|---|
| `reli run "<prompt>"` | Sends `<prompt>` to the Python sidecar, verifies Ollama and the pinned model, runs the agent/critic loop, gates every proposed tool call on the policy engine + TTY. `--dry-run` only shows the proposal; `--mock-llm` uses the deterministic test agent instead of Ollama. | `0` ok, `1` rejected, `2` bad input, `3` audit, `4` bridge / Ollama / model check, `5` timeout, `6` log in use |
| `reli write <path> <content>` / `reli read <path>` / `reli ls [path]` | Direct actions inside the sandbox: logged and policy-checked like an agent proposal, but **not prompted** (typing the command is your approval). | `0` ok, `1` policy, `2` bad input or I/O, `3` audit, `6` log in use |
| `reli verify` | Re-runs the HMAC chain, anchor and head-witness checks over the whole audit DB. | `0` clean, `3` corrupted, `6` log in use |
| `reli log` | Read-only: prints every audit entry as JSON Lines (invisible and control characters escaped), then the verification result. Also works on a log that fails verification. | `0` clean (or no log yet), `2` output could not be written, `3` corrupted or not verifiable, `6` log in use |
| `reli sandbox path` | Prints the sandbox root. | `0` |
| `reli sandbox status` | Prints sandbox path, audit entry count, last HMAC, keyring label, open actions. | `0` / `3` log fails verification or keyring unreadable / `6` |
| `reli reset --wipe-everything` | Wipes sandbox, audit DB (and its migration backup), anchors, and the keyring entries (including the HMAC key shared by every log). Asks you to type `WIPE` unless `--force`; refuses while another `reli` uses the log. | `0` / `1` aborted / `2` no `--wipe-everything` / `3` partial failure / `6` |
| `reli ping` | Pings the Python sidecar to confirm the bridge is alive. | `0` / `4` |

Global flags: `--sandbox <dir>` (default `~/ReliAgent_Sandbox`),
`--audit-dir <dir>` (default `~/.reliagent`), `--python <path>`,
`--python-cwd <dir>`, and `--non-interactive`, which turns every approval
prompt into an auto-reject (use it in CI and scripts). `reli --help` and
`reli <command> --help` describe each of them.

## Security model

| Protects against | Does not protect against |
|---|---|
| An LLM (or a prompt injection) proposing writes or reads outside the sandbox | Code running as your user account: it can read the keyring and rewrite the log |
| Deceptive file names (control, bidi, zero-width, tag characters) | Look-alike letters from other scripts, Unicode normalisation variants |
| Editing, deleting or truncating the audit log, or planting triggers, views or extra columns in it | Rolling back the OS credential store together with the log (Windows) |
| Acting without a log entry (power loss, crash, log failure) | Changes to files after the action (the log records actions, not file contents) |
| A swapped or tampered model file | Ollama's own network traffic, unless you set `OLLAMA_NO_CLOUD=1` |
| Another account modifying the bundled Python runtime (Linux/macOS) | Another account writing to the release folder on Windows (no ACL check) |

The LLM and the sidecar are untrusted: they can only propose. An attacker
who can change files on disk but cannot run code as you is detected.
Root or administrator access, physical attacks and malicious code already
running as your user are out of scope.

### Attacks and mitigations

| Attack | Mitigation |
|---|---|
| `..` traversal, absolute or drive-relative paths, `\\?\` and `\\.\` prefixes, alternate data streams, null bytes | Rejected by the policy engine before any I/O |
| Control, bidi, zero-width, variation-selector, tag and line-separator characters in a path | Rejected for every tool; the CLI escapes the same set in everything it prints |
| Symlinks that leave the sandbox, including swaps between check and use | Every file is opened through a `cap-std` capability |
| Writes over 10 MiB | Refused before a file handle is opened |
| Prompt injection through file content | Content is opaque bytes for the kernel; whatever the model proposes next goes through the same rules and the same prompt |
| Hostile JSON from the sidecar | Bounded line size and deadlines, typed parsing, nesting limits |
| Modified, reordered, deleted or replayed log entries | HMAC chain, contiguous sequence numbers and unique constraints |
| Truncating the log, or replacing `audit.db` | Anchor log on disk plus a head witness in the OS keyring |
| Triggers, views or extra columns planted in `audit.db` | Byte-for-byte allow-list of the schema and hardened SQLite settings |
| Using the log as a data channel | Arguments are stored only as a hash; refusal reasons are fixed codes |
| Skipping the approval | No terminal, a timeout or `--non-interactive` always means *reject*; the prompt belongs to the kernel, not to the sidecar |

Each one is covered by a test: paths and content in
[`tests/red_team.rs`](tests/red_team.rs), the audit log and the approval
gate next to their code.

### Residual risks

- **Supply chain.** A malicious crate, Python runtime or Ollama build can
  undermine everything above. Versions and hashes are pinned, the sidecar
  has no third-party dependencies, and releases are signed and ship an
  SBOM.
- **Port squatting.** The model check verifies a file, not the process
  listening on `127.0.0.1:11434`. If Ollama is not running, any local
  account can take that port, read your prompts and answer them. It still
  cannot bypass the policy engine or the approval prompt.
- **Only the model weights are pinned.** Ollama's template, system prompt
  and default parameters are not verified.
- **The LLM critic is not independent.** It is the same model as the
  agent, so an injection that steers one can steer the other.
- **The HMAC key lives in process memory** while `reli` runs, so it can
  reach swap, a hibernation file or a crash dump.
- **`args_hash` is an unkeyed hash.** Whoever holds the log or an export
  can confirm a path they already guessed.
- **First run.** Two processes that create the HMAC key within the same
  few milliseconds can end up with different keys. Run the first command
  on a new machine on its own.

### Reporting a vulnerability

Report it privately through
[GitHub's vulnerability form](https://github.com/neomikhe/ReliAgent/security/advisories/new)
(**Security** tab → **Report a vulnerability**), never in a public issue.
Include a minimal reproducer, the commit and your platform; leave out full
`systeminfo` output, which contains host names and addresses.

In scope: anything that escapes the sandbox, forges or alters the log
without `reli verify` noticing, skips the approval, leaks the HMAC key, or
sends traffic anywhere other than `127.0.0.1:11434`. Fixes land on `main`
and in the next `v0.1.x` release.

## Audit log format

Everything needed to verify a log without ReliAgent's code. The current
format is version 2; the number is stored in every row, and any change to
the signed bytes gets a new one.

| What | Where |
|---|---|
| Database | `~/.reliagent/audit.db` (SQLite, WAL, `synchronous = FULL`, exclusive lock) |
| Anchor log | `~/.reliagent/anchors/anchor.log`, one `<sequence_no>\t<hmac>\t<timestamp>` line per row, rotated every 100 lines |
| HMAC key | OS keyring, `reliagent` / `audit-hmac-v1`, 32 bytes |
| Head witness | OS keyring, `reliagent` / `audit-head-v1:<16 hex>`, the `<sequence_no>:<hmac>` of the last row |

Every action that reaches the kernel produces two rows: a `pending` one
committed before the policy check, and a second one whose `resolves` names
it and whose status is `ok`, `rejected` or `error`. Proposals rejected by
the critics, malformed proposals and `--dry-run` never reach the kernel
and are not logged.

**Signed bytes.** `hmac` is the lowercase hex HMAC-SHA256 of this compact
JSON object: UTF-8, no whitespace, keys in this order. `resolves` is
omitted, not `null`, when absent, and `status.reason` is present only for
`error` and `rejected`.

```json
{"sequence_no":0,"timestamp":"…","tool":"write_file","args_hash":"…","status":{"kind":"pending"},"prev_hmac":"GENESIS","hash_format_version":2}
{"sequence_no":1,"timestamp":"…","tool":"write_file","args_hash":"…","status":{"kind":"ok"},"resolves":0,"prev_hmac":"<hmac of row 0>","hash_format_version":2}
```

`args_hash` is the lowercase hex SHA-256 of
`{"path":"<path>","bytes":<content length>}` for `write_file` and of
`{"path":"<path>"}` for `read_file` and `list_dir`. The content itself is
never logged.

**A log verifies when**, walking the rows by `sequence_no`:

1. Numbers start at 0 and are contiguous, and `prev_hmac` is the previous
   row's `hmac` (`"GENESIS"` for the first).
2. The HMAC recomputes, and `status_reason` is `NULL` exactly for
   `pending` and `ok`.
3. At most one `pending` row is open at a time, and each resolution
   matches the open one's `tool` and `args_hash`.
4. Version 1 rows (one row per action, `ok` or `rejected`, no `resolves`)
   appear only before the first version 2 row.
5. The schema holds only `reli`'s own tables, columns and indexes.
6. The last anchor line agrees with the database, and the log is not
   shorter than its head witness.

<details>
<summary>Independent verifier in Python (rules 1 to 4)</summary>

Run it while `reli` is not running, or on a copy. Rules 5 and 6 have to be
checked separately.

```python
import hashlib, hmac, json, sqlite3

class Corrupted(Exception):
    pass

def check(condition, message):
    if not condition:
        raise Corrupted(message)

def verify(db_path, key: bytes) -> None:
    conn = sqlite3.connect(f"file:{db_path}?mode=ro", uri=True)
    rows = conn.execute("""
        SELECT sequence_no, timestamp, tool, args_hash, status_kind,
               status_reason, resolves_seq, prev_hmac, hmac, hash_format_version
          FROM audit_entries ORDER BY sequence_no ASC
    """).fetchall()

    expected_prev, seen_v2, open_pending = "GENESIS", False, {}
    for i, (seq, ts, tool, args_hash, kind, reason, resolves,
            prev_hmac, stored_hmac, version) in enumerate(rows):
        check(seq == i, f"gap or reorder at {seq}")
        check(version in (1, 2), f"unsupported format version at {seq}")
        check(prev_hmac == expected_prev, f"chain break at {seq}")
        check((reason is None) == (kind in ("pending", "ok")),
              f"status_reason does not match status at {seq}")

        status = {"kind": kind}
        if kind in ("error", "rejected"):
            status["reason"] = reason
        payload = {"sequence_no": seq, "timestamp": ts, "tool": tool,
                   "args_hash": args_hash, "status": status}
        if resolves is not None:
            payload["resolves"] = resolves
        payload["prev_hmac"] = prev_hmac
        payload["hash_format_version"] = version
        message = json.dumps(payload, separators=(",", ":"), ensure_ascii=False)
        expected = hmac.new(key, message.encode("utf-8"), hashlib.sha256).hexdigest()
        check(hmac.compare_digest(expected, stored_hmac), f"hmac mismatch at {seq}")

        if version == 1:
            check(not seen_v2 and kind in ("ok", "rejected") and resolves is None,
                  f"invalid v1 row at {seq}")
        elif kind == "pending":
            seen_v2 = True
            check(resolves is None and not open_pending,
                  f"pending at {seq} while another action is open")
            open_pending[seq] = (tool, args_hash)
        else:
            seen_v2 = True
            check(open_pending.pop(resolves, None) == (tool, args_hash),
                  f"row {seq} does not resolve the open pending action")
        expected_prev = stored_hmac
```

</details>

## Known limitations

### Platforms

- **Windows.** `reli.exe` is not code-signed, so SmartScreen warns on the
  first run: verify the archive, then choose **More info → Run anyway**.
  Paths over 260 characters can fail with an I/O error. `reli` sets no
  ACLs, so keep the release folder and any custom `--audit-dir` inside
  your user profile.
- **macOS.** The binary is not notarised: after verifying the archive, run
  `xattr -dr com.apple.quarantine <folder>`. The first command asks for
  Keychain access.
- **Linux.** The release binary is built on Ubuntu 24.04; if it reports a
  missing `GLIBC_2.xx`, build from source. Without a running Secret
  Service `reli` refuses to start (exit code `3`), because there is no
  weaker fallback for the key.
- **Antivirus software** may change or quarantine files in the sandbox,
  and `reli verify` does not notice. Do not exclude `~/.reliagent` from
  scanning.

### Audit log

- Keep `~/.reliagent` on a local disk: SQLite locks are unreliable on
  network file systems.
- Deleting that directory by hand, or restoring an old backup of it, looks
  like tampering. Use `reli reset --wipe-everything`.
- Opening a log written by an earlier development build migrates it one
  way to format 2, after copying it to `audit.db.schema1.bak`.

### File names

Names with control or invisible characters are refused. That includes
emoji that need a joiner or a variation selector and some Persian, Urdu or
Indic names. Other Unicode is accepted.

### Bundled Python runtime

- `reli` runs whatever interpreter sits in its `python/` folder. On Linux
  and macOS it refuses that folder when another account can write to it,
  which is always the case on file systems without POSIX permissions
  (FAT, exFAT, some network mounts).
- `--python` and `RELI_PYTHON` take precedence over the bundled runtime
  and skip that check. `reli ping` prints which interpreter is used.
- CPython security fixes arrive only with a new ReliAgent release.

### Model

- The blob must be readable by your user. Linux service installs keep it
  under `/usr/share/ollama`, owned by `ollama`; if it cannot be read,
  `reli run` stops instead of skipping the check.
- Without a supported GPU, one `reli run` takes about a minute.

## Status and roadmap

| Area | Status |
|---|---|
| Rust kernel (policy engine, sandbox, HMAC chain) | Implemented, 200+ unit tests and property tests |
| CLI (`run`, `write`, `read`, `ls`, `verify`, `log`, `sandbox`, `reset`, `ping`) | Implemented |
| Python sidecar (orchestrator, critics, Ollama client) | Implemented, standard library only. Tested against a local fake server and Ollama 0.31.2 |
| Model pinning (`qwen2.5:7b-instruct-q4_K_M`) | Weights re-checked on every `reli run` |
| Red-team suite | 27 vectors: 23 run, 4 wait for the feature they test |
| CI | fmt, clippy and all tests on Linux, macOS and Windows, plus the Python suite, CodeQL and Dependabot |
| Self-contained releases | Built, smoke-tested, signed and attested by the release workflow |

| Not in v0.1 | Planned for |
|---|---|
| Several actions per run, with session quotas | v0.2 |
| `grant_scope`: pre-approval limited by path and time | v0.2 |
| Reading outside the sandbox with an allow-list | v0.2 |
| `http_get` with a domain allow-list | v0.2 |
| Windows code signing and macOS notarisation | v0.2 |
| Graphical interface (Tauri) | v0.2 or later |
| Code execution (WASI or RustPython) | v0.3 |
| Byte-exact RFC 8785 arguments | Next hash format |

## Project layout

```
ReliAgent/
├── src/                    # Rust crate
│   ├── main.rs
│   ├── cli.rs              # commands, output sanitising, interpreter choice
│   ├── approval.rs         # TTY gate + 60 s timeout
│   ├── bridge/             # JSON-RPC over stdin/stdout to Python
│   └── kernel/
│       ├── policy.rs       # path rules, size caps, unsafe characters
│       ├── sandbox.rs      # cap-std capability root
│       ├── tools.rs        # write_file / read_file / list_dir
│       ├── audit.rs        # AuditEntry, HMAC chain
│       ├── store.rs        # SQLite persistence, schema checks, reli log reader
│       ├── anchor.rs       # rotating anchor log
│       ├── head.rs         # head witness (last entry, kept in the keyring)
│       ├── keyring.rs      # OS keyring binding
│       └── migrations/     # v1.sql, v2.sql
├── python-core/            # Python sidecar (uv, uv_build backend)
│   ├── src/reliagent_python/
│   │   ├── main.py         # JSON-RPC server over stdin/stdout (NDJSON)
│   │   ├── orchestrator.py
│   │   ├── critic.py
│   │   ├── llm_client.py   # client protocol + deterministic mock
│   │   ├── ollama_http.py  # stdlib HTTP client, loopback-only
│   │   ├── model_integrity.py  # pinned model SHA-256 check
│   │   └── prompts/        # system prompts of the agent and the critic
│   └── tests/
├── tests/
│   ├── bridge_jsonrpc.rs   # cross-process bridge integration
│   └── red_team.rs         # 27 adversarial vectors
├── scripts/                # release packaging (pinned Python runtime)
├── docs/screenshots/       # images used in this README
├── MODEL_SHA256.txt        # public copy of the model pin
└── .github/                # CI, release workflow, Dependabot
```

## Development

Set up the toolchains as in [From source](#from-source), then run the same
checks as CI:

```bash
cargo fmt --all -- --check
cargo clippy --all-targets --locked -- -D warnings
cargo test --locked
cargo test --locked --test bridge_jsonrpc -- --ignored   # real sidecar, needs the venv
(cd python-core && uv run pytest)
```

No test needs Ollama. The bridge tests start `python3` (`python` on
Windows); when that is missing or is the Microsoft Store alias, point
`RELI_TEST_PYTHON` to the venv interpreter. `RELI_SIDECAR_DEBUG=1` prints
full Python tracebacks. Avoid a plain `cargo test -- --ignored`: it also
runs the red-team vectors that wait for a future feature.

### Contributing

- The most useful contributions are red-team vectors and bug reports with
  a failing test. Name new vectors `vNN_short_description` in
  [`tests/red_team.rs`](tests/red_team.rs).
- Open an issue before adding a tool, a dependency or anything that uses
  the network.
- A change to the signed bytes needs a new `hash_format_version` and a
  migration. A change that weakens a security claim has to update this
  README in the same commit.
- Commits follow `feat:`, `fix:`, `docs:`, `test:`, `refactor:`, `ci:`,
  `build:` or `chore:`, in English and in the imperative.
- Contributions are licensed under the Apache License 2.0. Be respectful:
  harassment is not tolerated in issues, reviews or discussions.

### Packaging

```bash
CARGO_ENCODED_RUSTFLAGS="$(bash scripts/release_rustflags.sh)" cargo build --release --locked
bash scripts/package_release.sh x86_64-pc-windows-msvc target/release/reli.exe dist/reli
```

`package_release.sh` downloads the Python runtime pinned in
[`scripts/pbs.lock`](scripts/pbs.lock), checks its SHA-256, installs the
sidecar into it, smoke-tests a copy of the bundle, and fails if any path
of the build machine is left inside. The scripts run on Linux, macOS and
Git Bash.

To bump the runtime, pick a python-build-standalone release at least two
weeks old, stay on Python 3.12, copy every digest from its `SHA256SUMS`
and package at least one platform.

<details>
<summary>Release checklist (maintainers)</summary>

1. `main` is green on every platform, and the version matches in
   `Cargo.toml`, `python-core/pyproject.toml`,
   `python-core/src/reliagent_python/__init__.py` and the `about` text in
   `src/cli.rs`.
2. An [OSV](https://osv.dev) query of every package in `Cargo.lock` and
   `python-core/uv.lock` returns nothing. An empty Dependabot alert list
   is not enough: RustSec advisories can take weeks to show up there.
3. The pins Dependabot does not track are current: `rust-toolchain.toml`,
   `UV_VERSION` and `PYTHON_VERSION` in `test.yml`, `scripts/pbs.lock`,
   the runner images in `release.yml` and `AUDITED_OLLAMA_VERSIONS` in
   the sidecar.
4. Push the tag (`git tag vX.Y.Z && git push origin vX.Y.Z`). The workflow
   builds, signs and uploads everything to a draft release.
5. Verify and run at least one archive per platform (`./reli ping` and a
   `--mock-llm --dry-run`), then publish the draft.

A pushed tag is permanent: its signatures stay in the public Sigstore log.
Never move or reuse one; fix the problem and release the next version.

Dependency updates that need care: `sigstore/cosign-installer` v4 installs
cosign v3, whose `sign-blob` requires `--bundle`; `sha2` and `hmac` move
together, with the audit test vectors unchanged; `rusqlite` majors change
the bundled SQLite; and `cap-std` updates must be checked on macOS and
Windows, where its portable resolver is used.

</details>

## Licence

[Apache License 2.0](LICENSE).

Third-party components you install separately have their own licences:

- Qwen2.5-7B-Instruct weights: [Apache 2.0](https://huggingface.co/Qwen/Qwen2.5-7B-Instruct/blob/main/LICENSE)
  (other Qwen2.5 sizes use different licences).
- Ollama: [MIT](https://github.com/ollama/ollama/blob/main/LICENSE).
