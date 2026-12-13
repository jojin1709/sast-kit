<p align="center">
  <img src="docs/assets/logo.svg" width="120" height="120" alt="sast-kit Logo" />
</p>

<h1 align="center">sast-kit</h1>

<p align="center"><em>Find the route. Trace the taint. Catch the sink.</em></p>

<p align="center"><em>An attack-surface and auth-aware SAST scanner for Python Flask and FastAPI apps, written in Rust.</em></p>

<p align="center"><sub><strong>Status:</strong> early-stage pre-release (v0.1.1) — rules, output formats, and interfaces may change between versions.</sub></p>

<p align="center">
  <a href="LICENSE"><img src="https://img.shields.io/badge/License-MIT-2ea043?style=flat-square" alt="License: MIT"></a>
  <a href="https://www.rust-lang.org"><img src="https://img.shields.io/badge/Made%20with-Rust-DEA584?style=flat-square&amp;logo=rust&amp;logoColor=black" alt="Made with Rust"></a>
  <a href="https://github.com/jojin1709/sast-kit"><img src="https://img.shields.io/github/stars/jojin1709/sast-kit?style=social" alt="GitHub stars"></a>
  <a href="https://github.com/sponsors/jojin1709"><img src="https://img.shields.io/github/sponsors/jojin1709?style=social&amp;label=Sponsor" alt="GitHub Sponsors"></a>
</p>

<p align="center">Route → Source → Propagation → Sink · Auth-aware route analysis · Deterministic parallel scanning</p>

<p align="center">
  <a href="#quick-start">Quick Start</a> ·
  <a href="#example-output">Example</a> ·
  <a href="#rules">Rules</a> ·
  <a href="#development">Development</a> ·
  <a href="https://github.com/jojin1709/sast-kit/issues">Issues</a>
</p>

<p align="center">Made in India 🇮🇳 by <a href="https://github.com/jojin1709">JOJIN JOHN</a> · <a href="https://github.com/sponsors/jojin1709">❤️ Sponsor me</a> · <a href="https://www.linkedin.com/in/jojin-john/">LinkedIn</a></p>

<sub>sast-kit statically analyzes your source code. It never executes scanned code and reports "no visible auth" — it does not claim a route is exploitable.</sub>

---

## Run it

**Option A — download a pre-release archive** from
[Releases](https://github.com/jojin1709/sast-kit/releases/tag/v0.1.1):
`scanner-v0.1.1-windows-x86_64.zip`,
`scanner-v0.1.1-linux-x86_64.tar.gz`, or
`scanner-v0.1.1-macos-arm64.tar.gz`. Each archive contains the binary,
`rules/`, `README.md`, and `LICENSE`.

```powershell
# Windows (PowerShell)
Invoke-WebRequest https://github.com/jojin1709/sast-kit/releases/download/v0.1.1/scanner-v0.1.1-windows-x86_64.zip -OutFile scanner.zip
Expand-Archive scanner.zip -DestinationPath sast-kit-v0.1.1
.\sast-kit-v0.1.1\scanner.exe scan --path C:\path\to\your\app --rules .\sast-kit-v0.1.1\rules
```

```sh
# Linux/macOS (use the macos-arm64 archive name on macOS)
curl -LO https://github.com/jojin1709/sast-kit/releases/download/v0.1.1/scanner-v0.1.1-linux-x86_64.tar.gz
tar -xzf scanner-v0.1.1-linux-x86_64.tar.gz
./scanner scan --path /path/to/your/app --rules rules
```

**Option B — build from source** (you need a stable Rust toolchain and a C compiler — see [Quick Start](#quick-start)):

```sh
git clone https://github.com/jojin1709/sast-kit.git
cd sast-kit
cargo build --release
```

On Windows the binary is `target\release\scanner.exe`; on Linux/macOS it is `./target/release/scanner`.

### Scan your own folder

```sh
# Linux/macOS
./target/release/scanner scan --path /path/to/your/app --rules rules

# Windows (PowerShell)
.\target\release\scanner.exe scan --path C:\path\to\your\app --rules rules
```

### Write SARIF output

```sh
./target/release/scanner scan --path /path/to/your/app --rules rules --format sarif --output report.sarif
```

### Exit codes

| Code | Meaning |
| --- | --- |
| `0` | No findings (public login/register *notes* alone also exit 0) |
| `1` | Findings reported |
| `2` | Scanner error — e.g. invalid/missing rules (including an empty `--rules` folder), unreadable/skipped files, or no Python files found |

---

## Why sast-kit

- **Attack-surface first** — Maps every Flask/FastAPI route (method, path incl. blueprint/router prefixes, handler) and whether it has visible auth: `login_required`/`jwt_required`, qualifying `before_request` guards, or FastAPI `Depends`/`Security` auth dependencies.
- **Taint from real sources** — Handler path/query/body parameters (excluding `Depends`-injected ones) and `flask.request.*` reads are taint origins, tracked through assignments, branches, loops, `try`/`except`, `with`, f-strings, `.format`, `%`, `+`, subscripts, and unpacking to a fixed point over each function's CFG.
- **Sink precision** — Only the SQL query argument counts for `execute` (bound parameters are safe), shell-command rules distinguish `shell=True` strings from fixed-program lists, path rules check only the path argument (`open`, Flask `send_file`, FastAPI `FileResponse`), and SSRF rules check only the URL argument (`requests.*`, `httpx.*`, `urllib.request.urlopen`). Sanitizers remove only the sink kinds they declare; `os.path.join` is not a sanitizer.
- **Partial files stay in analysis** — A file with parse errors keeps its tree-sitter tree, warns with file/line/column, and counts as *partially parsed* instead of being silently skipped. Files are skipped only when unreadable or unparseable to a tree, and this is counted too.
- **Deterministic by construction** — Parallel walking/parsing with rayon, but all output is sorted with total-order tiebreakers, so identical invocations produce identical output.

---

## Example Output

Real output of `scanner scan --path tests\fixtures\vuln_app.py --rules rules` on
Windows (exit code 1):

<details>
<summary>Full terminal output (5 findings, miette snippets)</summary>

```text
Scanned 1 Python file(s).
Parsed successfully: 1
Partially parsed: 0
Skipped: 0
Unknown ops: 0

Routes:
Method   Path                         Handler                  Auth
GET      /users/<int:user_id>         get_user                 Protected
GET      /run                         run_command              Protected
GET      /file                        read_file                Protected
GET      /fetch                       fetch_url                Protected
POST     /users                       create_user              Unprotected

Findings: 5
tests\fixtures\vuln_app.py:23:5: python.sqli.execute: tainted data reaches SQL sink
  route: GET /users/<int:user_id> handler get_user
  taint: user_id (tests\fixtures\vuln_app.py:21) -> assignment (tests\fixtures\vuln_app.py:22)
  python.sqli.execute

    x tainted data reaches SQL sink
      ,-[21:1]
   20 | @login_required
   21 | def get_user(user_id):
      : ^^^^^^^^^^^|^^^^^^^^^^
      :            `-- source: user_id
   22 |     query = f"SELECT id, name FROM users WHERE id = {user_id}"
   23 |     cursor.execute(query)
      :     ^^^^^^^^^^|^^^^^^^^^^
      :               `-- sink
   24 |     return {"id": user_id}
      `----
tests\fixtures\vuln_app.py:29:14: python.cmdi.subprocess: tainted data reaches command sink
  route: GET /run handler run_command
  taint: cmd (tests\fixtures\vuln_app.py:28)
  python.cmdi.subprocess

    x tainted data reaches command sink
      ,-[28:1]
   27 | @fastapi_app.get("/run")
   28 | def run_command(cmd: str, user=Depends(get_current_user)):
      : ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^|^^^^^^^^^^^^^^^^^^^^^^^^^^^^
      :                              `-- source: cmd
   29 |     result = subprocess.run(cmd, shell=True, capture_output=True, text=True)
      :              ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^|^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^
      :                                             `-- sink
   30 |     return {"output": result.stdout}
      `----
tests\fixtures\vuln_app.py:37:10: python.path-traversal.open: tainted data reaches file path sink
  route: GET /file handler read_file
  taint: request.args (tests\fixtures\vuln_app.py:35) -> assignment (tests\fixtures\vuln_app.py:36)
  python.path-traversal.open

    x tainted data reaches file path sink
      ,-[36:5]
   35 | def read_file():
   36 |     path = request.args["id"]
      :     ^^|^
      :       `-- source: request.args
   37 |     with open(path) as fh:
      :          ^^^^^|^^^^
      :               `-- sink
   38 |         return {"content": fh.read()}
      `----
tests\fixtures\vuln_app.py:43:16: python.ssrf.requests: tainted data reaches URL sink
  route: GET /fetch handler fetch_url
  taint: url (tests\fixtures\vuln_app.py:42)
  python.ssrf.requests

    x tainted data reaches URL sink
      ,-[42:1]
   41 | @fastapi_app.get("/fetch")
   42 | def fetch_url(url: str, user=Depends(get_current_user)):
      : ^^^^^^^^^^^^^^^^^^^^^^^^^^^^|^^^^^^^^^^^^^^^^^^^^^^^^^^^
      :                             `-- source: url
   43 |     response = requests.get(url)
      :                ^^^^^^^^|^^^^^^^^
      :                        `-- sink
   44 |     return {"status": response.status_code}
      `----
tests\fixtures\vuln_app.py:48:1: python.auth.missing-route-auth: POST /users handler create_user has no visible auth
  route: POST /users handler create_user
  python.auth.missing-route-auth

    ! POST /users handler create_user has no visible auth
      ,-[48:1]
   47 | @app.route("/users", methods=["POST"])
   48 | def create_user():
      : ^^^^^^^^^|^^^^^^^^
      :          `-- sink
   49 |     data = request.get_json()
      `----
```

</details>

With `--format sarif`, the same findings are emitted as SARIF 2.1.0:
taint findings carry `codeFlows` (source→sink; route-auth findings do
not), rule metadata comes from each rule's `cwe`/`security-severity`
YAML fields, and `partialFingerprints` are line-number independent.

Suppress a finding with a comment on the same or preceding line:

```python
# sast-ignore: python.sqli.execute
cursor.execute(query)
```

---

## How It Works

```mermaid
flowchart LR
    SRC["Python source"] --> PARSE["tree-sitter parse<br/>(partial trees kept)"]
    PARSE --> IR["IR lowering<br/>(per-function CFG)"]
    PARSE --> ROUTES["Route + auth extraction"]
    IR --> TAINT["Taint worklist<br/>(to fixed point)"]
    ROUTES --> AUTH["Route-auth rule"]
    TAINT --> SINK["Sink rules"]
    AUTH --> OUT["Findings"]
    SINK --> OUT
```

| Stage | Responsibility |
| --- | --- |
| `src/parser/` | `.gitignore`-respecting `.py` walk, parallel tree-sitter parsing, partial-parse warnings. |
| `src/ir/` | Python → IR (`Assign`, `Call`, `Load`, `Store`, `Return`, `Unknown`) over petgraph CFGs, with spans and import-alias resolution. |
| `src/analysis/` | Route/auth extraction, the taint engine, sink/sanitizer rules, and `sast-ignore` suppression. |
| `src/cli.rs` | `scanner scan` command and exit codes. |
| `src/report/` | Terminal traces with miette snippets and SARIF 2.1.0 (`codeFlows`, fingerprints). |

---

## Rules

Rules are YAML files in a directory passed with `--rules`, loaded into typed structs with unknown fields rejected:

| Rule | Kind | Detects |
| --- | --- | --- |
| `python.sqli.execute` | taint | User data reaching a SQL `*.execute` query argument |
| `python.cmdi.subprocess` | taint | User data reaching a shell command (`shell=True`, `os.system`, tainted program) |
| `python.path-traversal.open` | taint | User data reaching an `open()` / `send_file` / `FileResponse` path argument |
| `python.ssrf.requests` | taint | User data reaching a `requests.*` / `httpx.*` / `urlopen` URL argument |
| `python.auth.missing-route-auth` | route-auth | State-changing or sink-reaching routes with no visible auth |

Custom rule example:

```yaml
schema: 1
id: python.sqli.execute
type: taint
description: "User-controlled data reaches a SQL execute call"
cwe: 89
security-severity: "8.6"
sinks:
  - patterns: ["*.execute"]
    kind: sql
    arg_index: 0
sanitizers:
  - pattern: "int"
    removes: [sql]
```

Invalid rules (unknown fields, `schema != 1`, duplicate ids, unknown sink kinds) fail the scan with the file and field named.

---

## Quick Start

**Build requirements:** a stable Rust toolchain (current stable; the
crate uses edition 2024) and a C compiler (`cc`/`clang` on Linux/macOS,
MSVC on Windows) to compile the tree-sitter Python grammar.

```sh
git clone https://github.com/jojin1709/sast-kit.git
cd sast-kit
cargo build --release

./target/release/scanner scan --path <DIR> --rules rules
./target/release/scanner scan --path <DIR> --rules rules --format sarif --output report.sarif
```

Exit codes: `0` = no findings, `1` = findings, `2` = scanner error
(on Windows the binary is `target\release\scanner.exe`). An empty
`--rules` directory (no `.yaml`/`.yml` files) is a scanner error —
never a clean scan.

---

## Development

```sh
cargo fmt
cargo check
cargo clippy --all-targets -- -D warnings
cargo test
```

Exact-output fixture tests live in `tests/fixtures/`: `vuln_app.py` produces exactly one finding per rule, and `safe_app.py` produces none. The phased specification is in `PROMPT.md`; project rules are in `AGENTS.md`.

| Phase | Scope | Status |
| --- | --- | --- |
| 1 | CLI, walker, tree-sitter parsing | ✅ |
| 2 | IR lowering + per-function CFGs | ✅ |
| 3 | Routes and auth extraction | ✅ |
| 4 | Taint engine, rules, `sast-ignore` | ✅ |
| 5 | Terminal traces (miette) + SARIF 2.1.0 | ✅ |

---

## Tested on real apps

Numbers below are from release-build scans of three **deliberately vulnerable** demo apps (static analysis only — none of them was executed), at the commits shown. The first two apps were scanned during development and directly motivated several v0.1.1 precision fixes (auth names and behavioral dependencies, login/register notes, `send_file`/`FileResponse`/`urlopen`/`httpx` sinks); the third was scanned afterwards as an independent check. TP/FP counts classify each *normal* finding (notes excluded) against the app's source.

| App | Commit | Routes found | True positives | False positives | Notes | Known misses |
| --- | --- | --- | --- | --- | --- | --- |
| [guiadeappsec/vuln-flask-web-app](https://github.com/guiadeappsec/vuln-flask-web-app) | `b622a325` | 18/18 | 4 | 0 | 2 | SQLi, command injection, path traversal, SSRF — all via delegated helper functions (cross-function, out of scope) |
| [amin-ale/vibe-playground](https://github.com/amin-ale/vibe-playground) | `23b0b03f` | 11/11 | 5 | 1 | 2 | None in scope (remaining holes are IDOR/mass-assignment-class, out of scope) |
| [dev-abhrajit/VulnShop](https://github.com/dev-abhrajit/VulnShop) | `f201193c` | 11/11 | 3 | 3 | 2 | `/admin` role check (authorization, out of scope); in-body session checks are not detected as auth |

"Routes found" counts method rows (one per HTTP method) against the decorators in each app's source. Notes are public login/register endpoints reported as severity notes, not findings.

## Limitations

- **No cross-function or cross-file taint.** Analysis is per-function: taint does not flow through helper calls, wrapper functions (e.g. a custom `execute_read(sql)`), or across modules. Route handlers that delegate to plain helper functions will be missed.
- **No authorization or IDOR checks.** The route-auth rule reports only routes with *no visible authentication* (and only when the route changes state or reaches a database/file sink). It does not check whether an authenticated user is authorized for a specific object (IDOR/BOLA), role, or tenant — `GET /api/notes/{id}` returning any user's note is out of scope.
- **Auth checks inside a handler body are not detected.** Visible auth means decorators, qualifying `before_request` guards, or FastAPI dependencies. Hand-written checks in the handler body (e.g. `if 'user' not in session: redirect(...)`) are not recognized, so such routes may be reported as having no visible auth.
- **Sink coverage is pattern-based.** Only the call patterns in `rules/*.yaml` are checked (e.g. `*.execute`, `open`/`send_file`/`FileResponse`, `requests.*`/`httpx.*`/`urlopen`); equivalent APIs under other names are missed. Sanitizers remove only the sink kinds they declare.
- **Public auth endpoints are notes.** Login/register routes are reported as severity notes (“public auth endpoint, check rate limiting”) and never fail a scan by themselves.

---

## License & Policies

sast-kit is open source under the **MIT License** — see [`LICENSE`](LICENSE). Copyright (c) 2026 JOJIN JOHN.

<p align="center">
  <sub>Developed by <strong>JOJIN JOHN</strong> · <a href="mailto:jojinn1709@gmail.com">jojinn1709@gmail.com</a> · Independent project, not affiliated with the Python Software Foundation, Flask/Pallets, or FastAPI.</sub>
</p>
