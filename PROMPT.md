# Task: build v0.1 of a Python SAST CLI in Rust

Read `AGENTS.md` first. Work ONE phase at a time. A phase is done only when its gate passes.
After each phase, show the gate output, then STOP and wait for me to say "next".

## Product
An attack-surface and auth-aware scanner for Flask and FastAPI apps.
It maps Route -> Source -> Propagation -> Sink, and reports sensitive routes with no visible auth.
Command: `scanner scan --path <DIR> --rules <DIR> [--format terminal|sarif] [--output <FILE>]`
Exit codes: 0 = no findings, 1 = findings, 2 = scanner error.

## Out of scope (do not build)
Cross-function or cross-file taint, other languages, SCA, secrets, AI fix, diff scanning, web UI.

## Stack
Rust, clap (derive), anyhow, miette, ignore, rayon, tree-sitter, tree-sitter-python,
petgraph, serde, serde-saphyr, serde_json.
Add crates with `cargo add` so versions are current. Never write versions from memory.
Never use serde_yaml or serde_yml. Check an unfamiliar crate API in its docs or source in
`~/.cargo/registry` before using it.

## Layout
src/{main.rs, cli.rs, parser/, ir/, analysis/, rules/, report/}, rules/, tests/fixtures/

## Phases

### Phase 1: skeleton and parsing
CLI, file walker (.py only, respects .gitignore), tree-sitter parse, rayon.
A file with parse errors is NOT skipped: keep its tree-sitter tree and analyze it, warn on stderr with file, line and column, and count it as "partially parsed" in the summary. Skip a file only if it cannot be read or tree-sitter returns no tree, and count it as "skipped". Never a panic.
Gate: `cargo build`, `cargo test`, `cargo clippy --all-targets -- -D warnings`.

### Phase 2: IR lowering (load skill `python-lowering`)
Per-function CFG in `petgraph::DiGraph<BasicBlock, Edge>`.
Ops: Assign, Call, Load, Store, Return, Unknown, each with a Span.
Value must express: variable, constant, concatenation (+, %, f-string, .format),
collection, and subscript reads such as `request.args["id"]`.
Calls keep positional and keyword arguments.
Count Unknown ops and print the count in the summary.
Gate: unit tests for if/else, loops, try/except, with, f-strings, nested calls.

### Phase 3: routes and auth (load skill `route-auth`)
Gate: unit tests listing method, path, handler and auth status for every fixture route.

### Phase 4: taint engine and rules (load skill `taint-rules`)
Worklist dataflow to a fixed point over each CFG. Taint keeps its origin and propagation steps.
Sanitizers remove only the kinds they declare. Support `# sast-ignore: <rule-id>` on the
same or preceding line (use comment nodes, not string matching).
Rules: python.sqli.execute, python.cmdi.subprocess, python.path-traversal.open,
python.ssrf.requests, python.auth.missing-route-auth.
The auth rule is not a taint rule: give it `type: route-auth` in the schema.
Invalid rules fail loudly with file and field (deny unknown fields).
Gate: the fixture tests below.

### Phase 5: reports (load skill `sarif-output`)
Terminal trace with miette snippets, and SARIF 2.1.0.
Gate: SARIF test checking version, ruleId, locations, codeFlows.

## Fixtures (write them at the start of Phase 3)
`tests/fixtures/vuln_app.py`, exactly one finding each:
- Flask GET route with auth: f-string SQL into cursor.execute
- FastAPI GET route with auth: query param into subprocess.run(..., shell=True)
- Flask GET route with auth: request arg into open()
- FastAPI GET route with auth: query param into requests.get()
- POST route that writes to the database with safe SQL and NO auth
`tests/fixtures/safe_app.py`, zero findings:
- parameterized query, int() before SQL, subprocess with a list and fixed program,
  secure_filename before open, authenticated POST, router-level auth dependency,
  one real sink silenced with sast-ignore

Tests assert exact rule IDs and line numbers, not just counts.

## Rules of work
- Never weaken, delete or skip a test to make it pass.
- No `todo!()`, `unimplemented!()` or stubs in a finished phase.
- No `unwrap()` on user input.
- If something fails 3 times, stop and tell me what failed.
- After Phases 2 and 4, call `@reviewer` and fix what it finds.
