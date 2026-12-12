# sast-kit

An attack-surface and auth-aware SAST scanner for Python (Flask and
FastAPI) applications, written in Rust. It maps
Route → Source → Propagation → Sink and reports sensitive routes with
no visible auth.

## Developer

JOJIN JOHN

## Usage

```sh
cargo build
scanner scan --path <DIR> --rules <DIR> [--format terminal|sarif] [--output <FILE>]
```

Exit codes: `0` = no findings, `1` = findings, `2` = scanner error.

## Status

Built in phases (see `PROMPT.md`): skeleton/parsing, IR lowering,
routes/auth, taint engine/rules, and reports. A file with parse errors
is kept and analyzed as partially parsed (with a warning), never
silently skipped or panicked on.

## License

MIT — see `LICENSE`. Copyright (c) 2026 JOJIN JOHN.
