# Project rules

Python (Flask, FastAPI) SAST scanner written in Rust. The spec and phases are in PROMPT.md.

## Before coding
Load the matching skill: python-lowering (Phase 2), route-auth (Phase 3),
taint-rules (Phase 4), sarif-output (Phase 5), rust-gate (end of every phase).

## Always
- Small edits, then compile. Do not write many files before the first `cargo check`.
- Read the real compiler error and fix its cause.
- Never claim something works without showing command output.
- Prefer a reported `Unknown` over silently ignoring syntax.
