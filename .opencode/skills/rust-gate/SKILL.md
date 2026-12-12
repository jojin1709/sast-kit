---
name: rust-gate
description: Run at the end of every phase, and before saying any Rust work is done
---

Run in order and fix failures before continuing:

1. `cargo fmt`
2. `cargo check`
3. `cargo clippy --all-targets -- -D warnings`
4. `cargo test`
5. `grep -rnE 'todo!|unimplemented!|#\[ignore' src tests` must print nothing

Paste the final lines of each command. Do not use `#[allow]` to hide a warning.
Fix the first compiler error first, then rebuild.
