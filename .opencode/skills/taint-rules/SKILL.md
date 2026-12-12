---
name: taint-rules
description: Build the taint worklist and the YAML rule loader
---

## Engine
- State: variable -> set of (origin span, sink kinds still dangerous, propagation steps).
- Join at merge points is a union. Iterate with a worklist until nothing changes.
- Compare states on (origin, kinds) only, not steps, or loops will never finish.
- A sanitizer returns a value with only its declared kinds removed.
- Unknown calls propagate taint from arguments and receiver to the result.
- Assigning a clean value to a variable removes its taint.

## Sink precision
- SQL: only the query string argument counts. Bound parameters are safe.
- subprocess: a string command with shell=True is a finding; a list with a fixed program
  is not. `os.system` is always a shell.
- open: check the path argument only.
- requests: check the URL argument (also `requests.request(method, url)`).
- `os.path.join` and `int()` are different: join is NOT a sanitizer.

## Rules
- Load with serde-saphyr into typed structs using `#[serde(deny_unknown_fields)]`.
- Check `schema == 1`, unique ids, and known sink kinds.
- `"*.execute"` matches any receiver. Matching is on resolved names.
