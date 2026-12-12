---
name: python-lowering
description: Parse Python with tree-sitter and lower it to the Op IR and petgraph CFG
---

## Parser
- `parser.set_language(&tree_sitter_python::LANGUAGE.into())`
- Parsing rarely returns an error. Check `root.has_error()` and report the file.
- Rows and columns are 0-based. Add 1 only in reports.
- Use `child_by_field_name`, not child positions.
- Dump `node.to_sexp()` for a sample before handling a new construct.

## Nodes to handle
function_definition, decorated_definition, assignment, augmented_assignment, call,
keyword_argument, attribute, subscript, binary_operator, string (with interpolation),
concatenated_string, await, named_expression, return_statement, if_statement
(elif_clause, else_clause), for_statement, while_statement, try_statement,
with_statement (with_item may wrap an as_pattern).

## Lowering
- Flatten nested calls into temporaries: `f(g(x))` becomes `t1 = g(x); f(t1)`.
- Keep dotted callee names (`cursor.execute`) and keep the receiver variable.
- Resolve import aliases per file: `from flask import request as r` maps `r` to `flask.request`.
- Branches and loops are CFG edges. Loops need a back edge.
- try: every block in the body may jump to each except block.
- Anything unhandled becomes `Op::Unknown` with its reads and writes. Never drop it silently.
