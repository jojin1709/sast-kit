//! Worklist taint analysis over per-function CFGs (Phase 4), plus the
//! route-auth rule and `# sast-ignore:` suppression.
//!
//! State is variable -> set of taints, where a taint keeps its origin
//! (parameter or `flask.request.*` source) and propagation steps. Join
//! is union; states are compared on (origin, kinds) only, ignoring
//! steps, so loops reach a fixed point.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet, VecDeque};
use std::path::PathBuf;

use petgraph::graph::NodeIndex;
use petgraph::visit::EdgeRef;
use tree_sitter::Node;

use crate::analysis::rules::{Rule, SinkKind, pattern_matches};
use crate::analysis::{AuthStatus, RouteInfo, extract_routes};
use crate::ir::{FunctionCfg, Op, Span, Value, lower_module};
use crate::parser::ParsedFile;

/// Depth bound for the comment-node tree walk.
const MAX_DEPTH: usize = 200;
/// Safety bound on worklist iterations per function.
const MAX_STEPS: usize = 100_000;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PropagationStep {
    pub span: Span,
    pub description: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Taint {
    pub origin_name: String,
    pub origin_span: Span,
    pub kinds: BTreeSet<SinkKind>,
    pub steps: Vec<PropagationStep>,
}

/// State-comparison key for one taint: origin and kinds only, never steps.
type TaintKey = (String, PathBuf, usize, BTreeSet<SinkKind>);
type StateSignature = BTreeMap<String, (BTreeSet<TaintKey>, Option<String>)>;

impl Taint {
    fn key(&self) -> TaintKey {
        (
            self.origin_name.clone(),
            self.origin_span.path.clone(),
            self.origin_span.start_byte,
            self.kinds.clone(),
        )
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TaintTrace {
    pub origin_name: String,
    pub origin_span: Span,
    pub steps: Vec<PropagationStep>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Finding {
    pub rule_id: String,
    pub message: String,
    pub span: Span,
    pub taint: Option<TaintTrace>,
    /// Handler function name the finding belongs to.
    pub function: String,
    /// Route label (e.g. `GET /run handler run_command`) when the sink is
    /// inside a route handler.
    pub route: Option<String>,
    /// First line a `# sast-ignore:` may sit on to suppress this finding
    /// (the finding line for sinks; the decorator line for route-auth).
    pub suppress_from_line: usize,
    /// True for informational notes (public login/register endpoints):
    /// reported as severity note and never cause exit code 1 on their own.
    pub is_note: bool,
}

/// Per-variable taints plus the last assigned collection/constant shape
/// (used for command-sink precision through assignments like
/// `cmd = [prog, arg]` / `shell = True`).
#[derive(Debug, Clone, Default)]
struct State {
    taints: HashMap<String, Vec<Taint>>,
    shapes: HashMap<String, Value>,
}

/// Analyze one parsed file: taint findings plus route-auth findings,
/// with `# sast-ignore:` suppressions applied. Sorted deterministically.
pub fn analyze_module(file: &ParsedFile, rules: &[Rule]) -> Vec<Finding> {
    let lowered = lower_module(file);
    let routes = extract_routes(file);
    let comments = comment_suppressions(file);

    let mut engine = Engine {
        rules,
        findings: Vec::new(),
        finding_keys: HashSet::new(),
        sink_reached: HashSet::new(),
        current_function: String::new(),
        current_route: None,
    };
    let sources_by_function = sources_by_function(&routes);
    for func in lowered.functions() {
        engine.analyze_function(func, &sources_by_function);
    }
    engine.analyze_function(lowered.module_cfg(), &sources_by_function);

    let mut findings = engine.findings;
    let sink_reached = engine.sink_reached;
    // One note per handler: a login route registered for several
    // methods (GET+POST) emits a single note, not one per method row.
    let mut noted_handlers: HashSet<(PathBuf, usize)> = HashSet::new();
    for route in &routes {
        if let Some(finding) = auth_finding(route, rules, &sink_reached) {
            if finding.is_note
                && !noted_handlers.insert((finding.span.path.clone(), finding.span.start_byte))
            {
                continue;
            }
            findings.push(finding);
        }
    }

    findings.retain(|finding| !is_suppressed(finding, &comments));
    findings.sort_by(|a, b| {
        a.span
            .path
            .cmp(&b.span.path)
            .then(a.span.start_byte.cmp(&b.span.start_byte))
            .then(a.rule_id.cmp(&b.rule_id))
            .then_with(|| {
                let ao = a
                    .taint
                    .as_ref()
                    .map(|t| t.origin_name.as_str())
                    .unwrap_or("");
                let bo = b
                    .taint
                    .as_ref()
                    .map(|t| t.origin_name.as_str())
                    .unwrap_or("");
                ao.cmp(bo)
            })
            .then(a.message.cmp(&b.message))
    });
    findings
}

struct FunctionContext {
    sources: Vec<String>,
    route_label: String,
}

fn sources_by_function(routes: &[RouteInfo]) -> HashMap<(PathBuf, usize), FunctionContext> {
    let mut map: HashMap<(PathBuf, usize), FunctionContext> = HashMap::new();
    for route in routes {
        let entry = map
            .entry((route.span.path.clone(), route.span.start_byte))
            .or_insert_with(|| FunctionContext {
                sources: Vec::new(),
                route_label: format!("{} {} handler {}", route.method, route.path, route.handler),
            });
        for source in &route.sources {
            if !entry.sources.contains(source) {
                entry.sources.push(source.clone());
            }
        }
    }
    map
}

/// Login/register-style endpoints are public by design: report them as
/// notes (rate-limiting hint) instead of missing-auth findings.
fn is_public_auth_endpoint(route: &RouteInfo) -> bool {
    const TOKENS: &[&str] = &[
        "login", "log-in", "signin", "sign-in", "register", "signup", "sign-up",
    ];
    let path = route.path.to_lowercase();
    if path
        .split('/')
        .any(|segment| TOKENS.iter().any(|token| segment.contains(token)))
    {
        return true;
    }
    let handler = route.handler.to_lowercase();
    handler.split('_').any(|part| TOKENS.contains(&part))
}

fn auth_finding(
    route: &RouteInfo,
    rules: &[Rule],
    sink_reached: &HashSet<(PathBuf, usize)>,
) -> Option<Finding> {
    if route.auth != AuthStatus::Unprotected {
        return None;
    }
    let state_changing = !matches!(route.method.as_str(), "GET" | "HEAD" | "OPTIONS");
    let reaches_sink = sink_reached.contains(&(route.span.path.clone(), route.span.start_byte));
    if !state_changing && !reaches_sink {
        return None;
    }
    let rule = rules.iter().find(|r| r.is_route_auth())?;
    let is_note = is_public_auth_endpoint(route);
    Some(Finding {
        rule_id: rule.id().to_string(),
        message: if is_note {
            "public auth endpoint, check rate limiting".to_string()
        } else {
            format!(
                "{} {} handler {} has no visible auth",
                route.method, route.path, route.handler
            )
        },
        span: route.span.clone(),
        taint: None,
        function: route.handler.clone(),
        route: Some(format!(
            "{} {} handler {}",
            route.method, route.path, route.handler
        )),
        suppress_from_line: route.decorator_line,
        is_note,
    })
}

/// `# sast-ignore: <rule-id>` comments keyed by 1-based comment line,
/// collected from tree-sitter comment nodes (never string matching).
fn comment_suppressions(file: &ParsedFile) -> HashMap<usize, HashSet<String>> {
    let mut map: HashMap<usize, HashSet<String>> = HashMap::new();
    let mut stack: Vec<(Node<'_>, usize)> = vec![(file.root(), 0)];
    while let Some((node, depth)) = stack.pop() {
        if depth > MAX_DEPTH {
            continue;
        }
        if node.kind() == "comment" {
            let text = node.utf8_text(file.source().as_bytes()).unwrap_or_default();
            let body = text.trim_start_matches('#').trim();
            if let Some(rest) = body.strip_prefix("sast-ignore:") {
                let line = node.start_position().row + 1;
                for id in rest.split(',') {
                    let id = id.trim();
                    if !id.is_empty() {
                        map.entry(line).or_default().insert(id.to_string());
                    }
                }
            }
        }
        for index in 0..node.child_count() {
            if let Some(child) = node.child(index) {
                stack.push((child, depth + 1));
            }
        }
    }
    map
}

fn is_suppressed(finding: &Finding, comments: &HashMap<usize, HashSet<String>>) -> bool {
    // A suppression comment suppresses when it sits on any line of the
    // finding's span, or on the line immediately before that span starts
    // (for route-auth findings the span starts at the decorator block).
    let start = finding.suppress_from_line.saturating_sub(1);
    let end = finding.span.end_row + 1;
    (start..=end).any(|line| {
        comments
            .get(&line)
            .is_some_and(|ids| ids.contains(&finding.rule_id))
    })
}

/// Context for command-sink precision checks.
struct CommandCheck<'x> {
    callee: &'x str,
    require_shell_true: bool,
    shell_true: bool,
    arg_value: Option<&'x Value>,
}

struct Engine<'a> {
    rules: &'a [Rule],
    findings: Vec<Finding>,
    finding_keys: HashSet<String>,
    sink_reached: HashSet<(PathBuf, usize)>,
    current_function: String,
    current_route: Option<String>,
}

impl<'a> Engine<'a> {
    fn analyze_function(
        &mut self,
        func: &FunctionCfg,
        sources_by_function: &HashMap<(PathBuf, usize), FunctionContext>,
    ) {
        self.current_function = func.name().to_string();
        let key = (func.span().path.clone(), func.span().start_byte);
        self.current_route = sources_by_function
            .get(&key)
            .map(|ctx| ctx.route_label.clone());
        let mut initial = State::default();
        if let Some(ctx) = sources_by_function.get(&key) {
            for source in &ctx.sources {
                initial.taints.insert(
                    source.clone(),
                    vec![Taint {
                        origin_name: source.clone(),
                        origin_span: func.span().clone(),
                        kinds: SinkKind::all().into_iter().collect(),
                        steps: vec![PropagationStep {
                            span: func.span().clone(),
                            description: format!("source: parameter {source}"),
                        }],
                    }],
                );
            }
        }

        let mut in_states: HashMap<NodeIndex, State> = HashMap::new();
        in_states.insert(func.entry(), initial);
        let mut queue: VecDeque<NodeIndex> = VecDeque::from([func.entry()]);
        let mut processed = 0usize;
        while let Some(node) = queue.pop_front() {
            processed += 1;
            if processed > MAX_STEPS {
                break;
            }
            let Some(mut state) = in_states.get(&node).cloned() else {
                continue;
            };
            for op in &func.graph()[node].ops {
                self.process_op(op, &mut state, func);
            }
            for edge in func.graph().edges(node) {
                let succ = edge.target();
                // Every reachable block must be analyzed at least once,
                // even when the propagated state is empty (constant-query
                // sinks still count for sink-reached sensitivity).
                let existed = in_states.contains_key(&succ);
                let mut target = in_states.get(&succ).cloned().unwrap_or_default();
                let before = state_signature(&target);
                join_into(&mut target, &state);
                if !existed || state_signature(&target) != before {
                    in_states.insert(succ, target);
                    queue.push_back(succ);
                }
            }
        }
    }

    fn process_op(&mut self, op: &Op, state: &mut State, func: &FunctionCfg) {
        match op {
            Op::Assign {
                target,
                value,
                span,
            } => {
                let shape = resolve_shape_value(value, state);
                let taints = with_step(
                    eval_value(value, state, span, func.span()),
                    span,
                    "assignment",
                );
                assign_var(state, target, taints);
                set_shape(state, target, shape);
            }
            Op::Load {
                target,
                source,
                span,
            } => {
                let shape = resolve_shape_value(source, state);
                let taints = with_step(eval_value(source, state, span, func.span()), span, "load");
                assign_var(state, target, taints);
                set_shape(state, target, shape);
            }
            Op::Store {
                container,
                key,
                attribute,
                value,
                span,
            } => {
                let shape = resolve_shape_value(value, state);
                let taints = with_step(eval_value(value, state, span, func.span()), span, "store");
                if let Some(path) = store_key_path(container, key, attribute) {
                    // Known attribute/constant-key entry: replace, so a
                    // clean overwrite clears that entry's taint.
                    assign_var(state, &path, taints);
                    set_shape(state, &path, shape);
                } else if let Some(root) = root_variable(container) {
                    union_var(state, &root, taints);
                    state.shapes.remove(&root);
                }
            }
            Op::Call {
                callee,
                receiver,
                args,
                kwargs,
                result,
                span,
            } => {
                self.check_sinks(callee, args, kwargs, state, span, func);
                let mut inputs: Vec<Taint> = Vec::new();
                if let Some(receiver) = receiver {
                    inputs.extend(eval_value(receiver, state, span, func.span()));
                }
                for arg in args {
                    inputs.extend(eval_value(arg, state, span, func.span()));
                }
                for kwarg in kwargs {
                    inputs.extend(eval_value(&kwarg.value, state, span, func.span()));
                }
                let sanitized = self.apply_sanitizers(callee, inputs);
                if let Some(result) = result {
                    let stepped = with_step(sanitized, span, &format!("call {callee}"));
                    assign_var(state, result, stepped);
                }
            }
            Op::Unknown {
                reads,
                writes,
                span,
                ..
            } => {
                let mut base: Vec<Taint> = Vec::new();
                for read in reads {
                    base.extend(eval_value(
                        &Value::Variable(read.clone()),
                        state,
                        span,
                        func.span(),
                    ));
                }
                let stepped = with_step(base, span, "unknown");
                for write in writes {
                    state.shapes.remove(write);
                    union_var(state, write, stepped.clone());
                }
            }
            Op::Return { .. } => {}
        }
    }

    fn apply_sanitizers(&self, callee: &str, inputs: Vec<Taint>) -> Vec<Taint> {
        let mut out = inputs;
        for rule in self.rules {
            for sanitizer in &rule.file.sanitizers {
                if pattern_matches(&sanitizer.pattern, callee) {
                    for taint in &mut out {
                        taint.kinds.retain(|kind| !sanitizer.removes.contains(kind));
                    }
                }
            }
        }
        out.retain(|taint| !taint.kinds.is_empty());
        out
    }

    fn check_sinks(
        &mut self,
        callee: &str,
        args: &[Value],
        kwargs: &[crate::ir::KeywordArg],
        state: &State,
        span: &Span,
        func: &FunctionCfg,
    ) {
        let shell_true = kwargs.iter().any(|kw| {
            kw.name == "shell"
                && matches!(
                    resolve_shape_value(&kw.value, state),
                    Some(Value::Constant(ref text)) if text == "True" || text == "1"
                )
        });

        for rule in self.rules.iter().filter(|r| !r.is_route_auth()) {
            for sink in &rule.file.sinks {
                if !sink
                    .patterns
                    .iter()
                    .any(|pattern| pattern_matches(pattern, callee))
                {
                    continue;
                }
                if matches!(sink.kind, SinkKind::Sql | SinkKind::Path) {
                    self.sink_reached
                        .insert((func.span().path.clone(), func.span().start_byte));
                }
                // Positional argument at arg_index, else the declared
                // arg_name / a known keyword spelling for this sink kind.
                let effective_value: Option<&Value> = match args.get(sink.arg_index) {
                    Some(value) => Some(value),
                    None => {
                        let by_name = sink
                            .arg_name
                            .as_ref()
                            .and_then(|name| kwargs.iter().find(|kw| &kw.name == name));
                        let by_known = known_kwarg_names(sink.kind)
                            .iter()
                            .find_map(|name| kwargs.iter().find(|kw| &kw.name == name));
                        by_name.or(by_known).map(|kw| &kw.value)
                    }
                };
                let Some(effective_value) = effective_value else {
                    continue;
                };
                let dangerous: Vec<Taint> = eval_value(effective_value, state, span, func.span())
                    .into_iter()
                    .filter(|taint| taint.kinds.contains(&sink.kind))
                    .collect();
                if dangerous.is_empty() {
                    continue;
                }
                let origins = match sink.kind {
                    SinkKind::Command => self.command_origins(
                        &CommandCheck {
                            callee,
                            require_shell_true: sink.require_shell_true,
                            shell_true,
                            arg_value: Some(effective_value),
                        },
                        state,
                        span,
                        func.span(),
                        dangerous,
                    ),
                    _ => dangerous,
                };
                for origin in origins {
                    self.add_finding(
                        rule,
                        sink.kind,
                        span.clone(),
                        TaintTrace {
                            origin_name: origin.origin_name.clone(),
                            origin_span: origin.origin_span.clone(),
                            steps: origin.steps.clone(),
                        },
                    );
                }
            }
        }
    }

    fn command_origins(
        &self,
        check: &CommandCheck<'_>,
        state: &State,
        span: &Span,
        fn_span: &Span,
        dangerous: Vec<Taint>,
    ) -> Vec<Taint> {
        let is_shell_program = check.callee == "os.system" || check.callee == "os.popen";
        let resolved = check
            .arg_value
            .and_then(|value| resolve_shape_value(value, state));
        match resolved.as_ref() {
            Some(Value::Collection(items)) => {
                if check.require_shell_true && !check.shell_true && !is_shell_program {
                    // No shell: only a tainted program (first element)
                    // counts; tainted arguments to a fixed program do not.
                    match items.first() {
                        Some(first) => eval_value(first, state, span, fn_span)
                            .into_iter()
                            .filter(|t| t.kinds.contains(&SinkKind::Command))
                            .collect(),
                        None => Vec::new(),
                    }
                } else {
                    dangerous
                }
            }
            _ => {
                if is_shell_program || check.shell_true || !check.require_shell_true {
                    dangerous
                } else {
                    Vec::new()
                }
            }
        }
    }

    fn add_finding(&mut self, rule: &Rule, kind: SinkKind, span: Span, taint: TaintTrace) {
        let key = format!(
            "{}|{}|{}|{}|{}",
            rule.id(),
            span.path.display(),
            span.start_byte,
            taint.origin_name,
            taint.origin_span.start_byte
        );
        if !self.finding_keys.insert(key) {
            return;
        }
        let message = match kind {
            SinkKind::Sql => "tainted data reaches SQL sink".to_string(),
            SinkKind::Command => "tainted data reaches command sink".to_string(),
            SinkKind::Path => "tainted data reaches file path sink".to_string(),
            SinkKind::Url => "tainted data reaches URL sink".to_string(),
        };
        let suppress_from_line = span.start_line();
        self.findings.push(Finding {
            rule_id: rule.id().to_string(),
            message,
            span,
            taint: Some(taint),
            function: self.current_function.clone(),
            route: self.current_route.clone(),
            suppress_from_line,
            is_note: false,
        });
    }
}

fn known_kwarg_names(kind: SinkKind) -> &'static [&'static str] {
    match kind {
        SinkKind::Sql => &["query", "sql", "statement", "operation"],
        SinkKind::Command => &["args", "cmd", "command"],
        SinkKind::Path => &["file", "path", "filename"],
        SinkKind::Url => &["url"],
    }
}

fn state_signature(state: &State) -> StateSignature {
    let mut vars: BTreeSet<String> = BTreeSet::new();
    vars.extend(state.taints.keys().cloned());
    vars.extend(state.shapes.keys().cloned());
    vars.into_iter()
        .map(|var| {
            let keys: BTreeSet<TaintKey> = state
                .taints
                .get(&var)
                .map(|taints| taints.iter().map(|t| t.key()).collect())
                .unwrap_or_default();
            let shape = state.shapes.get(&var).map(|v| format!("{v:?}"));
            (var, (keys, shape))
        })
        .collect()
}

fn join_into(dst: &mut State, src: &State) {
    for (var, taints) in &src.taints {
        let entry = dst.taints.entry(var.clone()).or_default();
        for taint in taints {
            if !entry.iter().any(|existing| existing.key() == taint.key()) {
                entry.push(taint.clone());
            }
        }
    }
    let mut conflicts: Vec<String> = Vec::new();
    for (var, shape) in &src.shapes {
        match dst.shapes.get(var) {
            None => {
                dst.shapes.insert(var.clone(), shape.clone());
            }
            Some(existing) if existing == shape => {}
            Some(_) => conflicts.push(var.clone()),
        }
    }
    for var in conflicts {
        dst.shapes.remove(&var);
    }
}

fn assign_var(state: &mut State, name: &str, taints: Vec<Taint>) {
    state.shapes.remove(name);
    if taints.is_empty() {
        // Keep an explicit empty entry: it records "known clean" (e.g. a
        // container entry overwritten with a safe value) so reads do not
        // fall back to the container's aggregate taint.
        state.taints.insert(name.to_string(), Vec::new());
        return;
    }
    let mut deduped: Vec<Taint> = Vec::new();
    for taint in taints {
        if !deduped.iter().any(|existing| existing.key() == taint.key()) {
            deduped.push(taint);
        }
    }
    state.taints.insert(name.to_string(), deduped);
}

fn set_shape(state: &mut State, name: &str, shape: Option<Value>) {
    match shape {
        Some(value) => {
            state.shapes.insert(name.to_string(), value);
        }
        None => {
            state.shapes.remove(name);
        }
    }
}

fn union_var(state: &mut State, name: &str, taints: Vec<Taint>) {
    let mut merged = state.taints.get(name).cloned().unwrap_or_default();
    for taint in taints {
        if !merged.iter().any(|existing| existing.key() == taint.key()) {
            merged.push(taint);
        }
    }
    let shape = state.shapes.get(name).cloned();
    assign_var(state, name, merged);
    set_shape(state, name, shape);
}

fn with_step(mut taints: Vec<Taint>, span: &Span, description: &str) -> Vec<Taint> {
    for taint in &mut taints {
        let already = taint.steps.last().is_some_and(|step| {
            step.span.start_byte == span.start_byte && step.description == description
        });
        if !already {
            taint.steps.push(PropagationStep {
                span: span.clone(),
                description: description.to_string(),
            });
        }
    }
    taints
}

fn root_variable(value: &Value) -> Option<String> {
    match value {
        Value::Variable(name) => Some(name.clone()),
        Value::Attribute { base, .. } | Value::Subscript { base, .. } => root_variable(base),
        _ => None,
    }
}

fn request_source_root(name: &str) -> Option<String> {
    let rest = name.strip_prefix("flask.request")?;
    if rest.is_empty() {
        return Some("request".to_string());
    }
    let segment = rest.strip_prefix('.')?.split('.').next()?;
    const SOURCE_SEGMENTS: &[&str] = &[
        "args", "form", "json", "values", "cookies", "headers", "files", "data",
    ];
    if SOURCE_SEGMENTS.contains(&segment) {
        Some(format!("request.{segment}"))
    } else {
        None
    }
}

/// Dotted path for a variable/attribute chain (`obj.x`, `q.name`), if the
/// value is such a chain.
fn dotted_path_value(value: &Value) -> Option<String> {
    match value {
        Value::Variable(name) => Some(name.clone()),
        Value::Attribute { base, name } => {
            dotted_path_value(base).map(|prefix| format!("{prefix}.{name}"))
        }
        _ => None,
    }
}

/// State key for a constant-key container entry (`d["k"]`), if applicable.
fn container_key_path(base: &Value, index: &Value) -> Option<String> {
    let dotted = dotted_path_value(base)?;
    match index {
        Value::Constant(text) => Some(format!("{dotted}[{text}]")),
        _ => None,
    }
}

fn store_key_path(
    container: &Value,
    key: &Option<Box<Value>>,
    attribute: &Option<String>,
) -> Option<String> {
    let dotted = dotted_path_value(container)?;
    if let Some(attr) = attribute {
        return Some(format!("{dotted}.{attr}"));
    }
    match key {
        Some(index) => container_key_path(container, index),
        None => None,
    }
}

/// Look up taints for a (possibly dotted) name: exact entry first, then
/// the longest dotted prefix present in state (`q.name` falls back to `q`).
fn lookup_var_taints(state: &State, name: &str) -> Vec<Taint> {
    if let Some(ts) = state.taints.get(name) {
        return ts.clone();
    }
    let segments: Vec<&str> = name.split('.').collect();
    for end in (1..segments.len()).rev() {
        let candidate = segments[..end].join(".");
        if let Some(ts) = state.taints.get(&candidate) {
            return ts.clone();
        }
    }
    Vec::new()
}

fn eval_variable(name: &str, state: &State, op_span: &Span, fn_span: &Span) -> Vec<Taint> {
    let mut out = lookup_var_taints(state, name);
    if let Some(root) = request_source_root(name) {
        // Canonical origin span (the handler) so repeated reads of the
        // same request source dedupe to one origin.
        let source = Taint {
            origin_name: root.clone(),
            origin_span: fn_span.clone(),
            kinds: SinkKind::all().into_iter().collect(),
            steps: vec![PropagationStep {
                span: op_span.clone(),
                description: format!("source: {root}"),
            }],
        };
        if !out.iter().any(|existing| existing.key() == source.key()) {
            out.push(source);
        }
    }
    out
}

/// The collection/constant shape of a value, resolving variables through
/// recorded assignment shapes (`cmd = [q, "x"]` keeps its list shape).
fn resolve_shape_value(value: &Value, state: &State) -> Option<Value> {
    match value {
        Value::Collection(_) | Value::Constant(_) | Value::Dictionary(_) => Some(value.clone()),
        Value::Variable(name) => state.shapes.get(name).cloned(),
        Value::Attribute { .. } => {
            dotted_path_value(value).and_then(|path| state.shapes.get(&path).cloned())
        }
        Value::Subscript { base, index } => container_key_path(base, index)
            .and_then(|path| state.shapes.get(&path).cloned())
            .or_else(|| resolve_shape_value(base, state)),
        _ => None,
    }
}

fn eval_value(value: &Value, state: &State, op_span: &Span, fn_span: &Span) -> Vec<Taint> {
    match value {
        Value::Variable(name) => eval_variable(name, state, op_span, fn_span),
        Value::Constant(_) => Vec::new(),
        Value::Concat { parts, .. } | Value::Collection(parts) => parts
            .iter()
            .flat_map(|part| eval_value(part, state, op_span, fn_span))
            .collect(),
        Value::Dictionary(pairs) => pairs
            .iter()
            .flat_map(|(key, val)| {
                eval_value(key, state, op_span, fn_span)
                    .into_iter()
                    .chain(eval_value(val, state, op_span, fn_span))
            })
            .collect(),
        Value::Subscript { base, index } => {
            if let Some(key_path) = container_key_path(base, index)
                && let Some(ts) = state.taints.get(&key_path)
            {
                return ts.clone();
            }
            eval_value(base, state, op_span, fn_span)
                .into_iter()
                .chain(eval_value(index, state, op_span, fn_span))
                .collect()
        }
        Value::Attribute { base, .. } => {
            if let Some(path) = dotted_path_value(value) {
                eval_variable(&path, state, op_span, fn_span)
            } else {
                eval_value(base, state, op_span, fn_span)
            }
        }
        Value::Binary { left, right, .. } => eval_value(left, state, op_span, fn_span)
            .into_iter()
            .chain(eval_value(right, state, op_span, fn_span))
            .collect(),
        Value::Unary { operand, .. } => eval_value(operand, state, op_span, fn_span),
        Value::Slice { start, stop, step } => [start, stop, step]
            .into_iter()
            .flatten()
            .flat_map(|part| eval_value(part, state, op_span, fn_span))
            .collect(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::analysis::rules::load_rules;
    use crate::parser::parse_source;

    fn repo_rules() -> Vec<Rule> {
        load_rules(&PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("rules"))
            .expect("load shipped rules")
    }

    fn analyze_fixture(name: &str) -> Vec<Finding> {
        let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("tests/fixtures")
            .join(name);
        let source = std::fs::read_to_string(&path).expect("read fixture");
        let parsed = parse_source(path, source).expect("parse fixture");
        analyze_module(&parsed, &repo_rules())
    }

    fn analyze_src(src: &str) -> Vec<Finding> {
        let parsed = parse_source("inline.py".into(), src.to_string()).expect("parse inline");
        analyze_module(&parsed, &repo_rules())
    }

    fn rule_lines(findings: &[Finding]) -> Vec<(&str, usize)> {
        findings
            .iter()
            .map(|f| (f.rule_id.as_str(), f.span.start_line()))
            .collect()
    }

    #[test]
    fn vuln_fixture_exactly_five_findings() {
        let findings = analyze_fixture("vuln_app.py");
        assert_eq!(
            rule_lines(&findings),
            vec![
                ("python.sqli.execute", 23),
                ("python.cmdi.subprocess", 29),
                ("python.path-traversal.open", 37),
                ("python.ssrf.requests", 43),
                ("python.auth.missing-route-auth", 48),
            ]
        );
    }

    #[test]
    fn vuln_fixture_origins_are_the_handler_inputs() {
        let findings = analyze_fixture("vuln_app.py");
        let origins: Vec<&str> = findings
            .iter()
            .filter_map(|f| f.taint.as_ref().map(|t| t.origin_name.as_str()))
            .collect();
        assert_eq!(origins, vec!["user_id", "cmd", "request.args", "url"]);
        for finding in findings.iter().filter(|f| f.taint.is_some()) {
            let trace = finding.taint.as_ref().expect("taint trace");
            assert!(!trace.steps.is_empty(), "finding must carry steps");
        }
    }

    #[test]
    fn safe_fixture_zero_findings() {
        let findings = analyze_fixture("safe_app.py");
        assert!(
            findings.is_empty(),
            "safe fixture must be clean: {findings:?}"
        );
    }

    #[test]
    fn sanitizer_removes_only_declared_kinds() {
        let findings = analyze_src(
            "import subprocess\nfrom flask import Flask, request\nfrom werkzeug.utils import secure_filename\napp = Flask(__name__)\n\n@app.route('/x')\ndef h():\n    name = secure_filename(request.args['f'])\n    cursor.execute(name)\n    data = open(name).read()\n    return data\n",
        );
        let ids: Vec<&str> = findings.iter().map(|f| f.rule_id.as_str()).collect();
        assert!(
            ids.contains(&"python.sqli.execute"),
            "secure_filename must not sanitize SQL: {findings:?}"
        );
        assert!(
            !ids.contains(&"python.path-traversal.open"),
            "secure_filename must sanitize path: {findings:?}"
        );
    }

    #[test]
    fn taint_survives_branches_and_loops() {
        let findings = analyze_src(
            "from flask import Flask\nfrom flask_login import login_required\napp = Flask(__name__)\n\n@app.route('/x')\n@login_required\ndef h(q):\n    x = q\n    for item in items:\n        x = x + '!'\n    if q:\n        y = x\n    else:\n        y = 'safe'\n    cursor.execute(y)\n    return y\n",
        );
        assert_eq!(rule_lines(&findings), vec![("python.sqli.execute", 15)]);
    }

    #[test]
    fn clean_assignment_clears_taint() {
        let findings = analyze_src(
            "from flask import Flask\nfrom flask_login import login_required\napp = Flask(__name__)\n\n@app.route('/x')\n@login_required\ndef h(q):\n    x = q\n    x = 'safe'\n    cursor.execute(x)\n    return x\n",
        );
        assert!(findings.is_empty(), "findings: {findings:?}");
    }

    #[test]
    fn sast_ignore_same_line_suppresses() {
        let findings = analyze_src(
            "from flask import Flask\nfrom flask_login import login_required\napp = Flask(__name__)\n\n@app.route('/x')\n@login_required\ndef h(q):\n    cursor.execute(q)  # sast-ignore: python.sqli.execute\n    return q\n",
        );
        assert!(findings.is_empty(), "findings: {findings:?}");
    }

    #[test]
    fn attribute_reads_and_stores_propagate_taint() {
        let findings = analyze_src(
            "from flask import Flask\nfrom flask_login import login_required\napp = Flask(__name__)\n\n@app.route('/x')\n@login_required\ndef h(q):\n    x = q.name\n    cursor.execute(x)\n    y = q.name.upper()\n    cursor.execute(y)\n    obj.x = q\n    cursor.execute(obj.x)\n    return x\n",
        );
        let sql_lines: Vec<usize> = findings
            .iter()
            .filter(|f| f.rule_id == "python.sqli.execute")
            .map(|f| f.span.start_line())
            .collect();
        assert_eq!(sql_lines, vec![9, 11, 13], "findings: {findings:?}");
    }

    #[test]
    fn keyword_argument_sinks_are_checked() {
        let findings = analyze_src(
            "import subprocess\nimport requests\nfrom flask import Flask\nfrom flask_login import login_required\napp = Flask(__name__)\n\n@app.route('/x')\n@login_required\ndef h(q):\n    cursor.execute(query=q)\n    open(file=q)\n    requests.get(url=q)\n    subprocess.run(args=q, shell=True)\n    requests.request('GET', url=q)\n    return q\n",
        );
        let ids: Vec<&str> = findings.iter().map(|f| f.rule_id.as_str()).collect();
        assert!(
            ids.contains(&"python.sqli.execute"),
            "findings: {findings:?}"
        );
        assert!(
            ids.contains(&"python.path-traversal.open"),
            "findings: {findings:?}"
        );
        assert_eq!(
            ids.iter()
                .filter(|id| **id == "python.ssrf.requests")
                .count(),
            2,
            "findings: {findings:?}"
        );
        assert!(
            ids.contains(&"python.cmdi.subprocess"),
            "findings: {findings:?}"
        );
    }

    #[test]
    fn conditional_comprehension_and_match_sinks_are_checked() {
        let findings = analyze_src(
            "from flask import Flask\nfrom flask_login import login_required\napp = Flask(__name__)\n\n@app.route('/x')\n@login_required\ndef h(q, items):\n    cursor.execute(q) if q else None\n    vals = [int(v) for v in items]\n    hits = [cursor.execute(q) for _ in range(1)]\n    match q:\n        case _:\n            cursor.execute(q)\n    cursor.execute(vals[0])\n    return hits\n",
        );
        let sql_lines: Vec<usize> = findings
            .iter()
            .filter(|f| f.rule_id == "python.sqli.execute")
            .map(|f| f.span.start_line())
            .collect();
        // Conditional (8), comprehension (10) and match (13) sinks fire;
        // the sanitised comprehension result at line 14 must not.
        assert_eq!(sql_lines, vec![8, 10, 13], "findings: {findings:?}");
    }

    #[test]
    fn command_indirection_through_collections_and_shell_var() {
        let findings = analyze_src(
            "import subprocess\nfrom flask import Flask\nfrom flask_login import login_required\napp = Flask(__name__)\n\n@app.route('/x')\n@login_required\ndef h(q):\n    cmd = [q, 'x']\n    subprocess.run(cmd)\n    s = True\n    subprocess.run(q, shell=s)\n    subprocess.run(q, shell=1)\n    return q\n",
        );
        let lines: Vec<usize> = findings
            .iter()
            .filter(|f| f.rule_id == "python.cmdi.subprocess")
            .map(|f| f.span.start_line())
            .collect();
        assert_eq!(lines, vec![10, 12, 13], "findings: {findings:?}");
    }

    #[test]
    fn custom_int_method_does_not_sanitize_and_archive_open_not_flagged() {
        let findings = analyze_src(
            "from flask import Flask\nfrom flask_login import login_required\napp = Flask(__name__)\n\nclass X:\n    def int(self, v):\n        return v\n\n@app.route('/x')\n@login_required\ndef h(q):\n    cursor.execute(X().int(q))\n    archive.open(q)\n    return q\n",
        );
        let ids: Vec<&str> = findings.iter().map(|f| f.rule_id.as_str()).collect();
        assert!(
            ids.contains(&"python.sqli.execute"),
            "custom .int() must not sanitize: {findings:?}"
        );
        assert!(
            !ids.contains(&"python.path-traversal.open"),
            "archive.open must not match the open sink: {findings:?}"
        );
    }

    #[test]
    fn clean_container_overwrite_clears_entry_taint() {
        let findings = analyze_src(
            "from flask import Flask\nfrom flask_login import login_required\napp = Flask(__name__)\n\n@app.route('/x')\n@login_required\ndef h(q):\n    d = {'k': q}\n    d['k'] = 'safe'\n    cursor.execute(d['k'])\n    return d\n",
        );
        assert!(findings.is_empty(), "findings: {findings:?}");
    }

    #[test]
    fn duplicate_request_reads_dedupe_to_one_finding() {
        let findings = analyze_src(
            "from flask import Flask, request\nfrom flask_login import login_required\napp = Flask(__name__)\n\n@app.route('/x')\n@login_required\ndef h():\n    a = request.args['x']\n    b = request.args['y']\n    cursor.execute(a + b)\n    return a\n",
        );
        let sql: Vec<&Finding> = findings
            .iter()
            .filter(|f| f.rule_id == "python.sqli.execute")
            .collect();
        assert_eq!(sql.len(), 1, "findings: {findings:?}");
    }

    #[test]
    fn sast_ignore_multiline_sink_and_above_decorator() {
        let findings = analyze_src(
            "from flask import Flask\nfrom flask_login import login_required\napp = Flask(__name__)\n\n@app.route('/a')\n@login_required\ndef a(q):\n    cursor.execute(\n        q)  # sast-ignore: python.sqli.execute\n    return q\n\n# sast-ignore: python.auth.missing-route-auth\n@app.route('/b', methods=['POST'])\ndef b(q):\n    return q\n",
        );
        assert!(findings.is_empty(), "findings: {findings:?}");
    }

    #[test]
    fn login_route_auth_finding_is_a_note_others_are_not() {
        let findings = analyze_src(
            "from flask import Flask\napp = Flask(__name__)\n\n@app.route('/login', methods=['POST'])\ndef login():\n    return 'ok'\n\n@app.route('/api/notes', methods=['POST'])\ndef create_note():\n    return 'ok'\n",
        );
        let auth: Vec<&Finding> = findings
            .iter()
            .filter(|f| f.rule_id == "python.auth.missing-route-auth")
            .collect();
        assert_eq!(auth.len(), 2, "findings: {findings:?}");
        let login = auth
            .iter()
            .find(|f| f.route.as_deref().is_some_and(|r| r.contains("/login")))
            .expect("login finding");
        assert!(login.is_note);
        assert_eq!(login.message, "public auth endpoint, check rate limiting");
        let notes = auth
            .iter()
            .find(|f| f.route.as_deref().is_some_and(|r| r.contains("/api/notes")))
            .expect("notes finding");
        assert!(!notes.is_note);
        assert!(notes.message.contains("has no visible auth"));
    }

    #[test]
    fn new_sinks_flag_tainted_args() {
        let findings = analyze_src(
            "import httpx\nfrom flask import Flask, send_file as sf\nfrom flask_login import login_required\nfrom fastapi.responses import FileResponse\nfrom urllib.request import urlopen\napp = Flask(__name__)\n\n@app.route('/img')\n@login_required\ndef img(name):\n    return sf(name)\n\n@app.route('/doc')\n@login_required\ndef doc(name):\n    return FileResponse(name)\n\n@app.route('/fetch')\n@login_required\ndef fetch(url):\n    return urlopen(url).read()\n\n@app.route('/proxy')\n@login_required\ndef proxy(url):\n    return httpx.get(url).text\n",
        );
        let path_lines: Vec<usize> = findings
            .iter()
            .filter(|f| f.rule_id == "python.path-traversal.open")
            .map(|f| f.span.start_line())
            .collect();
        let ssrf_lines: Vec<usize> = findings
            .iter()
            .filter(|f| f.rule_id == "python.ssrf.requests")
            .map(|f| f.span.start_line())
            .collect();
        assert_eq!(path_lines, vec![11, 16], "findings: {findings:?}");
        assert_eq!(ssrf_lines, vec![21, 26], "findings: {findings:?}");
    }

    #[test]
    fn new_sinks_ignore_constant_args() {
        let findings = analyze_src(
            "import httpx\nfrom flask import Flask, send_file\nfrom flask_login import login_required\nfrom fastapi.responses import FileResponse\nfrom urllib.request import urlopen\napp = Flask(__name__)\n\n@app.route('/img')\n@login_required\ndef img():\n    return send_file('static/logo.png')\n\n@app.route('/doc')\n@login_required\ndef doc():\n    return FileResponse('static/readme.pdf')\n\n@app.route('/fetch')\n@login_required\ndef fetch():\n    return urlopen('https://example.com/logo.png').read()\n\n@app.route('/proxy')\n@login_required\ndef proxy():\n    return httpx.get('https://example.com/').text\n",
        );
        assert!(findings.is_empty(), "findings: {findings:?}");
    }

    #[test]
    fn worklist_reaches_branch_blocks_with_empty_entry_state() {
        // (a) Source read inside an if-branch, sink in the same branch:
        // the entry state is empty, so successors must still be visited.
        let findings = analyze_src(
            "from flask import Flask, request\nfrom flask_login import login_required\napp = Flask(__name__)\n\n@app.route('/x', methods=['POST'])\n@login_required\ndef h():\n    if request.method == 'POST':\n        v = request.form['v']\n        cursor.execute(f\"SELECT {v}\")\n    return 'ok'\n",
        );
        assert_eq!(rule_lines(&findings), vec![("python.sqli.execute", 10)]);
    }

    #[test]
    fn worklist_reaches_try_with_and_for_blocks_with_empty_entry_state() {
        // (b) Same shape inside try / with / for blocks.
        let findings = analyze_src(
            "from flask import Flask, request\nfrom flask_login import login_required\napp = Flask(__name__)\n\n@app.route('/try', methods=['POST'])\n@login_required\ndef a():\n    try:\n        v = request.form['v']\n        cursor.execute(f\"SELECT {v}\")\n    except Exception:\n        pass\n    return 'ok'\n\n@app.route('/with', methods=['POST'])\n@login_required\ndef b():\n    with open('x') as fh:\n        v = request.form['v']\n        cursor.execute(f\"SELECT {v}\")\n    return 'ok'\n\n@app.route('/for', methods=['POST'])\n@login_required\ndef c():\n    for item in items:\n        v = request.form['v']\n        cursor.execute(f\"SELECT {v}\")\n    return 'ok'\n",
        );
        let sql_lines: Vec<usize> = findings
            .iter()
            .filter(|f| f.rule_id == "python.sqli.execute")
            .map(|f| f.span.start_line())
            .collect();
        assert_eq!(sql_lines, vec![10, 20, 28], "findings: {findings:?}");
    }

    #[test]
    fn worklist_constant_query_get_route_reports_missing_auth() {
        // (c) Constant SQL sink in a GET route after a branch: the route
        // reaches a database sink, so missing auth must be reported even
        // though no taint ever flows.
        let findings = analyze_src(
            "from flask import Flask, session, redirect\napp = Flask(__name__)\n\n@app.route('/admin')\ndef admin():\n    if 'user' not in session:\n        return redirect('/login')\n    conn = get_db()\n    users = conn.execute('SELECT * FROM users').fetchall()\n    return users\n",
        );
        assert_eq!(
            rule_lines(&findings),
            vec![("python.auth.missing-route-auth", 5)]
        );
    }

    #[test]
    fn login_handler_emits_one_note_for_all_methods() {
        // The constant SQL sink makes even the GET row sensitive, so
        // without dedupe this handler would emit two identical notes.
        let findings = analyze_src(
            "from flask import Flask\napp = Flask(__name__)\n\n@app.route('/login', methods=['GET', 'POST'])\ndef login():\n    conn.execute('SELECT 1')\n    return 'ok'\n",
        );
        let notes: Vec<&Finding> = findings.iter().filter(|f| f.is_note).collect();
        assert_eq!(notes.len(), 1, "findings: {findings:?}");
    }

    #[test]
    fn loop_fixpoint_sink_only_on_second_iteration() {
        let findings = analyze_src(
            "from flask import Flask\nfrom flask_login import login_required\napp = Flask(__name__)\n\n@app.route('/x')\n@login_required\ndef h(q):\n    x = 'safe'\n    while q:\n        cursor.execute(x)\n        x = q\n    return x\n",
        );
        assert_eq!(rule_lines(&findings), vec![("python.sqli.execute", 10)]);
    }
}
