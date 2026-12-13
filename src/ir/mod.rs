//! Per-function IR lowering (Phase 2).
//!
//! Python functions are lowered to a `petgraph` CFG of basic blocks. Each
//! block holds [`Op`]s; expression lowering flattens nested calls into
//! temporaries (`f(g(x))` becomes `t1 = g(x); f(t1)`) and returns a [`Value`].
//! Anything unhandled becomes [`Op::Unknown`] with its reads and writes and
//! is counted, never silently dropped.

use std::collections::HashMap;
use std::path::PathBuf;

use petgraph::graph::{DiGraph, NodeIndex};
use tree_sitter::Node;

use crate::parser::ParsedFile;

/// A source span. Rows and columns are 0-based as reported by tree-sitter;
/// use [`Span::start_line`]/[`Span::start_column`] (1-based) in reports.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Span {
    pub path: PathBuf,
    pub start_byte: usize,
    pub end_byte: usize,
    pub start_row: usize,
    pub start_column: usize,
    pub end_row: usize,
    pub end_column: usize,
}

impl Span {
    pub fn start_line(&self) -> usize {
        self.start_row + 1
    }

    pub fn start_column(&self) -> usize {
        self.start_column + 1
    }
}

/// A warning recorded when a depth cap stops a traversal. Hitting a cap
/// always also emits an `Op::Unknown` (in the enclosing CFG, or in the
/// module CFG for collection-time caps); the warning is printed by the CLI.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DepthWarning {
    pub span: Span,
    pub context: String,
}

/// An expression value in the IR.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Value {
    /// A (possibly dotted, alias-resolved) variable name, e.g. `request.args`.
    Variable(String),
    /// A literal, kept as its source text.
    Constant(String),
    /// String concatenation: `+`, `%`, f-string interpolation, `.format(...)`
    /// or adjacent string literals.
    Concat { operator: String, parts: Vec<Value> },
    /// A list, tuple or set of element values.
    Collection(Vec<Value>),
    /// A dictionary of key/value pairs.
    Dictionary(Vec<(Value, Value)>),
    /// `base[index]`, e.g. `request.args["id"]`.
    Subscript { base: Box<Value>, index: Box<Value> },
    /// `base.attr` where `base` is not a simple dotted name.
    Attribute { base: Box<Value>, name: String },
    /// A non-concatenation binary operation.
    Binary {
        operator: String,
        left: Box<Value>,
        right: Box<Value>,
    },
    /// A unary operation (`-x`, `not x`, ...).
    Unary {
        operator: String,
        operand: Box<Value>,
    },
    /// A slice used as a subscript index.
    Slice {
        start: Option<Box<Value>>,
        stop: Option<Box<Value>>,
        step: Option<Box<Value>>,
    },
}

/// A keyword argument of a call, keeping both name and value.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KeywordArg {
    pub name: String,
    pub value: Value,
}

/// One IR operation. Every variant carries a [`Span`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Op {
    /// `target = value` for a plain name target.
    Assign {
        target: String,
        value: Value,
        span: Span,
    },
    /// A call. `callee` keeps the full dotted name (`cursor.execute`) and
    /// `receiver`, when present, is the object the method was called on.
    Call {
        callee: String,
        receiver: Option<Box<Value>>,
        args: Vec<Value>,
        kwargs: Vec<KeywordArg>,
        result: Option<String>,
        span: Span,
    },
    /// Binding a name from a value read: `for` targets, `with ... as x`,
    /// exception handler alias.
    Load {
        target: String,
        source: Value,
        span: Span,
    },
    /// Writing to a container: `obj.attr = value` or `obj[key] = value`.
    Store {
        container: Value,
        key: Option<Box<Value>>,
        attribute: Option<String>,
        value: Value,
        span: Span,
    },
    Return {
        value: Option<Value>,
        span: Span,
    },
    /// A construct the lowering does not handle, kept with its reads/writes.
    Unknown {
        node_kind: String,
        reads: Vec<String>,
        writes: Vec<String>,
        span: Span,
    },
}

impl Op {
    pub fn span(&self) -> &Span {
        match self {
            Op::Assign { span, .. }
            | Op::Call { span, .. }
            | Op::Load { span, .. }
            | Op::Store { span, .. }
            | Op::Return { span, .. }
            | Op::Unknown { span, .. } => span,
        }
    }

    pub fn kind_name(&self) -> &'static str {
        match self {
            Op::Assign { .. } => "assign",
            Op::Call { .. } => "call",
            Op::Load { .. } => "load",
            Op::Store { .. } => "store",
            Op::Return { .. } => "return",
            Op::Unknown { .. } => "unknown",
        }
    }
}

/// A basic block: a straight-line sequence of ops.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct BasicBlock {
    pub ops: Vec<Op>,
}

impl BasicBlock {
    pub fn new() -> Self {
        Self::default()
    }
}

/// A CFG edge.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Edge {
    /// Ordinary fallthrough to the next block.
    Next,
    /// Branch taken when the condition is true.
    True,
    /// Branch taken when the condition is false.
    False,
    /// Entering a loop body from its header.
    LoopBody,
    /// Leaving a loop from its header to the exit block.
    LoopExit,
    /// Jumping back to the loop header at the end of the body.
    LoopBack,
    /// `break` out of a loop.
    Break,
    /// `continue` jumps back to the loop header.
    Continue,
    /// A try-body block may raise into an except handler.
    Except,
    /// Entering a `with` body.
    WithBody,
    /// Flowing into a `finally` block.
    Finally,
}

/// The lowered CFG for one function.
#[derive(Debug)]
pub struct FunctionCfg {
    name: String,
    params: Vec<String>,
    span: Span,
    graph: DiGraph<BasicBlock, Edge>,
    entry: NodeIndex,
}

impl FunctionCfg {
    pub fn name(&self) -> &str {
        &self.name
    }

    pub fn params(&self) -> &[String] {
        &self.params
    }

    pub fn span(&self) -> &Span {
        &self.span
    }

    pub fn graph(&self) -> &DiGraph<BasicBlock, Edge> {
        &self.graph
    }

    pub fn entry(&self) -> NodeIndex {
        self.entry
    }

    pub fn unknown_count(&self) -> usize {
        self.graph
            .node_weights()
            .flat_map(|block| block.ops.iter())
            .filter(|op| matches!(op, Op::Unknown { .. }))
            .count()
    }

    /// Unknown op counts grouped by tree-sitter node kind.
    pub fn unknown_by_kind(&self) -> std::collections::BTreeMap<String, usize> {
        let mut counts: std::collections::BTreeMap<String, usize> =
            std::collections::BTreeMap::new();
        for op in self.all_ops() {
            if let Op::Unknown { node_kind, .. } = op {
                *counts.entry(node_kind.clone()).or_insert(0) += 1;
            }
        }
        counts
    }

    /// All ops in graph node order. Execution order within a block is the
    /// order ops appear in that block's `ops` list.
    pub fn all_ops(&self) -> Vec<&Op> {
        self.graph
            .node_weights()
            .flat_map(|block| block.ops.iter())
            .collect()
    }
}

/// The lowered form of one parsed file.
#[derive(Debug)]
pub struct LoweredModule {
    path: PathBuf,
    /// Local binding name -> resolved dotted name, from imports in this file.
    imports: HashMap<String, String>,
    functions: Vec<FunctionCfg>,
    /// CFG for the module body itself: top-level statements (calls,
    /// assignments, imports, ERROR nodes in partially parsed files) are
    /// lowered here so nothing at module level vanishes silently.
    module: FunctionCfg,
    depth_warnings: Vec<DepthWarning>,
}

impl LoweredModule {
    pub fn path(&self) -> &std::path::Path {
        &self.path
    }

    pub fn imports(&self) -> &HashMap<String, String> {
        &self.imports
    }

    pub fn functions(&self) -> &[FunctionCfg] {
        &self.functions
    }

    pub fn module_cfg(&self) -> &FunctionCfg {
        &self.module
    }

    pub fn unknown_ops(&self) -> usize {
        self.functions
            .iter()
            .map(FunctionCfg::unknown_count)
            .sum::<usize>()
            + self.module.unknown_count()
    }

    /// Unknown op counts grouped by tree-sitter node kind, summed over
    /// all functions in the module plus the module CFG.
    pub fn unknown_by_kind(&self) -> std::collections::BTreeMap<String, usize> {
        let mut counts: std::collections::BTreeMap<String, usize> =
            std::collections::BTreeMap::new();
        for func in self.functions.iter().chain(std::iter::once(&self.module)) {
            for (kind, count) in func.unknown_by_kind() {
                *counts.entry(kind).or_insert(0) += count;
            }
        }
        counts
    }

    pub fn depth_warnings(&self) -> &[DepthWarning] {
        &self.depth_warnings
    }
}

/// Lower every function (including methods and nested functions) in `file`.
/// Partially parsed files are lowered too: error nodes become `Unknown` ops
/// and intact functions still produce CFGs.
pub fn lower_module(file: &ParsedFile) -> LoweredModule {
    let mut lowerer = Lowerer {
        source: file.source(),
        path: file.path().to_path_buf(),
        aliases: HashMap::new(),
        temp_counter: 0,
        depth: 0,
        warnings: Vec::new(),
        warned_contexts: Vec::new(),
        pending_unknowns: Vec::new(),
    };
    collect_imports(file.root(), &mut lowerer, 0);

    let mut functions = Vec::new();
    collect_functions(file.root(), &mut lowerer, &mut functions, 0);
    let module = lowerer.lower_module_body(file.root());

    LoweredModule {
        path: file.path().to_path_buf(),
        imports: lowerer.aliases,
        functions,
        module,
        depth_warnings: lowerer.warnings,
    }
}

/// Maximum expression/statement nesting the recursive lowering follows.
/// Deeper constructs become `Op::Unknown` instead of overflowing the stack
/// on adversarial input such as 20k nested parentheses.
const MAX_DEPTH: usize = 200;

struct Lowerer<'a> {
    source: &'a str,
    path: PathBuf,
    aliases: HashMap<String, String>,
    temp_counter: usize,
    depth: usize,
    warnings: Vec<DepthWarning>,
    /// Contexts already warned about, so a cap prints one warning per
    /// context per file instead of flooding stderr.
    warned_contexts: Vec<String>,
    /// Unknown ops to emit into the module CFG for collection-time caps
    /// that have no builder of their own.
    pending_unknowns: Vec<(Span, String)>,
}

#[derive(Debug, Clone, Copy)]
struct LoopCtx {
    header: NodeIndex,
    exit: NodeIndex,
}

struct Builder<'t> {
    graph: DiGraph<BasicBlock, Edge>,
    entry: NodeIndex,
    current: NodeIndex,
    /// The current block already ends in return/break/continue.
    terminated: bool,
    loops: Vec<LoopCtx>,
    /// Finally bodies of enclosing try statements, outermost first.
    /// Abrupt exits (return/break/continue) are routed through clones of
    /// these blocks before reaching their target.
    finally_stack: Vec<Node<'t>>,
    /// Blocks created as finally clones for abrupt exits.
    finally_clones: Vec<NodeIndex>,
}

impl<'t> Builder<'t> {
    fn new() -> Self {
        let mut graph = DiGraph::new();
        let entry = graph.add_node(BasicBlock::new());
        Self {
            graph,
            entry,
            current: entry,
            terminated: false,
            loops: Vec::new(),
            finally_stack: Vec::new(),
            finally_clones: Vec::new(),
        }
    }

    fn new_block(&mut self) -> NodeIndex {
        self.graph.add_node(BasicBlock::new())
    }

    fn switch_to(&mut self, block: NodeIndex) {
        self.current = block;
        self.terminated = false;
    }

    /// Start a fresh (unreachable) block when the previous path terminated.
    fn fresh_if_terminated(&mut self) {
        if self.terminated {
            let block = self.new_block();
            self.switch_to(block);
        }
    }

    fn add_edge(&mut self, from: NodeIndex, to: NodeIndex, edge: Edge) {
        self.graph.add_edge(from, to, edge);
    }

    fn add_op(&mut self, op: Op) {
        if let Some(block) = self.graph.node_weight_mut(self.current) {
            block.ops.push(op);
        }
    }

    fn op_count_in_current(&self) -> usize {
        self.graph
            .node_weight(self.current)
            .map(|block| block.ops.len())
            .unwrap_or(0)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum TargetMode {
    Assign,
    Load,
}

impl<'a> Lowerer<'a> {
    fn text(&self, node: Node<'_>) -> String {
        node.utf8_text(self.source.as_bytes())
            .unwrap_or_default()
            .to_string()
    }

    fn span(&self, node: Node<'_>) -> Span {
        let start = node.start_position();
        let end = node.end_position();
        Span {
            path: self.path.clone(),
            start_byte: node.start_byte(),
            end_byte: node.end_byte(),
            start_row: start.row,
            start_column: start.column,
            end_row: end.row,
            end_column: end.column,
        }
    }

    /// Record a depth-cap warning (once per context per file). Callers
    /// additionally emit an `Op::Unknown` for the capped subtree.
    fn warn_depth(&mut self, node: Node<'_>, context: &str) {
        if self.warned_contexts.contains(&context.to_string()) {
            return;
        }
        self.warned_contexts.push(context.to_string());
        self.warnings.push(DepthWarning {
            span: self.span(node),
            context: format!(
                "{context} depth cap ({MAX_DEPTH}) exceeded; subtree lowered as Unknown"
            ),
        });
    }

    fn new_temp(&mut self) -> String {
        self.temp_counter += 1;
        format!("t{}", self.temp_counter)
    }

    fn resolve(&self, name: &str) -> String {
        let (root, rest) = match name.split_once('.') {
            Some((root, rest)) => (root, Some(rest)),
            None => (name, None),
        };
        match self.aliases.get(root) {
            Some(resolved) => match rest {
                Some(rest) => format!("{resolved}.{rest}"),
                None => resolved.clone(),
            },
            None => name.to_string(),
        }
    }

    fn dotted_chain(&self, node: Node<'_>) -> Option<String> {
        match node.kind() {
            "identifier" => Some(self.resolve(&self.text(node))),
            "attribute" => {
                let object = node.child_by_field_name("object")?;
                let attr = node.child_by_field_name("attribute")?;
                let base = self.dotted_chain(object)?;
                Some(format!("{}.{}", base, self.text(attr)))
            }
            _ => None,
        }
    }

    fn add_unknown(&mut self, node: Node<'_>, builder: &mut Builder<'_>) {
        builder.add_op(Op::Unknown {
            node_kind: node.kind().to_string(),
            reads: self.collect_reads(node),
            writes: self.collect_writes(node),
            span: self.span(node),
        });
    }

    fn unknown_value(&mut self, node: Node<'_>, builder: &mut Builder<'_>) -> Value {
        let temp = self.new_temp();
        let mut writes = self.collect_writes(node);
        Self::push_unique(&mut writes, temp.clone());
        builder.add_op(Op::Unknown {
            node_kind: node.kind().to_string(),
            reads: self.collect_reads(node),
            writes,
            span: self.span(node),
        });
        Value::Variable(temp)
    }

    /// Route the current abrupt exit through clones of every enclosing
    /// finally body, innermost first. Each clone is a fresh block reached
    /// by a `Finally` edge; after the last clone the caller adds its own
    /// terminator (Return op in a new block, or a Break/Continue edge to
    /// the loop target), so code after the try is never reached from an
    /// abrupt path. Returns false when a finally body itself terminates
    /// abruptly (its own terminator already routed through outer frames),
    /// in which case no further terminator should be added. The finally
    /// stack is restored afterwards so other paths through the same try
    /// still route correctly.
    fn route_through_finally<'t>(&mut self, builder: &mut Builder<'t>) -> bool {
        if builder.finally_stack.is_empty() {
            return true;
        }
        let frames: Vec<Node<'t>> = std::mem::take(&mut builder.finally_stack);
        let mut alive = true;
        for index in (0..frames.len()).rev() {
            // Outer frames remain active while this finally body lowers.
            builder.finally_stack = frames[..index].to_vec();
            let clone = builder.new_block();
            builder.finally_clones.push(clone);
            let from = builder.current;
            builder.add_edge(from, clone, Edge::Finally);
            builder.switch_to(clone);
            self.lower_statements(frames[index], builder);
            if builder.terminated {
                alive = false;
                break;
            }
        }
        builder.finally_stack = frames;
        alive
    }

    /// Variable names read anywhere in the subtree. Attribute names and
    /// keyword-argument names are not reads; their base/value are.
    fn collect_reads(&mut self, node: Node<'_>) -> Vec<String> {
        let mut reads = Vec::new();
        self.collect_reads_into(node, &mut reads, 0);
        reads
    }

    fn collect_reads_into(&mut self, node: Node<'_>, reads: &mut Vec<String>, depth: usize) {
        if depth > MAX_DEPTH {
            self.warn_depth(node, "reads");
            return;
        }
        match node.kind() {
            "identifier" => {
                let name = self.text(node);
                if !reads.contains(&name) {
                    reads.push(name);
                }
            }
            "attribute" => {
                if let Some(object) = node.child_by_field_name("object") {
                    self.collect_reads_into(object, reads, depth + 1);
                }
            }
            "keyword_argument" => {
                if let Some(value) = node.child_by_field_name("value") {
                    self.collect_reads_into(value, reads, depth + 1);
                }
            }
            _ => {
                for child in named_children(node) {
                    self.collect_reads_into(child, reads, depth + 1);
                }
            }
        }
    }

    /// Names bound anywhere in the subtree (assignment/for/with targets,
    /// walrus targets, def/class names, import bindings).
    fn collect_writes(&mut self, node: Node<'_>) -> Vec<String> {
        let mut writes = Vec::new();
        self.collect_writes_into(node, &mut writes, 0);
        writes
    }

    fn push_unique(list: &mut Vec<String>, name: String) {
        if !list.contains(&name) {
            list.push(name);
        }
    }

    fn collect_target_names(&self, target: Node<'_>, writes: &mut Vec<String>) {
        match target.kind() {
            "identifier" => Self::push_unique(writes, self.text(target)),
            "pattern_list" | "tuple" | "list" | "tuple_pattern" | "list_pattern" => {
                for child in named_children(target) {
                    self.collect_target_names(child, writes);
                }
            }
            "as_pattern_target" | "list_splat_pattern" | "dictionary_splat_pattern" => {
                for child in named_children(target) {
                    self.collect_target_names(child, writes);
                }
            }
            _ => {}
        }
    }

    fn collect_writes_into(&mut self, node: Node<'_>, writes: &mut Vec<String>, depth: usize) {
        if depth > MAX_DEPTH {
            self.warn_depth(node, "writes");
            return;
        }
        match node.kind() {
            "assignment" | "augmented_assignment" => {
                for target in children_by_field(node, "left") {
                    self.collect_target_names(target, writes);
                }
            }
            "for_statement" => {
                if let Some(left) = node.child_by_field_name("left") {
                    self.collect_target_names(left, writes);
                }
            }
            "named_expression" => {
                if let Some(name) = node.child_by_field_name("name") {
                    Self::push_unique(writes, self.text(name));
                }
            }
            "function_definition" | "class_definition" => {
                if let Some(name) = node.child_by_field_name("name") {
                    Self::push_unique(writes, self.text(name));
                }
            }
            "import_statement" | "import_from_statement" => {
                for (bound, _resolved) in import_bindings(node, self.source) {
                    Self::push_unique(writes, bound);
                }
            }
            "as_pattern" => {
                if let Some((_expr, target)) = self.parse_as_pattern(node)
                    && !target.is_empty()
                {
                    Self::push_unique(writes, target);
                }
            }
            _ => {}
        }
        for child in named_children(node) {
            self.collect_writes_into(child, writes, depth + 1);
        }
    }

    /// Parse an `as_pattern`: returns the expression node and target name.
    fn parse_as_pattern<'t>(&self, node: Node<'t>) -> Option<(Node<'t>, String)> {
        let alias = node.child_by_field_name("alias")?;
        let target = match alias.kind() {
            "identifier" => self.text(alias),
            _ => alias
                .named_child(0)
                .map(|inner| self.text(inner))
                .unwrap_or_default(),
        };
        let expr = named_children(node)
            .into_iter()
            .find(|child| child.id() != alias.id())?;
        Some((expr, target))
    }

    fn with_item_parts<'t>(&self, item: Node<'t>) -> (Option<Node<'t>>, Option<String>) {
        let value = item
            .child_by_field_name("value")
            .or_else(|| item.named_child(0));
        match value {
            Some(value) if value.kind() == "as_pattern" => match self.parse_as_pattern(value) {
                Some((expr, target)) => (Some(expr), Some(target)),
                None => (None, None),
            },
            Some(value) => (Some(value), None),
            None => (None, None),
        }
    }

    // -- statements -----------------------------------------------------

    fn lower_statements<'t>(&mut self, block: Node<'t>, builder: &mut Builder<'t>) {
        if self.depth >= MAX_DEPTH {
            self.warn_depth(block, "statement");
            self.add_unknown(block, builder);
            return;
        }
        self.depth += 1;
        self.lower_statements_inner(block, builder);
        self.depth -= 1;
    }

    fn lower_statements_inner<'t>(&mut self, block: Node<'t>, builder: &mut Builder<'t>) {
        for stmt in named_children(block) {
            builder.fresh_if_terminated();
            self.lower_statement(stmt, builder);
        }
    }

    fn lower_statement<'t>(&mut self, node: Node<'t>, builder: &mut Builder<'t>) {
        match node.kind() {
            "expression_statement" => {
                if let Some(expr) = node.named_child(0) {
                    self.lower_expression_statement(expr, builder);
                }
            }
            "return_statement" => {
                let value = node
                    .named_child(0)
                    .map(|expr| self.lower_expr(expr, builder));
                if self.route_through_finally(builder) {
                    // The Return op lives after the finally clones, so
                    // the post-try merge block is unreachable from here.
                    let ret_block = builder.new_block();
                    let from = builder.current;
                    builder.add_edge(from, ret_block, Edge::Next);
                    builder.switch_to(ret_block);
                    let span = self.span(node);
                    builder.add_op(Op::Return { value, span });
                }
                builder.terminated = true;
            }
            "if_statement" => self.lower_if(node, builder),
            "for_statement" => self.lower_for(node, builder),
            "while_statement" => self.lower_while(node, builder),
            "try_statement" => self.lower_try(node, builder),
            "with_statement" => self.lower_with(node, builder),
            "break_statement" => match builder.loops.last() {
                Some(ctx) => {
                    let exit = ctx.exit;
                    if self.route_through_finally(builder) {
                        let from = builder.current;
                        builder.add_edge(from, exit, Edge::Break);
                    }
                    builder.terminated = true;
                }
                None => self.add_unknown(node, builder),
            },
            "continue_statement" => match builder.loops.last() {
                Some(ctx) => {
                    let header = ctx.header;
                    if self.route_through_finally(builder) {
                        let from = builder.current;
                        builder.add_edge(from, header, Edge::Continue);
                    }
                    builder.terminated = true;
                }
                None => self.add_unknown(node, builder),
            },
            "pass_statement" => {}
            "import_statement" | "import_from_statement" => {
                let span = self.span(node);
                let bindings = import_bindings(node, self.source);
                if bindings.is_empty() {
                    // e.g. `from mod import *`: no concrete bindings, but
                    // the statement must not vanish silently.
                    self.add_unknown(node, builder);
                }
                for (bound, resolved) in bindings {
                    self.aliases.insert(bound.clone(), resolved.clone());
                    builder.add_op(Op::Assign {
                        target: bound,
                        value: Value::Constant(resolved),
                        span: span.clone(),
                    });
                }
            }
            "decorated_definition" => {
                // The definition itself is lowered as its own CFG; bind
                // its name here like any other definition statement.
                match node.child_by_field_name("definition") {
                    Some(definition)
                        if matches!(
                            definition.kind(),
                            "function_definition" | "class_definition"
                        ) =>
                    {
                        match definition.child_by_field_name("name") {
                            Some(name_node) => {
                                let name = self.text(name_node);
                                let marker = if definition.kind() == "class_definition" {
                                    "<class>"
                                } else {
                                    "<function>"
                                };
                                builder.add_op(Op::Assign {
                                    target: name,
                                    value: Value::Constant(marker.to_string()),
                                    span: self.span(node),
                                });
                            }
                            None => self.add_unknown(node, builder),
                        }
                    }
                    _ => self.add_unknown(node, builder),
                }
            }
            "function_definition" | "class_definition" => {
                // Nested definitions are lowered as their own CFGs; bind
                // the name here (a definition is a value in Python).
                match node.child_by_field_name("name") {
                    Some(name_node) => {
                        let name = self.text(name_node);
                        let marker = if node.kind() == "class_definition" {
                            "<class>"
                        } else {
                            "<function>"
                        };
                        builder.add_op(Op::Assign {
                            target: name,
                            value: Value::Constant(marker.to_string()),
                            span: self.span(node),
                        });
                    }
                    None => self.add_unknown(node, builder),
                }
            }
            "match_statement" => self.lower_match(node, builder),
            _ => self.add_unknown(node, builder),
        }
    }

    /// `match subject:` with each case as a may-match branch block, so
    /// calls and assignments inside cases lower normally.
    fn lower_match<'t>(&mut self, node: Node<'t>, builder: &mut Builder<'t>) {
        let (Some(subject), Some(body)) = (
            node.child_by_field_name("subject"),
            node.child_by_field_name("body"),
        ) else {
            self.add_unknown(node, builder);
            return;
        };
        let subject_value = self.lower_expr(subject, builder);
        let pre = builder.current;
        let merge = builder.new_block();
        let cases: Vec<Node<'_>> = children_by_field(body, "alternative")
            .into_iter()
            .filter(|child| child.kind() == "case_clause")
            .collect();
        if cases.is_empty() {
            self.add_unknown(node, builder);
            builder.switch_to(merge);
            return;
        }
        for case in cases {
            let case_block = builder.new_block();
            builder.add_edge(pre, case_block, Edge::Next);
            builder.switch_to(case_block);
            // Pattern bindings (`case int() as n`) load from the subject.
            for bound in pattern_binding_names(case, self.source) {
                let span = self.span(case);
                builder.add_op(Op::Load {
                    target: bound,
                    source: subject_value.clone(),
                    span,
                });
            }
            if let Some(guard) = case.child_by_field_name("guard")
                && let Some(cond) = guard.named_child(0)
            {
                let _ = self.lower_expr(cond, builder);
            }
            match case.child_by_field_name("consequence") {
                Some(consequence) => self.lower_statements(consequence, builder),
                None => self.add_unknown(case, builder),
            }
            if !builder.terminated {
                let fallthrough = builder.current;
                builder.add_edge(fallthrough, merge, Edge::Next);
            }
        }
        builder.switch_to(merge);
    }

    fn lower_expression_statement(&mut self, expr: Node<'_>, builder: &mut Builder<'_>) {
        match expr.kind() {
            "assignment" => self.lower_assignment(expr, builder),
            "augmented_assignment" => self.lower_augmented(expr, builder),
            _ => {
                let before = builder.op_count_in_current();
                let value = self.lower_expr(expr, builder);
                // A bare value expression with no lowering ops would be
                // silently dropped; record the read as a Load into a temp.
                if builder.op_count_in_current() == before {
                    let temp = self.new_temp();
                    let span = self.span(expr);
                    builder.add_op(Op::Load {
                        target: temp,
                        source: value,
                        span,
                    });
                }
            }
        }
    }

    fn lower_branch<'t>(
        &mut self,
        condition: Node<'t>,
        consequence: Node<'t>,
        alternatives: Vec<Node<'t>>,
        builder: &mut Builder<'t>,
    ) {
        let _ = self.lower_expr(condition, builder);
        let pre = builder.current;
        let true_block = builder.new_block();
        let merge = builder.new_block();
        builder.add_edge(pre, true_block, Edge::True);

        builder.switch_to(true_block);
        self.lower_statements(consequence, builder);
        if !builder.terminated {
            let fallthrough = builder.current;
            builder.add_edge(fallthrough, merge, Edge::Next);
        }

        match alternatives.first() {
            None => builder.add_edge(pre, merge, Edge::False),
            Some(alt) if alt.kind() == "elif_clause" => {
                let alt = *alt;
                let rest: Vec<Node<'_>> = alternatives.iter().skip(1).copied().collect();
                let false_block = builder.new_block();
                builder.add_edge(pre, false_block, Edge::False);
                builder.switch_to(false_block);
                self.lower_if_chain(alt, rest, merge, builder);
                // The chain already linked its fallthroughs to `merge`.
                builder.switch_to(merge);
                return;
            }
            Some(alt) => {
                let alt = *alt;
                let false_block = builder.new_block();
                builder.add_edge(pre, false_block, Edge::False);
                builder.switch_to(false_block);
                if let Some(body) = alt.child_by_field_name("body").or_else(|| block_child(alt)) {
                    self.lower_statements(body, builder);
                }
                if !builder.terminated {
                    let fallthrough = builder.current;
                    builder.add_edge(fallthrough, merge, Edge::Next);
                }
            }
        }
        builder.switch_to(merge);
    }

    /// Lower one `elif_clause` plus the alternatives that follow it.
    /// In tree-sitter-python the `else_clause` is a sibling `alternative`
    /// of the `if_statement`, not nested inside the `elif_clause`, so the
    /// caller passes the remaining alternatives along the chain.
    fn lower_if_chain<'t>(
        &mut self,
        node: Node<'t>,
        rest: Vec<Node<'t>>,
        merge: NodeIndex,
        builder: &mut Builder<'t>,
    ) {
        let (Some(condition), Some(consequence)) = (
            node.child_by_field_name("condition"),
            node.child_by_field_name("consequence"),
        ) else {
            self.add_unknown(node, builder);
            if !builder.terminated {
                let fallthrough = builder.current;
                builder.add_edge(fallthrough, merge, Edge::Next);
            }
            return;
        };
        let _ = self.lower_expr(condition, builder);
        let pre = builder.current;
        let true_block = builder.new_block();
        builder.add_edge(pre, true_block, Edge::True);
        builder.switch_to(true_block);
        self.lower_statements(consequence, builder);
        if !builder.terminated {
            let fallthrough = builder.current;
            builder.add_edge(fallthrough, merge, Edge::Next);
        }
        // Alternatives nested under this elif (other grammar versions)
        // come before the sibling alternatives from the if_statement.
        let mut chain = children_by_field(node, "alternative");
        chain.extend(rest);
        match chain.first() {
            None => builder.add_edge(pre, merge, Edge::False),
            Some(alt) if alt.kind() == "elif_clause" => {
                let alt = *alt;
                let remaining: Vec<Node<'_>> = chain.iter().skip(1).copied().collect();
                let false_block = builder.new_block();
                builder.add_edge(pre, false_block, Edge::False);
                builder.switch_to(false_block);
                self.lower_if_chain(alt, remaining, merge, builder);
            }
            Some(alt) => {
                let alt = *alt;
                let false_block = builder.new_block();
                builder.add_edge(pre, false_block, Edge::False);
                builder.switch_to(false_block);
                if let Some(body) = alt.child_by_field_name("body").or_else(|| block_child(alt)) {
                    self.lower_statements(body, builder);
                } else {
                    self.add_unknown(alt, builder);
                }
                if !builder.terminated {
                    let fallthrough = builder.current;
                    builder.add_edge(fallthrough, merge, Edge::Next);
                }
            }
        }
    }

    fn lower_if<'t>(&mut self, node: Node<'t>, builder: &mut Builder<'t>) {
        let (Some(condition), Some(consequence)) = (
            node.child_by_field_name("condition"),
            node.child_by_field_name("consequence"),
        ) else {
            self.add_unknown(node, builder);
            return;
        };
        let alternatives = children_by_field(node, "alternative");
        self.lower_branch(condition, consequence, alternatives, builder);
    }

    fn lower_for<'t>(&mut self, node: Node<'t>, builder: &mut Builder<'t>) {
        let (Some(left), Some(right), Some(body)) = (
            node.child_by_field_name("left"),
            node.child_by_field_name("right"),
            node.child_by_field_name("body"),
        ) else {
            self.add_unknown(node, builder);
            return;
        };
        let iterable = self.lower_expr(right, builder);
        let pre = builder.current;
        let header = builder.new_block();
        let body_block = builder.new_block();
        let loop_end = builder.new_block();
        let post = builder.new_block();
        builder.add_edge(pre, header, Edge::Next);

        builder.switch_to(header);
        self.assign_target(left, iterable, TargetMode::Load, builder);
        builder.add_edge(header, body_block, Edge::LoopBody);
        builder.add_edge(header, loop_end, Edge::LoopExit);

        builder.switch_to(body_block);
        // `break` goes to `post`, bypassing the loop-else body.
        builder.loops.push(LoopCtx { header, exit: post });
        self.lower_statements(body, builder);
        builder.loops.pop();
        if !builder.terminated {
            let fallthrough = builder.current;
            builder.add_edge(fallthrough, header, Edge::LoopBack);
        }
        self.finish_loop(
            builder,
            loop_end,
            post,
            node.child_by_field_name("alternative"),
        );
    }

    /// After a loop body: the no-break exit runs the `else` body (if any)
    /// and then flows to the post-loop block that `break` targets.
    fn finish_loop<'t>(
        &mut self,
        builder: &mut Builder<'t>,
        loop_end: NodeIndex,
        post: NodeIndex,
        alternative: Option<Node<'t>>,
    ) {
        match alternative {
            Some(else_node) if else_node.kind() == "else_clause" => {
                builder.switch_to(loop_end);
                match else_node
                    .child_by_field_name("body")
                    .or_else(|| block_child(else_node))
                {
                    Some(body) => self.lower_statements(body, builder),
                    None => self.add_unknown(else_node, builder),
                }
                if !builder.terminated {
                    let fallthrough = builder.current;
                    builder.add_edge(fallthrough, post, Edge::Next);
                }
            }
            Some(other) => {
                builder.switch_to(loop_end);
                self.add_unknown(other, builder);
                builder.add_edge(loop_end, post, Edge::Next);
            }
            None => builder.add_edge(loop_end, post, Edge::Next),
        }
        builder.switch_to(post);
    }

    fn lower_while<'t>(&mut self, node: Node<'t>, builder: &mut Builder<'t>) {
        let (Some(condition), Some(body)) = (
            node.child_by_field_name("condition"),
            node.child_by_field_name("body"),
        ) else {
            self.add_unknown(node, builder);
            return;
        };
        let pre = builder.current;
        let header = builder.new_block();
        let body_block = builder.new_block();
        let loop_end = builder.new_block();
        let post = builder.new_block();
        builder.add_edge(pre, header, Edge::Next);

        builder.switch_to(header);
        let _ = self.lower_expr(condition, builder);
        builder.add_edge(header, body_block, Edge::LoopBody);
        builder.add_edge(header, loop_end, Edge::LoopExit);

        builder.switch_to(body_block);
        builder.loops.push(LoopCtx { header, exit: post });
        self.lower_statements(body, builder);
        builder.loops.pop();
        if !builder.terminated {
            let fallthrough = builder.current;
            builder.add_edge(fallthrough, header, Edge::LoopBack);
        }
        self.finish_loop(
            builder,
            loop_end,
            post,
            node.child_by_field_name("alternative"),
        );
    }

    fn lower_try<'t>(&mut self, node: Node<'t>, builder: &mut Builder<'t>) {
        let Some(body) = node.child_by_field_name("body") else {
            self.add_unknown(node, builder);
            return;
        };
        // Split at try entry so statements before the `try` (in the same
        // basic block) do not themselves jump to the handlers.
        let pre = builder.current;
        let try_entry = builder.new_block();
        builder.add_edge(pre, try_entry, Edge::Next);
        builder.switch_to(try_entry);
        let finally_clause = named_child_of_kind(node, "finally_clause");
        let finally_body = finally_clause.and_then(block_child);
        if let Some(finally_body) = finally_body {
            builder.finally_stack.push(finally_body);
        }
        let first_new_index = builder.graph.node_count();
        self.lower_statements(body, builder);

        // Every block created for the try body (plus the entry block) may
        // raise into each handler. Finally clones created for abrupt exits
        // are excluded: an exception there propagates outward, not here.
        let mut body_blocks = vec![try_entry];
        for index in first_new_index..builder.graph.node_count() {
            body_blocks.push(NodeIndex::new(index));
        }
        body_blocks.retain(|block| !builder.finally_clones.contains(block));
        let body_fallthrough = if builder.terminated {
            None
        } else {
            Some(builder.current)
        };

        let else_clause = named_child_of_kind(node, "else_clause");
        let merge = builder.new_block();
        // Normal completion (also the else-clause path entry, see below).
        let mut normal_exits: Vec<NodeIndex> = Vec::new();
        if else_clause.is_none()
            && let Some(fallthrough) = body_fallthrough
        {
            normal_exits.push(fallthrough);
        }

        for child in named_children(node) {
            if child.kind() != "except_clause" {
                continue;
            }
            let handler = builder.new_block();
            for block in &body_blocks {
                builder.add_edge(*block, handler, Edge::Except);
            }
            builder.switch_to(handler);
            self.lower_except_binding(child, builder);
            if let Some(handler_body) = block_child(child) {
                self.lower_statements(handler_body, builder);
            }
            if !builder.terminated {
                normal_exits.push(builder.current);
            }
        }

        if let Some(else_node) = else_clause {
            let else_block = builder.new_block();
            if let Some(fallthrough) = body_fallthrough {
                builder.add_edge(fallthrough, else_block, Edge::Next);
            }
            builder.switch_to(else_block);
            if let Some(else_body) = else_node
                .child_by_field_name("body")
                .or_else(|| block_child(else_node))
            {
                self.lower_statements(else_body, builder);
            }
            if !builder.terminated {
                normal_exits.push(builder.current);
            }
        }

        if finally_body.is_some() {
            builder.finally_stack.pop();
        }

        match finally_clause {
            Some(finally_node) => {
                // Abrupt exits were already routed through finally clones
                // by route_through_finally; this block serves normal exits.
                let finally_block = builder.new_block();
                for exit in &normal_exits {
                    builder.add_edge(*exit, finally_block, Edge::Finally);
                }
                builder.switch_to(finally_block);
                if let Some(finally_body) = block_child(finally_node) {
                    self.lower_statements(finally_body, builder);
                }
                if !builder.terminated {
                    let fallthrough = builder.current;
                    builder.add_edge(fallthrough, merge, Edge::Next);
                }
            }
            None => {
                for exit in &normal_exits {
                    builder.add_edge(*exit, merge, Edge::Next);
                }
            }
        }
        builder.switch_to(merge);
    }

    fn lower_except_binding(&mut self, clause: Node<'_>, builder: &mut Builder<'_>) {
        // Every `value` of the clause is lowered: an as_pattern binds its
        // alias, anything else (e.g. `except build_error(q):`) is an
        // expression whose calls/reads must not be dropped.
        for value in children_by_field(clause, "value") {
            if value.kind() == "as_pattern" {
                let Some((expr, target)) = self.parse_as_pattern(value) else {
                    self.add_unknown(value, builder);
                    continue;
                };
                let source = self.lower_expr(expr, builder);
                let span = self.span(value);
                builder.add_op(Op::Load {
                    target,
                    source,
                    span,
                });
            } else {
                let _ = self.lower_expr(value, builder);
            }
        }
    }

    fn lower_with<'t>(&mut self, node: Node<'t>, builder: &mut Builder<'t>) {
        let Some(body) = node.child_by_field_name("body") else {
            self.add_unknown(node, builder);
            return;
        };
        let mut items: Vec<Node<'_>> = Vec::new();
        for child in named_children(node) {
            if child.kind() == "with_clause" {
                for item in named_children(child) {
                    if item.kind() == "with_item" {
                        items.push(item);
                    }
                }
            } else if child.kind() == "with_item" {
                items.push(child);
            }
        }
        if items.is_empty() {
            self.add_unknown(node, builder);
            return;
        }
        for item in items {
            let (expr, target) = self.with_item_parts(item);
            let Some(expr) = expr else {
                self.add_unknown(item, builder);
                continue;
            };
            let value = self.lower_expr(expr, builder);
            if let Some(target) = target {
                let span = self.span(item);
                builder.add_op(Op::Load {
                    target,
                    source: value,
                    span,
                });
            }
        }
        let body_block = builder.new_block();
        let pre = builder.current;
        builder.add_edge(pre, body_block, Edge::WithBody);
        builder.switch_to(body_block);
        self.lower_statements(body, builder);
    }

    fn lower_assignment(&mut self, node: Node<'_>, builder: &mut Builder<'_>) {
        let Some(right) = node.child_by_field_name("right") else {
            self.add_unknown(node, builder);
            return;
        };
        let value = self.lower_expr(right, builder);
        let targets = children_by_field(node, "left");
        if targets.is_empty() {
            self.add_unknown(node, builder);
            return;
        }
        for target in targets {
            self.assign_target(target, value.clone(), TargetMode::Assign, builder);
        }
    }

    fn lower_augmented(&mut self, node: Node<'_>, builder: &mut Builder<'_>) {
        let (Some(left), Some(right)) = (
            node.child_by_field_name("left"),
            node.child_by_field_name("right"),
        ) else {
            self.add_unknown(node, builder);
            return;
        };
        let operator = operator_text(node, self.source);
        // `+=`/`%=` are concatenation, like the corresponding binary ops.
        let base_operator = operator.trim_end_matches('=').to_string();
        let current = self.lower_expr(left, builder);
        let rhs = self.lower_expr(right, builder);
        let combined = if base_operator == "+" || base_operator == "%" {
            Value::Concat {
                operator: base_operator.clone(),
                parts: vec![current.clone(), rhs],
            }
        } else {
            Value::Binary {
                operator: base_operator.clone(),
                left: Box::new(current.clone()),
                right: Box::new(rhs),
            }
        };
        // Reuse the already-lowered target value so a subscript/attribute
        // target is not lowered (and its calls not repeated) a second time.
        match (&current, left.kind()) {
            (Value::Subscript { base, index }, _) => {
                let span = self.span(node);
                builder.add_op(Op::Store {
                    container: (**base).clone(),
                    key: Some(index.clone()),
                    attribute: None,
                    value: combined,
                    span,
                });
            }
            (Value::Attribute { base, name }, _) => {
                let span = self.span(node);
                builder.add_op(Op::Store {
                    container: (**base).clone(),
                    key: None,
                    attribute: Some(name.clone()),
                    value: combined,
                    span,
                });
            }
            _ => self.assign_target(left, combined, TargetMode::Assign, builder),
        }
    }

    fn assign_target(
        &mut self,
        target: Node<'_>,
        value: Value,
        mode: TargetMode,
        builder: &mut Builder<'_>,
    ) {
        match target.kind() {
            "identifier" => {
                let name = self.text(target);
                // A plain assignment shadows any import alias of this name.
                self.aliases.remove(&name);
                let span = self.span(target);
                match mode {
                    TargetMode::Assign => builder.add_op(Op::Assign {
                        target: name,
                        value,
                        span,
                    }),
                    TargetMode::Load => builder.add_op(Op::Load {
                        target: name,
                        source: value,
                        span,
                    }),
                }
            }
            "attribute" => {
                let span = self.span(target);
                let container = target
                    .child_by_field_name("object")
                    .map(|object| self.lower_expr(object, builder));
                let attribute = target
                    .child_by_field_name("attribute")
                    .map(|attr| self.text(attr));
                match (container, attribute) {
                    (Some(container), Some(attribute)) => builder.add_op(Op::Store {
                        container,
                        key: None,
                        attribute: Some(attribute),
                        value,
                        span,
                    }),
                    _ => self.add_unknown(target, builder),
                }
            }
            "subscript" => {
                let span = self.span(target);
                let container = target
                    .child_by_field_name("value")
                    .map(|base| self.lower_expr(base, builder));
                let index_nodes = children_by_field(target, "subscript");
                let key_values: Vec<Value> = index_nodes
                    .into_iter()
                    .map(|index| self.lower_expr(index, builder))
                    .collect();
                let key = if key_values.len() == 1 {
                    key_values.first().cloned()
                } else if key_values.is_empty() {
                    None
                } else {
                    Some(Value::Collection(key_values))
                };
                match (container, key) {
                    (Some(container), Some(key)) => builder.add_op(Op::Store {
                        container,
                        key: Some(Box::new(key)),
                        attribute: None,
                        value,
                        span,
                    }),
                    _ => self.add_unknown(target, builder),
                }
            }
            "pattern_list" | "tuple" | "list" | "tuple_pattern" | "list_pattern" => {
                let elements: Vec<Value> = match &value {
                    Value::Collection(items) => items.clone(),
                    _ => Vec::new(),
                };
                for (index, child) in named_children(target).into_iter().enumerate() {
                    let element = if elements.is_empty() {
                        Value::Subscript {
                            base: Box::new(value.clone()),
                            index: Box::new(Value::Constant(index.to_string())),
                        }
                    } else if let Some(item) = elements.get(index) {
                        item.clone()
                    } else {
                        Value::Constant("missing".to_string())
                    };
                    self.assign_target(child, element, mode, builder);
                }
            }
            "as_pattern_target" => {
                if let Some(inner) = target.named_child(0) {
                    self.assign_target(inner, value, mode, builder);
                } else {
                    self.add_unknown(target, builder);
                }
            }
            _ => self.add_unknown(target, builder),
        }
    }

    // -- expressions ----------------------------------------------------

    fn lower_expr(&mut self, node: Node<'_>, builder: &mut Builder<'_>) -> Value {
        if self.depth >= MAX_DEPTH {
            self.warn_depth(node, "expression");
            return self.unknown_value(node, builder);
        }
        self.depth += 1;
        let value = self.lower_expr_inner(node, builder);
        self.depth -= 1;
        value
    }

    fn lower_expr_inner(&mut self, node: Node<'_>, builder: &mut Builder<'_>) -> Value {
        match node.kind() {
            "identifier" => Value::Variable(self.resolve(&self.text(node))),
            "integer" | "float" | "true" | "false" | "none" => Value::Constant(self.text(node)),
            "string" => self.lower_string(node, builder),
            "concatenated_string" => {
                let parts: Vec<Value> = named_children(node)
                    .into_iter()
                    .map(|child| self.lower_expr(child, builder))
                    .collect();
                Value::Concat {
                    operator: "+".to_string(),
                    parts,
                }
            }
            "binary_operator" => {
                let (Some(left), Some(right)) = (
                    node.child_by_field_name("left"),
                    node.child_by_field_name("right"),
                ) else {
                    return self.unknown_value(node, builder);
                };
                let operator = operator_text(node, self.source);
                let left = self.lower_expr(left, builder);
                let right = self.lower_expr(right, builder);
                if operator == "+" || operator == "%" {
                    Value::Concat {
                        operator,
                        parts: vec![left, right],
                    }
                } else {
                    Value::Binary {
                        operator,
                        left: Box::new(left),
                        right: Box::new(right),
                    }
                }
            }
            "boolean_operator" | "comparison_operator" => {
                let operands = named_children(node);
                if operands.len() < 2 {
                    return self.unknown_value(node, builder);
                }
                let operator = operator_text(node, self.source);
                let mut result = self.lower_expr(operands[0], builder);
                for operand in &operands[1..] {
                    let right = self.lower_expr(*operand, builder);
                    result = Value::Binary {
                        operator: operator.clone(),
                        left: Box::new(result),
                        right: Box::new(right),
                    };
                }
                result
            }
            "unary_operator" | "not_operator" => {
                let operand = node
                    .named_child(0)
                    .map(|child| self.lower_expr(child, builder));
                match operand {
                    Some(operand) => Value::Unary {
                        operator: operator_text(node, self.source),
                        operand: Box::new(operand),
                    },
                    None => self.unknown_value(node, builder),
                }
            }
            "attribute" => {
                if let Some(dotted) = self.dotted_chain(node) {
                    Value::Variable(dotted)
                } else {
                    let base = node
                        .child_by_field_name("object")
                        .map(|object| self.lower_expr(object, builder));
                    let name = node
                        .child_by_field_name("attribute")
                        .map(|attr| self.text(attr));
                    match (base, name) {
                        (Some(base), Some(name)) => Value::Attribute {
                            base: Box::new(base),
                            name,
                        },
                        _ => self.unknown_value(node, builder),
                    }
                }
            }
            "subscript" => {
                let Some(base_node) = node.child_by_field_name("value") else {
                    return self.unknown_value(node, builder);
                };
                let index_nodes = children_by_field(node, "subscript");
                if index_nodes.is_empty() {
                    return self.unknown_value(node, builder);
                }
                let base = self.lower_expr(base_node, builder);
                let indices: Vec<Value> = index_nodes
                    .into_iter()
                    .map(|index| self.lower_expr(index, builder))
                    .collect();
                // `grid[row, col]`: the subscript field repeats.
                let index = if indices.len() == 1 {
                    indices
                        .first()
                        .cloned()
                        .unwrap_or(Value::Constant(String::new()))
                } else {
                    Value::Collection(indices)
                };
                Value::Subscript {
                    base: Box::new(base),
                    index: Box::new(index),
                }
            }
            "slice" => {
                let parts: Vec<Option<Value>> = named_children(node)
                    .into_iter()
                    .map(|child| Some(self.lower_expr(child, builder)))
                    .collect();
                Value::Slice {
                    start: parts.first().cloned().flatten().map(Box::new),
                    stop: parts.get(1).cloned().flatten().map(Box::new),
                    step: parts.get(2).cloned().flatten().map(Box::new),
                }
            }
            "call" => self.lower_call(node, builder),
            "await" => match node.named_child(0) {
                Some(inner) => self.lower_expr(inner, builder),
                None => self.unknown_value(node, builder),
            },
            "parenthesized_expression" => match node.named_child(0) {
                Some(inner) => self.lower_expr(inner, builder),
                None => self.unknown_value(node, builder),
            },
            "named_expression" => {
                let (Some(name), Some(value)) = (
                    node.child_by_field_name("name"),
                    node.child_by_field_name("value"),
                ) else {
                    return self.unknown_value(node, builder);
                };
                let lowered = self.lower_expr(value, builder);
                let target = self.text(name);
                let span = self.span(node);
                builder.add_op(Op::Assign {
                    target,
                    value: lowered.clone(),
                    span,
                });
                lowered
            }
            // `*args` / `**kw` in expression position: keep the operand
            // value itself as the argument/element.
            "list_splat" | "dictionary_splat" => match node.named_child(0) {
                Some(inner) => self.lower_expr(inner, builder),
                None => self.unknown_value(node, builder),
            },
            // Bare tuples: `x = 1, q`, `return 1, q`.
            "expression_list" => Value::Collection(
                named_children(node)
                    .into_iter()
                    .map(|child| self.lower_expr(child, builder))
                    .collect(),
            ),
            "list" | "tuple" | "set" => Value::Collection(
                named_children(node)
                    .into_iter()
                    .map(|child| self.lower_expr(child, builder))
                    .collect(),
            ),
            "dictionary" => {
                let mut pairs = Vec::new();
                for child in named_children(node) {
                    if child.kind() == "pair" {
                        let key = child
                            .child_by_field_name("key")
                            .map(|key| self.lower_expr(key, builder));
                        let value = child
                            .child_by_field_name("value")
                            .map(|val| self.lower_expr(val, builder));
                        if let (Some(key), Some(value)) = (key, value) {
                            pairs.push((key, value));
                        } else {
                            self.add_unknown(child, builder);
                        }
                    } else if child.kind() == "dictionary_splat" {
                        // `{**src, ...}`: keep the merged operand as a
                        // (value, value) pair so its taint is preserved.
                        match child.named_child(0) {
                            Some(inner) => {
                                let operand = self.lower_expr(inner, builder);
                                pairs.push((operand.clone(), operand));
                            }
                            None => self.add_unknown(child, builder),
                        }
                    } else {
                        self.add_unknown(child, builder);
                    }
                }
                Value::Dictionary(pairs)
            }
            "conditional_expression" => self.lower_conditional(node, builder),
            "list_comprehension"
            | "set_comprehension"
            | "dictionary_comprehension"
            | "generator_expression" => self.lower_comprehension(node, builder),
            _ => self.unknown_value(node, builder),
        }
    }

    /// `a if cond else b` as CFG branches assigning a shared result temp,
    /// so calls in either arm become real Call ops.
    fn lower_conditional(&mut self, node: Node<'_>, builder: &mut Builder<'_>) -> Value {
        let parts = named_children(node);
        if parts.len() != 3 {
            return self.unknown_value(node, builder);
        }
        let (consequence, condition, alternative) = (parts[0], parts[1], parts[2]);
        let _ = self.lower_expr(condition, builder);
        let result_temp = self.new_temp();
        let span = self.span(node);
        let pre = builder.current;
        let true_block = builder.new_block();
        let false_block = builder.new_block();
        let merge = builder.new_block();
        builder.add_edge(pre, true_block, Edge::True);
        builder.add_edge(pre, false_block, Edge::False);

        builder.switch_to(true_block);
        let true_value = self.lower_expr(consequence, builder);
        builder.add_op(Op::Assign {
            target: result_temp.clone(),
            value: true_value,
            span: span.clone(),
        });
        if !builder.terminated {
            let fallthrough = builder.current;
            builder.add_edge(fallthrough, merge, Edge::Next);
        }

        builder.switch_to(false_block);
        let false_value = self.lower_expr(alternative, builder);
        builder.add_op(Op::Assign {
            target: result_temp.clone(),
            value: false_value,
            span,
        });
        if !builder.terminated {
            let fallthrough = builder.current;
            builder.add_edge(fallthrough, merge, Edge::Next);
        }
        builder.switch_to(merge);
        Value::Variable(result_temp)
    }

    /// Comprehensions as a loop header/body: iterables bind their targets
    /// in the header, conditions and the body expression lower in the body
    /// block (so calls/sanitizers inside are real ops), and the result
    /// temp takes the body value after the loop.
    fn lower_comprehension(&mut self, node: Node<'_>, builder: &mut Builder<'_>) -> Value {
        let Some(body) = node.child_by_field_name("body") else {
            return self.unknown_value(node, builder);
        };
        let clauses = named_children(node);
        let first_for = clauses.iter().find(|child| child.kind() == "for_in_clause");
        let Some(first_for) = first_for.copied() else {
            return self.unknown_value(node, builder);
        };
        let Some(iterable_node) = first_for.child_by_field_name("right") else {
            return self.unknown_value(node, builder);
        };
        let iterable = self.lower_expr(iterable_node, builder);

        let pre = builder.current;
        let header = builder.new_block();
        let body_block = builder.new_block();
        let exit = builder.new_block();
        builder.add_edge(pre, header, Edge::Next);
        builder.switch_to(header);
        if let Some(left) = first_for.child_by_field_name("left") {
            self.assign_target(left, iterable, TargetMode::Load, builder);
        }
        builder.add_edge(header, body_block, Edge::LoopBody);
        builder.add_edge(header, exit, Edge::LoopExit);

        builder.switch_to(body_block);
        for clause in &clauses {
            if clause.id() == first_for.id() {
                continue;
            }
            match clause.kind() {
                "for_in_clause" => {
                    if let Some(right) = clause.child_by_field_name("right") {
                        let value = self.lower_expr(right, builder);
                        if let Some(left) = clause.child_by_field_name("left") {
                            self.assign_target(left, value, TargetMode::Load, builder);
                        }
                    }
                }
                "if_clause" => {
                    if let Some(cond) = clause.named_child(0) {
                        let _ = self.lower_expr(cond, builder);
                    }
                }
                _ => {}
            }
        }
        let body_value = if body.kind() == "pair" {
            if let Some(key) = body.child_by_field_name("key") {
                let _ = self.lower_expr(key, builder);
            }
            body.child_by_field_name("value")
                .map(|value| self.lower_expr(value, builder))
                .unwrap_or_else(|| Value::Constant(String::new()))
        } else {
            self.lower_expr(body, builder)
        };
        let elem_temp = self.new_temp();
        let span = self.span(node);
        builder.add_op(Op::Assign {
            target: elem_temp.clone(),
            value: body_value,
            span: span.clone(),
        });
        if !builder.terminated {
            let fallthrough = builder.current;
            builder.add_edge(fallthrough, header, Edge::LoopBack);
        }
        builder.switch_to(exit);
        let result_temp = self.new_temp();
        builder.add_op(Op::Assign {
            target: result_temp.clone(),
            value: Value::Variable(elem_temp),
            span,
        });
        Value::Variable(result_temp)
    }

    /// Lower every interpolation inside an f-string format specifier,
    /// e.g. the `{w}` in `f"{x:{w}}"`.
    fn collect_format_spec_parts(
        &mut self,
        node: Node<'_>,
        builder: &mut Builder<'_>,
        parts: &mut Vec<Value>,
        depth: usize,
    ) {
        if depth > MAX_DEPTH {
            self.warn_depth(node, "format-spec");
            self.add_unknown(node, builder);
            return;
        }
        if (node.kind() == "interpolation" || node.kind() == "format_expression")
            && let Some(expr) = node
                .child_by_field_name("expression")
                .or_else(|| node.named_child(0))
        {
            parts.push(self.lower_expr(expr, builder));
            return;
        }
        for child in named_children(node) {
            self.collect_format_spec_parts(child, builder, parts, depth + 1);
        }
    }

    fn lower_string(&mut self, node: Node<'_>, builder: &mut Builder<'_>) -> Value {
        let mut parts: Vec<Value> = Vec::new();
        let mut interpolated = false;
        for child in named_children(node) {
            match child.kind() {
                "string_content" => {
                    let text = self.text(child);
                    if !text.is_empty() {
                        parts.push(Value::Constant(text));
                    }
                }
                "interpolation" => {
                    interpolated = true;
                    let expr = child
                        .child_by_field_name("expression")
                        .or_else(|| child.named_child(0));
                    if let Some(expr) = expr {
                        parts.push(self.lower_expr(expr, builder));
                    }
                    // `{x:{w}}`: the width in the format specifier is part
                    // of the value too.
                    if let Some(spec) = child.child_by_field_name("format_specifier") {
                        self.collect_format_spec_parts(spec, builder, &mut parts, 0);
                    }
                }
                _ => {}
            }
        }
        if interpolated {
            Value::Concat {
                operator: "f-string".to_string(),
                parts,
            }
        } else {
            Value::Constant(self.text(node))
        }
    }

    fn lower_call(&mut self, node: Node<'_>, builder: &mut Builder<'_>) -> Value {
        let Some(func) = node.child_by_field_name("function") else {
            return self.unknown_value(node, builder);
        };
        let args_node = node.child_by_field_name("arguments");

        // `"...".format(a)`: concatenation of template and arguments.
        if func.kind() == "attribute"
            && func
                .child_by_field_name("attribute")
                .map(|attr| self.text(attr))
                == Some("format".to_string())
            && let Some(object) = func.child_by_field_name("object")
        {
            let receiver = self.lower_expr(object, builder);
            let (pos, kwargs) = self.lower_arguments(args_node, builder);
            let mut parts = vec![receiver];
            parts.extend(pos);
            parts.extend(kwargs.into_iter().map(|kw| kw.value));
            return Value::Concat {
                operator: ".format".to_string(),
                parts,
            };
        }

        let (callee, receiver) = match func.kind() {
            "identifier" => (self.resolve(&self.text(func)), None),
            "attribute" => {
                let attr_name = func
                    .child_by_field_name("attribute")
                    .map(|attr| self.text(attr))
                    .unwrap_or_default();
                if let Some(dotted) = self.dotted_chain(func) {
                    let receiver = func
                        .child_by_field_name("object")
                        .map(|object| self.lower_expr(object, builder));
                    (dotted, receiver.map(Box::new))
                } else if let Some(object) = func.child_by_field_name("object") {
                    // Computed receiver, e.g. `("x" + q).upper()` or
                    // `get_cursor().execute(q)`: mark the callee as
                    // computed so bare-name patterns (sanitizers like
                    // `builtins.int`) cannot overmatch it, while
                    // `*.execute`-style patterns still can.
                    let receiver = self.lower_expr(object, builder);
                    (format!("<computed>.{attr_name}"), Some(Box::new(receiver)))
                } else {
                    (attr_name, None)
                }
            }
            _ => {
                let lowered = self.lower_expr(func, builder);
                (render_value(&lowered), None)
            }
        };

        let (args, kwargs) = self.lower_arguments(args_node, builder);
        let result = self.new_temp();
        let span = self.span(node);
        builder.add_op(Op::Call {
            callee,
            receiver,
            args,
            kwargs,
            result: Some(result.clone()),
            span,
        });
        Value::Variable(result)
    }

    fn lower_arguments(
        &mut self,
        args_node: Option<Node<'_>>,
        builder: &mut Builder<'_>,
    ) -> (Vec<Value>, Vec<KeywordArg>) {
        let mut args = Vec::new();
        let mut kwargs = Vec::new();
        let Some(args_node) = args_node else {
            return (args, kwargs);
        };
        for child in named_children(args_node) {
            if child.kind() == "keyword_argument" {
                let name = child
                    .child_by_field_name("name")
                    .map(|name| self.text(name));
                let value = child
                    .child_by_field_name("value")
                    .map(|value| self.lower_expr(value, builder));
                match (name, value) {
                    (Some(name), Some(value)) => kwargs.push(KeywordArg { name, value }),
                    _ => self.add_unknown(child, builder),
                }
            } else {
                args.push(self.lower_expr(child, builder));
            }
        }
        (args, kwargs)
    }

    /// Lower the module body as a pseudo-function named `<module>`.
    fn lower_module_body(&mut self, root: Node<'_>) -> FunctionCfg {
        let span = self.span(root);
        let mut builder = Builder::new();
        for stmt in named_children(root) {
            builder.fresh_if_terminated();
            self.lower_statement(stmt, &mut builder);
        }
        // Collection-time depth caps (function/import collection) had no
        // builder of their own; their Unknown ops land here.
        for (span, kind) in std::mem::take(&mut self.pending_unknowns) {
            builder.add_op(Op::Unknown {
                node_kind: format!("{kind} (depth cap)"),
                reads: Vec::new(),
                writes: Vec::new(),
                span,
            });
        }
        FunctionCfg {
            name: "<module>".to_string(),
            params: Vec::new(),
            span,
            graph: builder.graph,
            entry: builder.entry,
        }
    }

    fn lower_function(&mut self, node: Node<'_>) -> FunctionCfg {
        let name = node
            .child_by_field_name("name")
            .map(|name| self.text(name))
            .unwrap_or_else(|| "<unnamed>".to_string());
        let params = node
            .child_by_field_name("parameters")
            .map(|params| self.collect_params(params))
            .unwrap_or_default();
        let span = self.span(node);

        // Parameters shadow import aliases of the same name for the body
        // of this function only (`def f(r): ... r.args` is the parameter).
        let saved_aliases = self.aliases.clone();
        for param in &params {
            self.aliases.remove(param);
        }

        let mut builder = Builder::new();
        match node.child_by_field_name("body") {
            Some(body) => self.lower_statements(body, &mut builder),
            None => {
                // e.g. an incomplete def in a partially parsed file.
                builder.add_op(Op::Unknown {
                    node_kind: node.kind().to_string(),
                    reads: self.collect_reads(node),
                    writes: vec![name.clone()],
                    span: span.clone(),
                });
            }
        }

        self.aliases = saved_aliases;

        FunctionCfg {
            name,
            params,
            span,
            graph: builder.graph,
            entry: builder.entry,
        }
    }

    fn collect_params(&self, params: Node<'_>) -> Vec<String> {
        let mut names = Vec::new();
        for child in named_children(params) {
            match child.kind() {
                "identifier" => names.push(self.text(child)),
                "default_parameter" | "typed_parameter" | "typed_default_parameter" => {
                    if let Some(name) = child.child_by_field_name("name") {
                        names.push(self.text(name));
                    } else if let Some(splat) = named_children(child).into_iter().find(|inner| {
                        inner.kind() == "list_splat_pattern"
                            || inner.kind() == "dictionary_splat_pattern"
                    }) {
                        // `*args: int` / `**kw: str`: the splat pattern is
                        // an unnamed child of the typed parameter.
                        if let Some(inner) = splat.named_child(0) {
                            names.push(self.text(inner));
                        }
                    }
                }
                "list_splat_pattern" | "dictionary_splat_pattern" => {
                    if let Some(inner) = child.named_child(0) {
                        names.push(self.text(inner));
                    }
                }
                "pattern_list" | "tuple" | "list" => {
                    for inner in named_children(child) {
                        if inner.kind() == "identifier" {
                            names.push(self.text(inner));
                        }
                    }
                }
                _ => {}
            }
        }
        names
    }
}

fn collect_functions(
    node: Node<'_>,
    lowerer: &mut Lowerer<'_>,
    out: &mut Vec<FunctionCfg>,
    depth: usize,
) {
    if depth > MAX_DEPTH {
        lowerer.warn_depth(node, "function-collection");
        let span = lowerer.span(node);
        lowerer
            .pending_unknowns
            .push((span, node.kind().to_string()));
        return;
    }
    if node.kind() == "function_definition" {
        out.push(lowerer.lower_function(node));
    }
    for child in named_children(node) {
        collect_functions(child, lowerer, out, depth + 1);
    }
}

fn named_children(node: Node<'_>) -> Vec<Node<'_>> {
    (0..node.named_child_count())
        .filter_map(|index| u32::try_from(index).ok())
        .filter_map(|index| node.named_child(index))
        .collect()
}

/// Names bound by `as` patterns inside a match case pattern.
fn pattern_binding_names(case: Node<'_>, source: &str) -> Vec<String> {
    let mut names = Vec::new();
    let mut stack: Vec<(Node<'_>, usize)> = vec![(case, 0)];
    while let Some((node, depth)) = stack.pop() {
        if depth > MAX_DEPTH {
            break;
        }
        if node.kind() == "as_pattern" {
            // Match patterns bind via a trailing identifier child; other
            // as_patterns use an `alias:` field holding a target node.
            let target = node
                .child_by_field_name("alias")
                .map(|alias| alias.named_child(0).unwrap_or(alias))
                .or_else(|| {
                    named_children(node)
                        .last()
                        .filter(|child| child.kind() == "identifier")
                        .copied()
                });
            let Some(target) = target else {
                continue;
            };
            let name = target
                .utf8_text(source.as_bytes())
                .unwrap_or_default()
                .to_string();
            if !name.is_empty() && !names.contains(&name) {
                names.push(name);
            }
        }
        for child in named_children(node).into_iter().rev() {
            stack.push((child, depth + 1));
        }
    }
    names
}

fn block_child(node: Node<'_>) -> Option<Node<'_>> {
    named_children(node)
        .into_iter()
        .find(|child| child.kind() == "block")
}

fn named_child_of_kind<'a>(node: Node<'a>, kind: &str) -> Option<Node<'a>> {
    named_children(node)
        .into_iter()
        .find(|child| child.kind() == kind)
}

fn children_by_field<'a>(node: Node<'a>, field: &str) -> Vec<Node<'a>> {
    let mut out = Vec::new();
    for index in 0..node.child_count() {
        if node.field_name_for_child(index) == Some(field)
            && let Some(child) = node.child(index)
        {
            out.push(child);
        }
    }
    out
}

const OPERATOR_TOKENS: &[&str] = &[
    "+=", "-=", "*=", "/=", "//=", "%=", "**=", "&=", "|=", "^=", "<<=", ">>=", "@=", "==", "!=",
    "<=", ">=", "//", "**", "<<", ">>", "+", "-", "*", "/", "%", "<", ">", "&", "|", "^", "~", "@",
    "and", "or", "not", "is",
];

fn operator_text(node: Node<'_>, source: &str) -> String {
    let mut texts: Vec<String> = Vec::new();
    for index in 0..node.child_count() {
        if let Some(child) = node.child(index) {
            texts.push(
                child
                    .utf8_text(source.as_bytes())
                    .unwrap_or_default()
                    .to_string(),
            );
        }
    }
    // Multi-word operators are separate anonymous tokens.
    for pair in texts.windows(2) {
        let joined = format!("{} {}", pair[0], pair[1]);
        if joined == "not in" || joined == "is not" {
            return joined;
        }
    }
    for text in &texts {
        if OPERATOR_TOKENS.contains(&text.as_str()) {
            return text.clone();
        }
    }
    String::new()
}

fn collect_imports(node: Node<'_>, lowerer: &mut Lowerer<'_>, depth: usize) {
    if depth > MAX_DEPTH {
        lowerer.warn_depth(node, "import-collection");
        let span = lowerer.span(node);
        lowerer
            .pending_unknowns
            .push((span, node.kind().to_string()));
        return;
    }
    if node.kind() == "import_statement" || node.kind() == "import_from_statement" {
        let bindings = import_bindings(node, lowerer.source);
        for (bound, resolved) in bindings {
            lowerer.aliases.insert(bound, resolved);
        }
    }
    for child in named_children(node) {
        collect_imports(child, lowerer, depth + 1);
    }
}

/// (bound local name, resolved dotted name) for one import statement.
fn import_bindings(node: Node<'_>, source: &str) -> Vec<(String, String)> {
    let text_of = |n: Node<'_>| {
        n.utf8_text(source.as_bytes())
            .unwrap_or_default()
            .to_string()
    };
    let mut out = Vec::new();
    if node.kind() == "import_from_statement" {
        let module = node
            .child_by_field_name("module_name")
            .map(&text_of)
            .unwrap_or_default();
        let module = module.trim_start_matches('.').to_string();
        // Only `name`-field children are imported; the module_name child
        // is not a binding (and `import *` yields no bindings at all).
        for child in children_by_field(node, "name") {
            if child.kind() == "aliased_import" {
                let imported = child
                    .child_by_field_name("name")
                    .map(&text_of)
                    .unwrap_or_default();
                let bound = child
                    .child_by_field_name("alias")
                    .map(&text_of)
                    .unwrap_or_else(|| {
                        imported.rsplit('.').next().unwrap_or(&imported).to_string()
                    });
                let resolved = if module.is_empty() {
                    imported
                } else {
                    format!("{module}.{imported}")
                };
                out.push((bound, resolved));
            } else if child.kind() == "dotted_name" {
                let imported = text_of(child);
                let bound = imported.rsplit('.').next().unwrap_or(&imported).to_string();
                let resolved = if module.is_empty() {
                    imported.clone()
                } else {
                    format!("{module}.{imported}")
                };
                out.push((bound, resolved));
            }
        }
    } else {
        for child in named_children(node) {
            if child.kind() == "aliased_import" {
                let imported = child
                    .child_by_field_name("name")
                    .map(&text_of)
                    .unwrap_or_default();
                let bound = child
                    .child_by_field_name("alias")
                    .map(&text_of)
                    .unwrap_or_else(|| imported.split('.').next().unwrap_or(&imported).to_string());
                out.push((bound, imported));
            } else if child.kind() == "dotted_name" {
                let imported = text_of(child);
                // `import os.path` binds only `os` (to itself); resolving
                // `os.path.*` then appends the remaining components.
                let bound = imported.split('.').next().unwrap_or(&imported).to_string();
                out.push((bound.clone(), bound));
            }
        }
    }
    out
}

fn render_value(value: &Value) -> String {
    match value {
        Value::Variable(name) => name.clone(),
        Value::Constant(text) => text.clone(),
        Value::Attribute { base, name } => format!("{}.{}", render_value(base), name),
        Value::Subscript { base, index } => {
            format!("{}[{}]", render_value(base), render_value(index))
        }
        _ => format!("{value:?}"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::parser::parse_source;
    use petgraph::visit::{EdgeRef, IntoNodeReferences};

    fn lower(src: &str) -> LoweredModule {
        let parsed = parse_source("test.py".into(), src.to_string()).expect("parse test source");
        lower_module(&parsed)
    }

    fn function<'m>(module: &'m LoweredModule, name: &str) -> &'m FunctionCfg {
        module
            .functions()
            .iter()
            .find(|func| func.name() == name)
            .unwrap_or_else(|| panic!("function {name} not lowered"))
    }

    fn ops(func: &FunctionCfg) -> Vec<&Op> {
        func.all_ops()
    }

    fn has_edge(func: &FunctionCfg, edge: Edge) -> bool {
        func.graph().edge_weights().any(|weight| *weight == edge)
    }

    fn has_triple(func: &FunctionCfg, from: NodeIndex, to: NodeIndex, edge: Edge) -> bool {
        func.graph()
            .edge_references()
            .any(|e| e.source() == from && e.target() == to && *e.weight() == edge)
    }

    fn reachable_from(
        func: &FunctionCfg,
        start: NodeIndex,
    ) -> std::collections::HashSet<NodeIndex> {
        let mut seen = std::collections::HashSet::new();
        let mut stack = vec![start];
        while let Some(node) = stack.pop() {
            if seen.insert(node) {
                for edge in func.graph().edge_references() {
                    if edge.source() == node {
                        stack.push(edge.target());
                    }
                }
            }
        }
        seen
    }

    fn value_contains_variable(value: &Value, name: &str) -> bool {
        match value {
            Value::Variable(var) => var == name,
            Value::Concat { parts, .. } => parts.iter().any(|p| value_contains_variable(p, name)),
            Value::Collection(items) => items.iter().any(|p| value_contains_variable(p, name)),
            Value::Dictionary(pairs) => pairs
                .iter()
                .any(|(k, v)| value_contains_variable(k, name) || value_contains_variable(v, name)),
            Value::Subscript { base, index } => {
                value_contains_variable(base, name) || value_contains_variable(index, name)
            }
            Value::Attribute { base, .. } => value_contains_variable(base, name),
            Value::Binary { left, right, .. } => {
                value_contains_variable(left, name) || value_contains_variable(right, name)
            }
            Value::Unary { operand, .. } => value_contains_variable(operand, name),
            Value::Slice { start, stop, step } => [start, stop, step]
                .into_iter()
                .flatten()
                .any(|part| value_contains_variable(part, name)),
            Value::Constant(_) => false,
        }
    }

    fn block_with_assign(func: &FunctionCfg, target: &str, constant: &str) -> NodeIndex {
        func.graph()
            .node_references()
            .find(|(_, block)| {
                block.ops.iter().any(|op| {
                    matches!(op, Op::Assign { target: name, value: Value::Constant(text), .. }
                        if name == target && text == constant)
                })
            })
            .map(|(index, _)| index)
            .unwrap_or_else(|| panic!("no block assigning {target} = {constant}"))
    }

    fn block_with_call(func: &FunctionCfg, callee: &str) -> NodeIndex {
        func.graph()
            .node_references()
            .find(|(_, block)| {
                block
                    .ops
                    .iter()
                    .any(|op| matches!(op, Op::Call { callee: name, .. } if name == callee))
            })
            .map(|(index, _)| index)
            .unwrap_or_else(|| panic!("no block calling {callee}"))
    }

    fn assign_value<'m>(func: &'m FunctionCfg, target: &str) -> &'m Value {
        ops(func)
            .into_iter()
            .find_map(|op| match op {
                Op::Assign {
                    target: name,
                    value,
                    ..
                } if name == target => Some(value),
                _ => None,
            })
            .unwrap_or_else(|| panic!("no assign to {target}"))
    }

    #[test]
    fn if_else_creates_true_false_branches() {
        let module = lower(
            "def classify(x):\n    if x:\n        y = 1\n    else:\n        y = 2\n    return y\n",
        );
        let func = function(&module, "classify");
        assert!(has_edge(func, Edge::True), "missing true edge");
        assert!(has_edge(func, Edge::False), "missing false edge");
        // Endpoints: entry branches to the y=1 block on True and to the
        // y=2 block on False (not swapped, not the merge block).
        let entry = func.entry();
        assert!(has_triple(
            func,
            entry,
            block_with_assign(func, "y", "1"),
            Edge::True
        ));
        assert!(has_triple(
            func,
            entry,
            block_with_assign(func, "y", "2"),
            Edge::False
        ));
        // Both branch assignments survive lowering.
        let constants: Vec<&str> = ops(func)
            .iter()
            .filter_map(|op| match op {
                Op::Assign {
                    target,
                    value: Value::Constant(text),
                    ..
                } if target == "y" => Some(text.as_str()),
                _ => None,
            })
            .collect();
        assert_eq!(constants, vec!["1", "2"]);
    }

    #[test]
    fn elif_chain_keeps_all_branches() {
        let module = lower(
            "def f(x):\n    if x == 1:\n        y = 1\n    elif x == 2:\n        y = 2\n    else:\n        y = 3\n    return y\n",
        );
        let func = function(&module, "f");
        let assigned: Vec<&str> = ops(func)
            .iter()
            .filter_map(|op| match op {
                Op::Assign {
                    target,
                    value: Value::Constant(text),
                    ..
                } if target == "y" => Some(text.as_str()),
                _ => None,
            })
            .collect();
        assert_eq!(assigned, vec!["1", "2", "3"]);
    }

    #[test]
    fn for_and_while_loops_have_back_edges() {
        let module = lower(
            "def total(items):\n    s = 0\n    for it in items:\n        s += it\n    while s:\n        s = dec(s)\n    return s\n",
        );
        let func = function(&module, "total");
        assert!(
            has_edge(func, Edge::LoopBack),
            "loops must have a back edge to their header"
        );
        assert!(has_edge(func, Edge::LoopBody));
        assert!(has_edge(func, Edge::LoopExit));
        // for-target is bound with a Load in the header.
        assert!(ops(func).iter().any(|op| matches!(
            op,
            Op::Load {
                target,
                source: Value::Variable(name),
                ..
            } if target == "it" && name == "items"
        )));
    }

    #[test]
    fn try_body_blocks_jump_to_except_handler() {
        let module = lower(
            "def f(p):\n    try:\n        risky(p)\n    except ValueError as e:\n        handle(e)\n    return done\n",
        );
        let func = function(&module, "f");
        assert!(has_edge(func, Edge::Except), "body must reach handler");
        assert!(ops(func).iter().any(|op| matches!(
            op,
            Op::Call { callee, .. } if callee == "handle"
        )));
        // The `as e` alias is bound.
        assert!(ops(func).iter().any(|op| matches!(
            op,
            Op::Load { target, .. } if target == "e"
        )));
    }

    #[test]
    fn with_statement_binds_target_and_enters_body() {
        let module = lower(
            "def load(p):\n    with open(p) as fh:\n        data = fh.read()\n    return data\n",
        );
        let func = function(&module, "load");
        assert!(has_edge(func, Edge::WithBody));
        assert!(ops(func).iter().any(|op| matches!(
            op,
            Op::Call {
                callee,
                args,
                ..
            } if callee == "open"
                && args == &[Value::Variable("p".to_string())]
        )));
        assert!(ops(func).iter().any(|op| matches!(
            op,
            Op::Load { target, .. } if target == "fh"
        )));
        assert!(ops(func).iter().any(|op| matches!(
            op,
            Op::Call { callee, .. } if callee == "fh.read"
        )));
    }

    #[test]
    fn f_string_becomes_concat_value() {
        let module = lower("def f(a, b):\n    s = f\"val-{a}-{b + 1}\"\n    return s\n");
        let func = function(&module, "f");
        match assign_value(func, "s") {
            Value::Concat { operator, parts } => {
                assert_eq!(operator, "f-string");
                assert!(
                    parts.contains(&Value::Variable("a".to_string())),
                    "parts: {parts:?}"
                );
                assert!(
                    parts
                        .iter()
                        .any(|part| matches!(part, Value::Concat { .. })),
                    "b + 1 interpolation should be a concat part: {parts:?}"
                );
            }
            other => panic!("expected f-string concat, got {other:?}"),
        }
    }

    #[test]
    fn nested_calls_flatten_into_temporaries() {
        let module = lower("def f(x):\n    z = outer(inner(x))\n    return z\n");
        let func = function(&module, "f");
        let flat: Vec<&Op> = ops(func);
        let inner_pos = flat.iter().position(
            |op| matches!(op, Op::Call { callee, result: Some(_), .. } if callee == "inner"),
        );
        let outer_pos = flat
            .iter()
            .position(|op| matches!(op, Op::Call { callee, .. } if callee == "outer"));
        let (inner_pos, outer_pos) = (
            inner_pos.expect("inner call"),
            outer_pos.expect("outer call"),
        );
        assert!(inner_pos < outer_pos, "inner call must be lowered first");
        let (temp, outer_args) = {
            let inner_op = flat[inner_pos];
            let temp = match inner_op {
                Op::Call { result, .. } => result.clone().expect("inner result temp"),
                _ => unreachable!(),
            };
            let outer_args = match flat[outer_pos] {
                Op::Call { args, .. } => args.clone(),
                _ => unreachable!(),
            };
            (temp, outer_args)
        };
        assert_eq!(outer_args, vec![Value::Variable(temp)]);
    }

    #[test]
    fn function_in_partially_parsed_file_is_lowered() {
        let src = "def broken(:\n\ndef good(x):\n    return x + 1\n";
        let parsed = parse_source("mixed.py".into(), src.to_string()).expect("file is kept");
        assert!(parsed.is_partially_parsed());
        let module = lower_module(&parsed);
        let good = function(&module, "good");
        assert!(ops(good).iter().any(|op| matches!(op, Op::Return { .. })));
    }

    #[test]
    fn subscript_concat_and_format_values() {
        let module = lower(
            "def f(request, a):\n    v = request.args[\"id\"]\n    cat = \"x\" + a\n    fmt = \"y=%s\" % a\n    s = \"{}\".format(a)\n    return v\n",
        );
        let func = function(&module, "f");
        assert_eq!(
            assign_value(func, "v"),
            &Value::Subscript {
                base: Box::new(Value::Variable("request.args".to_string())),
                index: Box::new(Value::Constant("\"id\"".to_string())),
            }
        );
        for target in ["cat", "fmt", "s"] {
            assert!(
                matches!(assign_value(func, target), Value::Concat { .. }),
                "{target} should be a concat value"
            );
        }
    }

    #[test]
    fn calls_keep_positional_and_keyword_args_and_receiver() {
        let module = lower("def f(cursor, q):\n    cursor.execute(q, timeout=1)\n    return q\n");
        let func = function(&module, "f");
        let call = ops(func)
            .iter()
            .find_map(|op| match op {
                Op::Call {
                    callee,
                    receiver,
                    args,
                    kwargs,
                    ..
                } if callee == "cursor.execute" => {
                    Some((receiver.clone(), args.clone(), kwargs.clone()))
                }
                _ => None,
            })
            .expect("cursor.execute call");
        let (receiver, args, kwargs) = call;
        assert_eq!(
            receiver,
            Some(Box::new(Value::Variable("cursor".to_string())))
        );
        assert_eq!(args, vec![Value::Variable("q".to_string())]);
        assert_eq!(
            kwargs,
            vec![KeywordArg {
                name: "timeout".to_string(),
                value: Value::Constant("1".to_string()),
            }]
        );
    }

    #[test]
    fn import_aliases_resolve_in_values() {
        let module =
            lower("from flask import request as r\n\ndef f():\n    return r.args[\"id\"]\n");
        let func = function(&module, "f");
        let returned = ops(func).iter().find_map(|op| match op {
            Op::Return {
                value: Some(value), ..
            } => Some(value.clone()),
            _ => None,
        });
        assert_eq!(
            returned,
            Some(Value::Subscript {
                base: Box::new(Value::Variable("flask.request.args".to_string())),
                index: Box::new(Value::Constant("\"id\"".to_string())),
            })
        );
    }

    #[test]
    fn collections_and_unpacking_are_values() {
        let module = lower(
            "def f(a, pair):\n    xs = [1, a]\n    d = {\"k\": a}\n    first, second = pair\n    return xs\n",
        );
        let func = function(&module, "f");
        assert!(matches!(assign_value(func, "xs"), Value::Collection(items) if items.len() == 2));
        assert!(matches!(assign_value(func, "d"), Value::Dictionary(pairs) if pairs.len() == 1));
        assert!(matches!(
            assign_value(func, "first"),
            Value::Subscript { .. }
        ));
        assert!(matches!(
            assign_value(func, "second"),
            Value::Subscript { .. }
        ));
    }

    #[test]
    fn unhandled_constructs_become_counted_unknown_ops() {
        let module = lower("def f(a, b):\n    x = lambda v: v + a\n    return x\n");
        let func = function(&module, "f");
        assert!(func.unknown_count() >= 1);
        assert_eq!(module.unknown_ops(), func.unknown_count());
        assert_eq!(func.unknown_by_kind().get("lambda"), Some(&1));
        assert_eq!(module.unknown_by_kind().get("lambda"), Some(&1));
    }

    #[test]
    fn every_op_has_a_span_in_the_file() {
        let module = lower("def f(x):\n    return x\n");
        let func = function(&module, "f");
        for op in ops(func) {
            assert_eq!(op.span().path, std::path::PathBuf::from("test.py"));
            assert_eq!(op.span().start_line(), 2);
        }
    }

    #[test]
    fn loop_else_runs_on_normal_exit_but_break_bypasses_it() {
        let module = lower(
            "def f(xs):\n    for x in xs:\n        if x:\n            break\n    else:\n        sink(x)\n    return x\n",
        );
        let func = function(&module, "f");
        let sink_block = block_with_call(func, "sink");
        // Header (block holding the for-target Load) exits to the else
        // block on LoopExit; no Break edge lands in the else block.
        let header = func
            .graph()
            .node_references()
            .find(|(_, block)| {
                block
                    .ops
                    .iter()
                    .any(|op| matches!(op, Op::Load { target, .. } if target == "x"))
            })
            .map(|(index, _)| index)
            .expect("loop header");
        assert!(has_triple(func, header, sink_block, Edge::LoopExit));
        assert!(
            !func
                .graph()
                .edge_references()
                .any(|e| { e.target() == sink_block && *e.weight() == Edge::Break })
        );
    }

    #[test]
    fn finally_block_is_reachable_from_return_in_try_body() {
        let module =
            lower("def f():\n    try:\n        return 1\n    finally:\n        cleanup()\n");
        let func = function(&module, "f");
        let cleanup_block = block_with_call(func, "cleanup");
        let return_block = func
            .graph()
            .node_references()
            .find(|(_, block)| block.ops.iter().any(|op| matches!(op, Op::Return { .. })))
            .map(|(index, _)| index)
            .expect("return block");
        // The finally clone runs before the Return op: some block edges
        // Finally into cleanup, and cleanup flows Next into the return.
        assert!(
            func.graph()
                .edge_references()
                .any(|e| { e.target() == cleanup_block && *e.weight() == Edge::Finally })
        );
        assert!(has_triple(func, cleanup_block, return_block, Edge::Next));
    }

    #[test]
    fn pre_try_block_does_not_jump_to_handler() {
        let module = lower(
            "def f(p):\n    before(p)\n    try:\n        risky(p)\n    except ValueError:\n        handle()\n    return p\n",
        );
        let func = function(&module, "f");
        let handler_block = block_with_call(func, "handle");
        let before_block = block_with_call(func, "before");
        assert!(!has_triple(func, before_block, handler_block, Edge::Except));
        let risky_block = block_with_call(func, "risky");
        assert!(has_triple(func, risky_block, handler_block, Edge::Except));
    }

    #[test]
    fn augmented_concat_assignment_is_a_concat_value() {
        let module = lower("def f(t):\n    s = \"\"\n    s += t\n    return s\n");
        let func = function(&module, "f");
        let augmented = ops(func).into_iter().filter_map(|op| match op {
            Op::Assign { target, value, .. } if target == "s" => Some(value.clone()),
            _ => None,
        });
        let values: Vec<Value> = augmented.collect();
        assert!(
            values.iter().any(|value| matches!(
                value,
                Value::Concat { operator, .. } if operator == "+"
            )),
            "values: {values:?}"
        );
    }

    #[test]
    fn parenthesised_unpack_targets_are_bound() {
        let module = lower(
            "def f(pair, xs):\n    (a, b) = pair\n    [c, d] = pair\n    for (k, v) in xs:\n        use(k)\n    return a\n",
        );
        let func = function(&module, "f");
        for target in ["a", "b", "c", "d"] {
            assert!(
                ops(func).iter().any(|op| matches!(
                    op,
                    Op::Assign { target: name, .. } if name == target
                )),
                "{target} was not bound by unpacking"
            );
        }
        for target in ["k", "v"] {
            assert!(
                ops(func).iter().any(|op| matches!(
                    op,
                    Op::Load { target: name, .. } if name == target
                )),
                "{target} was not bound by the for target"
            );
        }
    }

    #[test]
    fn bare_tuples_and_splat_operands_are_preserved() {
        let module = lower(
            "def f(args, kw, q):\n    g(*args, **kw)\n    xs = [*args]\n    d = {**kw}\n    return 1, q\n",
        );
        let func = function(&module, "f");
        assert!(ops(func).iter().any(|op| matches!(
            op,
            Op::Call { callee, args, .. } if callee == "g"
                && args.contains(&Value::Variable("args".to_string()))
                && args.contains(&Value::Variable("kw".to_string()))
        )));
        assert!(matches!(
            assign_value(func, "xs"),
            Value::Collection(items) if items == &[Value::Variable("args".to_string())]
        ));
        assert!(matches!(
            assign_value(func, "d"),
            Value::Dictionary(pairs) if pairs.len() == 1
                && pairs[0].0 == Value::Variable("kw".to_string())
        ));
        assert!(ops(func).iter().any(|op| matches!(
            op,
            Op::Return {
                value: Some(Value::Collection(items)),
                ..
            } if items.len() == 2
        )));
    }

    #[test]
    fn multi_index_subscript_keeps_every_index() {
        let module = lower("def f(grid, row, col):\n    v = grid[row, col]\n    return v\n");
        let func = function(&module, "f");
        assert_eq!(
            assign_value(func, "v"),
            &Value::Subscript {
                base: Box::new(Value::Variable("grid".to_string())),
                index: Box::new(Value::Collection(vec![
                    Value::Variable("row".to_string()),
                    Value::Variable("col".to_string()),
                ])),
            }
        );
    }

    #[test]
    fn dotted_import_binds_its_root_only() {
        let module = lower("import os.path\n\ndef f(p):\n    return os.path.join(p)\n");
        assert_eq!(module.imports().get("os").map(String::as_str), Some("os"));
        let func = function(&module, "f");
        let temp = match ops(func).iter().find(|op| matches!(op, Op::Return { .. })) {
            Some(Op::Return { value, .. }) => value.clone(),
            _ => None,
        };
        assert!(matches!(temp, Some(Value::Variable(_))));
        assert!(ops(func).iter().any(|op| matches!(
            op,
            Op::Call { callee, .. } if callee == "os.path.join"
        )));
    }

    #[test]
    fn parameter_shadows_import_alias() {
        let module =
            lower("from flask import request as r\n\ndef f(r):\n    return r.args[\"id\"]\n");
        let func = function(&module, "f");
        let returned = ops(func).iter().find_map(|op| match op {
            Op::Return {
                value: Some(value), ..
            } => Some(value.clone()),
            _ => None,
        });
        assert_eq!(
            returned,
            Some(Value::Subscript {
                base: Box::new(Value::Variable("r.args".to_string())),
                index: Box::new(Value::Constant("\"id\"".to_string())),
            })
        );
    }

    #[test]
    fn wildcard_import_and_computed_receiver_are_not_dropped() {
        let module = lower("def f(q):\n    from mod import *\n    return (\"x\" + q).upper()\n");
        let func = function(&module, "f");
        assert!(func.unknown_count() >= 1, "wildcard import must be counted");
        assert!(ops(func).iter().any(|op| matches!(
            op,
            Op::Call {
                callee,
                receiver: Some(receiver),
                ..
            } if callee == "<computed>.upper" && matches!(**receiver, Value::Concat { .. })
        )));
    }

    #[test]
    fn except_type_call_is_lowered() {
        let module = lower(
            "def f(q):\n    try:\n        risky()\n    except build_error(q):\n        handle()\n    return q\n",
        );
        let func = function(&module, "f");
        assert!(ops(func).iter().any(|op| matches!(
            op,
            Op::Call { callee, .. } if callee == "build_error"
        )));
    }

    #[test]
    fn f_string_format_spec_width_is_a_part() {
        let module = lower("def f(x, w):\n    s = f\"{x:{w}}\"\n    return s\n");
        let func = function(&module, "f");
        match assign_value(func, "s") {
            Value::Concat { parts, .. } => assert!(
                parts.contains(&Value::Variable("w".to_string())),
                "parts: {parts:?}"
            ),
            other => panic!("expected concat, got {other:?}"),
        }
    }

    #[test]
    fn annotated_splat_params_are_collected() {
        let module = lower("def f(*args: int, **kw: str):\n    return args\n");
        let func = function(&module, "f");
        assert_eq!(func.params(), &["args".to_string(), "kw".to_string()]);
    }

    #[test]
    fn deeply_nested_expression_hits_depth_cap_not_stack_overflow() {
        let nested = format!(
            "def f(x):\n    return {}x{}\n",
            "(".repeat(400),
            ")".repeat(400)
        );
        let module = lower(&nested);
        let func = function(&module, "f");
        assert!(func.name() == "f");
        assert!(!module.depth_warnings().is_empty());
    }

    #[test]
    fn module_level_code_is_lowered_in_module_cfg() {
        let module = lower("execute(q)\n\ndef f():\n    return 1\n");
        let module_ops = module.module_cfg().all_ops();
        assert!(module_ops.iter().any(|op| matches!(
            op,
            Op::Call { callee, .. } if callee == "execute"
        )));
    }

    #[test]
    fn unknown_value_records_writes_inside_it() {
        let module = lower("def f(q, c):\n    x = lambda: (y := q)\n    return x\n");
        let func = function(&module, "f");
        assert!(ops(func).iter().any(|op| matches!(
            op,
            Op::Unknown { writes, .. } if writes.iter().any(|w| w == "y")
        )));
    }

    #[test]
    fn conditional_expression_branches_lower_calls() {
        let module = lower("def f(q):\n    x = cursor.execute(q) if q else None\n    return x\n");
        let func = function(&module, "f");
        assert!(ops(func).iter().any(|op| matches!(
            op,
            Op::Call { callee, .. } if callee == "cursor.execute"
        )));
        assert!(has_edge(func, Edge::True));
        assert!(has_edge(func, Edge::False));
    }

    #[test]
    fn comprehension_body_calls_lower() {
        let module = lower(
            "def f(q, items):\n    vals = [int(v) for v in items]\n    hits = [cursor.execute(q) for _ in range(1)]\n    return vals\n",
        );
        let func = function(&module, "f");
        assert!(ops(func).iter().any(|op| matches!(
            op,
            Op::Call { callee, .. } if callee == "cursor.execute"
        )));
        assert!(ops(func).iter().any(|op| matches!(
            op,
            Op::Call { callee, .. } if callee == "int"
        )));
        assert!(has_edge(func, Edge::LoopBack));
    }

    #[test]
    fn match_case_bodies_lower() {
        let module = lower(
            "def f(q):\n    match q:\n        case int() as n if n > 0:\n            cursor.execute(q)\n        case _:\n            pass\n    return q\n",
        );
        let func = function(&module, "f");
        assert!(ops(func).iter().any(|op| matches!(
            op,
            Op::Call { callee, .. } if callee == "cursor.execute"
        )));
        assert!(ops(func).iter().any(|op| matches!(
            op,
            Op::Load { target, .. } if target == "n"
        )));
    }

    #[test]
    fn six_hundred_part_concat_keeps_last_variable() {
        let mut parts: Vec<&str> = vec!["\"a\""; 599];
        parts.push("q");
        let joined = parts.join(" + ");
        let src = format!("def f(q):\n    return {joined}\n");
        let module = lower(&src);
        let func = function(&module, "f");
        let in_value = ops(func).iter().any(|op| match op {
            Op::Return {
                value: Some(value), ..
            } => value_contains_variable(value, "q"),
            Op::Assign { value, .. } => value_contains_variable(value, "q"),
            _ => false,
        });
        let in_unknown_reads = ops(func).iter().any(|op| {
            matches!(
                op,
                Op::Unknown { reads, .. } if reads.iter().any(|r| r == "q")
            )
        });
        assert!(
            in_value || in_unknown_reads,
            "variable q vanished at the depth cap: ops={:?}",
            ops(func)
        );
        assert!(
            !module.depth_warnings().is_empty(),
            "hitting the expression depth cap must record a warning"
        );
        assert!(func.unknown_count() >= 1, "capped subtree must be Unknown");
    }

    #[test]
    fn deep_statement_nesting_warns_and_unknowns() {
        let mut src = String::from("def f(x):\n");
        for level in 0..250 {
            src.push_str(&"    ".repeat(level + 1));
            src.push_str("if x:\n");
        }
        src.push_str(&"    ".repeat(251));
        src.push_str("return x\n");
        let module = lower(&src);
        assert!(
            module
                .depth_warnings()
                .iter()
                .any(|w| w.context.contains("statement")),
            "warnings: {:?}",
            module.depth_warnings()
        );
        assert!(module.unknown_ops() >= 1);
    }

    #[test]
    fn deep_function_nesting_warns_and_unknowns_in_module_cfg() {
        let mut src = String::new();
        for level in 0..250 {
            src.push_str(&"    ".repeat(level));
            src.push_str(&format!("def f{level}():\n"));
        }
        src.push_str(&"    ".repeat(250));
        src.push_str("pass\n");
        let module = lower(&src);
        assert!(
            module
                .depth_warnings()
                .iter()
                .any(|w| w.context.contains("function-collection")),
            "warnings: {:?}",
            module.depth_warnings()
        );
        assert!(
            module
                .module_cfg()
                .all_ops()
                .iter()
                .any(|op| matches!(op, Op::Unknown { .. })),
            "collection cap must emit an Unknown op"
        );
    }

    #[test]
    fn return_in_try_finally_skips_code_after_try() {
        let module = lower(
            "def f():\n    try:\n        return 1\n    finally:\n        cleanup()\n    after()\n",
        );
        let func = function(&module, "f");
        let cleanup_block = block_with_call(func, "cleanup");
        let after_block = block_with_call(func, "after");
        let entry_reachable = reachable_from(func, func.entry());
        assert!(entry_reachable.contains(&cleanup_block), "finally must run");
        assert!(
            !entry_reachable.contains(&after_block),
            "code after a returning try/finally must not be reachable"
        );
    }

    #[test]
    fn break_in_loop_try_finally_runs_cleanup_and_skips_rest_of_body() {
        let module = lower(
            "def f(xs):\n    for x in xs:\n        try:\n            break\n        finally:\n            cleanup()\n        after_in_loop()\n    done()\n",
        );
        let func = function(&module, "f");
        let cleanup_block = block_with_call(func, "cleanup");
        let after_block = block_with_call(func, "after_in_loop");
        let done_block = block_with_call(func, "done");
        let entry_reachable = reachable_from(func, func.entry());
        assert!(
            entry_reachable.contains(&cleanup_block),
            "finally must run on break"
        );
        assert!(
            entry_reachable.contains(&done_block),
            "break must reach post-loop code"
        );
        assert!(
            !entry_reachable.contains(&after_block),
            "code after the try in the loop body must be skipped by break"
        );
    }
}
