//! Route and auth extraction for Flask and FastAPI apps (Phase 3).
//!
//! Walks decorated function definitions, recognizes Flask/FastAPI route
//! decorators, joins same-file `Blueprint(url_prefix=)` /
//! `APIRouter(prefix=)` prefixes, and classifies each route as
//! `Protected`, `Unprotected`, or `Unknown` from visible auth evidence.

pub mod rules;
pub mod taint;

use std::collections::{HashMap, HashSet};
use std::fmt;
use std::path::PathBuf;

use tree_sitter::Node;

use crate::ir::Span;
use crate::parser::ParsedFile;

/// Depth bound for tree walks in this module. Walks are iterative, so the
/// cap only bounds work: hitting it sets `truncated` on the extraction.
const MAX_DEPTH: usize = 200;

const HTTP_VERBS: &[&str] = &[
    "get", "post", "put", "patch", "delete", "head", "options", "trace",
];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AuthStatus {
    Protected,
    Unprotected,
    Unknown,
}

impl fmt::Display for AuthStatus {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            AuthStatus::Protected => write!(f, "Protected"),
            AuthStatus::Unprotected => write!(f, "Unprotected"),
            AuthStatus::Unknown => write!(f, "Unknown"),
        }
    }
}

/// Names that count as visible auth. Configurable: start from
/// [`AuthConfig::default`] and add names to either set.
#[derive(Debug, Clone)]
pub struct AuthConfig {
    /// Flask decorator names (matched against the final dotted segment),
    /// e.g. `login_required`, `jwt_required`.
    pub flask_decorator_names: HashSet<String>,
    /// FastAPI dependency callable names (final dotted segment) that count
    /// as auth, e.g. `get_current_user`. `Depends(get_db)` is not auth.
    pub fastapi_dependency_names: HashSet<String>,
}

impl Default for AuthConfig {
    fn default() -> Self {
        Self {
            flask_decorator_names: ["login_required", "jwt_required"]
                .into_iter()
                .map(str::to_string)
                .collect(),
            fastapi_dependency_names: [
                "current_user",
                "get_current_user",
                "get_current_active_user",
                "get_current_superuser",
                "get_current_admin",
                "require_auth",
                "require_admin",
                "verify_token",
                "verify_jwt",
            ]
            .into_iter()
            .map(str::to_string)
            .collect(),
        }
    }
}

/// One extracted route.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RouteInfo {
    pub method: String,
    pub path: String,
    pub handler: String,
    pub auth: AuthStatus,
    /// Handler parameters that are attacker-controlled sources: path,
    /// query and body parameters, excluding `Depends`/`Security`-injected
    /// parameters.
    pub sources: Vec<String>,
    /// Span of the handler definition.
    pub span: Span,
    /// 1-based line of the first decorator above the handler (or of the
    /// definition itself when undecorated). Used so a `# sast-ignore:`
    /// above the decorator block can suppress route-auth findings.
    pub decorator_line: usize,
}

impl RouteInfo {
    pub fn line(&self) -> usize {
        self.span.start_line()
    }
}

/// Result of route extraction for one file.
#[derive(Debug, Default)]
pub struct RouteExtraction {
    pub routes: Vec<RouteInfo>,
    /// True when a walk hit the depth cap and stopped descending.
    pub truncated: bool,
}

/// Extract routes using the default auth configuration.
pub fn extract_routes(file: &ParsedFile) -> Vec<RouteInfo> {
    extract_routes_full(file, &AuthConfig::default()).routes
}

/// Extract routes with an explicit auth configuration.
pub fn extract_routes_full(file: &ParsedFile, config: &AuthConfig) -> RouteExtraction {
    Extractor::new(file, config).run()
}

struct Extractor<'a> {
    source: &'a str,
    path: PathBuf,
    config: &'a AuthConfig,
    root: Node<'a>,
    /// Receiver variable -> route prefix from its constructor in this file.
    prefixes: HashMap<String, String>,
    /// Variables assigned from Flask()/Blueprint() in this file.
    flask_receivers: HashSet<String>,
    /// Variables assigned from FastAPI()/APIRouter() in this file.
    fastapi_receivers: HashSet<String>,
    /// Receivers whose constructor carries auth `dependencies=[...]`.
    protected_receivers: HashSet<String>,
    /// Names assigned at module level in this file (constructors included).
    /// Imported names are deliberately absent: a router imported from
    /// another file has unknown prefix/auth, hence `Unknown` status.
    assigned_names: HashSet<String>,
    /// Receivers with a qualifying `before_request` guard in this file.
    before_request_receivers: HashSet<String>,
    /// Simple same-file string constants (`PREFIX = "/api"`), used to
    /// resolve prefixes and route paths built from names/concatenations.
    string_constants: HashMap<String, String>,
    /// Same-file dependency-list variables (`AUTH = [Depends(...)]`).
    dep_lists: HashMap<String, Node<'a>>,
    /// Local names that call a dependency factory (Depends/Security,
    /// including same-file import aliases such as `Depends as D`).
    dep_factories: HashSet<String>,
    /// Constructor import aliases (`FastAPI as FA` -> `FA` maps to `FastAPI`).
    constructor_aliases: HashMap<String, String>,
    /// Same-file dependency functions that raise HTTPException 401/403:
    /// they count as auth regardless of their name. A dependency that
    /// merely returns data (e.g. `get_db`) does not.
    behavioral_auth_deps: HashSet<String>,
    truncated: bool,
}

struct Frame<'t> {
    node: Node<'t>,
    depth: usize,
    classes: Vec<String>,
}

struct DecoratorInfo<'t> {
    dotted: Option<String>,
    final_name: String,
    call: Option<Node<'t>>,
    func: Option<Node<'t>>,
}

impl<'a> Extractor<'a> {
    fn new(file: &'a ParsedFile, config: &'a AuthConfig) -> Self {
        Self {
            source: file.source(),
            path: file.path().to_path_buf(),
            config,
            root: file.root(),
            prefixes: HashMap::new(),
            flask_receivers: HashSet::new(),
            fastapi_receivers: HashSet::new(),
            protected_receivers: HashSet::new(),
            assigned_names: HashSet::new(),
            before_request_receivers: HashSet::new(),
            string_constants: HashMap::new(),
            dep_lists: HashMap::new(),
            dep_factories: ["Depends".to_string(), "Security".to_string()]
                .into_iter()
                .collect(),
            constructor_aliases: HashMap::new(),
            behavioral_auth_deps: HashSet::new(),
            truncated: false,
        }
    }

    fn run(mut self) -> RouteExtraction {
        self.collect_module_info();
        let mut routes = Vec::new();
        let mut stack = vec![Frame {
            node: self.root,
            depth: 0,
            classes: Vec::new(),
        }];
        while let Some(frame) = stack.pop() {
            if frame.depth > MAX_DEPTH {
                self.truncated = true;
                continue;
            }
            match frame.node.kind() {
                "decorated_definition" => {
                    let decorators = decorators_of(frame.node);
                    if let Some(definition) = frame.node.child_by_field_name("definition")
                        && definition.kind() == "function_definition"
                    {
                        self.process_candidate(
                            definition,
                            &decorators,
                            &frame.classes,
                            &mut routes,
                        );
                    }
                    self.push_children(&mut stack, frame, None);
                }
                "class_definition" => {
                    let mut classes = frame.classes.clone();
                    if let Some(name) = frame.node.child_by_field_name("name") {
                        classes.push(self.text(name));
                    }
                    self.push_children(&mut stack, frame, Some(classes));
                }
                _ => self.push_children(&mut stack, frame, None),
            }
        }
        RouteExtraction {
            routes,
            truncated: self.truncated,
        }
    }

    fn push_children<'t>(
        &self,
        stack: &mut Vec<Frame<'t>>,
        frame: Frame<'t>,
        classes: Option<Vec<String>>,
    ) {
        let classes = classes.unwrap_or_else(|| frame.classes.clone());
        for child in named_children(frame.node).into_iter().rev() {
            stack.push(Frame {
                node: child,
                depth: frame.depth + 1,
                classes: classes.clone(),
            });
        }
    }

    // -- module-level info ----------------------------------------------

    fn collect_module_info(&mut self) {
        // Iterative walk over the whole file (depth-capped): assignments
        // under module-level if/try blocks and inside factory functions
        // (`def create_app(): app = Flask(...)`) count as receivers here.
        // This is a name-based approximation: a same-named local in an
        // unrelated function can register a receiver name file-wide.
        let mut stack: Vec<(Node<'_>, usize)> = named_children(self.root)
            .into_iter()
            .rev()
            .map(|node| (node, 0))
            .collect();
        while let Some((node, depth)) = stack.pop() {
            if depth > MAX_DEPTH {
                self.truncated = true;
                continue;
            }
            match node.kind() {
                "import_statement" | "import_from_statement" => {
                    self.collect_import_aliases(node);
                }
                "assignment" | "annotated_assignment" => {
                    self.process_assignment(node);
                }
                "decorated_definition" => {
                    self.check_before_request_guard(node);
                }
                "function_definition" => {
                    self.check_behavioral_auth_dep(node);
                }
                _ => {}
            }
            for child in named_children(node).into_iter().rev() {
                stack.push((child, depth + 1));
            }
        }
        self.process_registration_calls();
    }

    fn collect_import_aliases(&mut self, node: Node<'_>) {
        for child in named_children(node) {
            if child.kind() != "aliased_import" {
                continue;
            }
            let Some(imported_node) = child.child_by_field_name("name") else {
                continue;
            };
            let Some(alias_node) = child.child_by_field_name("alias") else {
                continue;
            };
            let imported = self.text(imported_node);
            let imported_final = imported.rsplit('.').next().unwrap_or(&imported).to_string();
            let bound = self.text(alias_node);
            if imported_final == "Depends" || imported_final == "Security" {
                self.dep_factories.insert(bound.clone());
            }
            self.constructor_aliases.insert(bound, imported_final);
        }
    }

    fn check_before_request_guard(&mut self, decorated: Node<'_>) {
        let Some(definition) = decorated.child_by_field_name("definition") else {
            return;
        };
        let Some(body) = definition.child_by_field_name("body") else {
            return;
        };
        for decorator in decorators_of(decorated) {
            let info = self.parse_decorator(decorator);
            if info.final_name != "before_request" {
                continue;
            }
            let Some(func) = info.func else { continue };
            let Some(receiver) = self.receiver_root(func) else {
                continue;
            };
            if self.body_checks_user_and_aborts(body) {
                self.before_request_receivers.insert(receiver);
            }
        }
    }

    fn check_behavioral_auth_dep(&mut self, definition: Node<'_>) {
        let Some(name_node) = definition.child_by_field_name("name") else {
            return;
        };
        let Some(body) = definition.child_by_field_name("body") else {
            return;
        };
        let raises_auth_error = self.subtree_any(body, |this, node| {
            if node.kind() != "call" {
                return false;
            }
            let Some(func) = node.child_by_field_name("function") else {
                return false;
            };
            if this.final_name(func) != "HTTPException" {
                return false;
            }
            let (positional, kwargs) = this.call_arguments(node);
            let positional_code = positional.first().map(|arg| this.text(*arg));
            if matches!(positional_code.as_deref(), Some("401") | Some("403")) {
                return true;
            }
            kwargs
                .get("status_code")
                .is_some_and(|value| matches!(this.text(*value).as_str(), "401" | "403"))
        });
        if raises_auth_error {
            self.behavioral_auth_deps.insert(self.text(name_node));
        }
    }

    fn is_auth_dep_name(&self, node: Node<'_>) -> bool {
        let name = self.final_name(node);
        self.config.fastapi_dependency_names.contains(&name)
            || self.behavioral_auth_deps.contains(&name)
    }

    fn process_registration_calls(&mut self) {
        let mut stack: Vec<(Node<'_>, usize)> = vec![(self.root, 0)];
        while let Some((node, depth)) = stack.pop() {
            if depth > MAX_DEPTH {
                self.truncated = true;
                continue;
            }
            if node.kind() == "call"
                && let Some(func) = node.child_by_field_name("function")
                && func.kind() == "attribute"
            {
                match self.final_name(func).as_str() {
                    "include_router" => self.process_include_router(node),
                    "register_blueprint" => self.process_register_blueprint(node),
                    _ => {}
                }
            }
            for child in named_children(node).into_iter().rev() {
                stack.push((child, depth + 1));
            }
        }
    }

    fn include_target_name(&self, node: Node<'_>) -> Option<String> {
        if node.kind() == "identifier" {
            Some(self.text(node))
        } else {
            self.dotted_text(node)
        }
    }

    fn process_include_router(&mut self, call: Node<'_>) {
        let (positional, kwargs) = self.call_arguments(call);
        let Some(first) = positional.first() else {
            return;
        };
        let Some(target) = self.include_target_name(*first) else {
            return;
        };
        if let Some(prefix_node) = kwargs.get("prefix")
            && let Some(prefix) = self.string_value_expr(*prefix_node)
        {
            let existing = self.prefixes.get(&target).cloned().unwrap_or_default();
            let effective = if existing.is_empty() {
                prefix
            } else {
                join_prefix(&prefix, &existing)
            };
            self.prefixes.insert(target.clone(), effective);
        }
        if let Some(deps) = kwargs.get("dependencies")
            && self.dependencies_list_auth(*deps)
        {
            self.protected_receivers.insert(target);
        }
    }

    fn process_register_blueprint(&mut self, call: Node<'_>) {
        let (positional, kwargs) = self.call_arguments(call);
        let Some(first) = positional.first() else {
            return;
        };
        let Some(target) = self.include_target_name(*first) else {
            return;
        };
        if let Some(prefix_node) = kwargs.get("url_prefix")
            && let Some(prefix) = self.string_value_expr(*prefix_node)
        {
            self.prefixes.insert(target, prefix);
        }
    }

    fn process_assignment(&mut self, node: Node<'a>) {
        let targets = children_by_field(node, "left");
        let mut names = Vec::new();
        for target in &targets {
            if target.kind() == "identifier" {
                names.push(self.text(*target));
            }
        }
        for name in &names {
            self.assigned_names.insert(name.clone());
        }
        let Some(right) = node.child_by_field_name("right") else {
            return;
        };
        if let Some(value) = self.string_value_expr(right) {
            for name in &names {
                self.string_constants.insert(name.clone(), value.clone());
            }
        }
        if matches!(right.kind(), "list" | "tuple" | "set") {
            for name in &names {
                self.dep_lists.insert(name.clone(), right);
            }
        }
        if right.kind() != "call" {
            return;
        }
        let Some(func) = right.child_by_field_name("function") else {
            return;
        };
        let raw_constructor = self.final_name(func);
        let constructor = self
            .constructor_aliases
            .get(&raw_constructor)
            .cloned()
            .unwrap_or(raw_constructor);
        let (_pos, kwargs) = self.call_arguments(right);
        let dependencies_auth = kwargs
            .get("dependencies")
            .is_some_and(|deps| self.dependencies_list_auth(*deps));
        for name in &names {
            match constructor.as_str() {
                "Blueprint" => {
                    self.flask_receivers.insert(name.clone());
                    if let Some(prefix_node) = kwargs.get("url_prefix")
                        && let Some(prefix) = self.string_value_expr(*prefix_node)
                    {
                        self.prefixes.insert(name.clone(), prefix);
                    }
                }
                "APIRouter" => {
                    self.fastapi_receivers.insert(name.clone());
                    if let Some(prefix_node) = kwargs.get("prefix")
                        && let Some(prefix) = self.string_value_expr(*prefix_node)
                    {
                        self.prefixes.insert(name.clone(), prefix);
                    }
                }
                "Flask" => {
                    self.flask_receivers.insert(name.clone());
                }
                "FastAPI" => {
                    self.fastapi_receivers.insert(name.clone());
                }
                _ => {}
            }
            if dependencies_auth && (constructor == "APIRouter" || constructor == "FastAPI") {
                self.protected_receivers.insert(name.clone());
            }
        }
    }

    fn subtree_any<F>(&mut self, root: Node<'_>, mut predicate: F) -> bool
    where
        F: FnMut(&Self, Node<'_>) -> bool,
    {
        let mut stack: Vec<(Node<'_>, usize)> = vec![(root, 0)];
        while let Some((node, depth)) = stack.pop() {
            if depth > MAX_DEPTH {
                self.truncated = true;
                continue;
            }
            if predicate(self, node) {
                return true;
            }
            for child in named_children(node).into_iter().rev() {
                stack.push((child, depth + 1));
            }
        }
        false
    }

    /// A guard qualifies only when an `if` whose condition checks the user
    /// (`current_user`, `g.user`, `session`) has a consequence that denies
    /// access (`abort(...)` or `return` of 401/403).
    fn body_checks_user_and_aborts(&mut self, body: Node<'_>) -> bool {
        let mut stack: Vec<(Node<'_>, usize)> = vec![(body, 0)];
        while let Some((node, depth)) = stack.pop() {
            if depth > MAX_DEPTH {
                self.truncated = true;
                continue;
            }
            if node.kind() == "if_statement"
                && let Some(condition) = node.child_by_field_name("condition")
                && let Some(consequence) = node.child_by_field_name("consequence")
            {
                let checks_user = self.subtree_any(condition, |this, n| {
                    if n.kind() == "identifier" {
                        let text = this.text(n);
                        text == "current_user" || text == "session"
                    } else if n.kind() == "attribute" {
                        this.dotted_text(n).as_deref() == Some("g.user")
                    } else {
                        false
                    }
                });
                if checks_user && self.block_has_denial(consequence) {
                    return true;
                }
            }
            for child in named_children(node).into_iter().rev() {
                stack.push((child, depth + 1));
            }
        }
        false
    }

    fn block_has_denial(&mut self, block: Node<'_>) -> bool {
        self.subtree_any(block, |this, n| match n.kind() {
            "call" => n
                .child_by_field_name("function")
                .is_some_and(|func| this.final_name(func) == "abort"),
            "return_statement" => n
                .named_child(0)
                .is_some_and(|value| matches!(this.text(value).as_str(), "401" | "403")),
            _ => false,
        })
    }

    // -- route candidates -------------------------------------------------

    fn process_candidate(
        &mut self,
        definition: Node<'_>,
        decorator_nodes: &[Node<'_>],
        classes: &[String],
        routes: &mut Vec<RouteInfo>,
    ) {
        let handler_name = definition
            .child_by_field_name("name")
            .map(|name| self.text(name))
            .unwrap_or_else(|| "<unnamed>".to_string());
        let mut qualified = classes.to_vec();
        qualified.push(handler_name);
        let handler = qualified.join(".");

        let infos: Vec<DecoratorInfo<'_>> = decorator_nodes
            .iter()
            .map(|dec| self.parse_decorator(*dec))
            .collect();
        let route_infos: Vec<&DecoratorInfo<'_>> =
            infos.iter().filter(|info| self.is_route(info)).collect();
        if route_infos.is_empty() {
            return;
        }

        let sources = self.handler_sources(definition, classes);
        let span = self.span(definition);
        let decorator_line = decorator_nodes
            .iter()
            .map(|dec| dec.start_position().row + 1)
            .min()
            .unwrap_or_else(|| span.start_line());

        for info in &route_infos {
            let Some(call) = info.call else { continue };
            let Some(func) = info.func else { continue };
            let (positional, kwargs) = self.call_arguments(call);
            // Path may be positional or a `path=`/`rule=` keyword. A
            // non-literal path still yields a route (with an unresolved
            // marker) instead of silently dropping it.
            let raw_path = positional
                .first()
                .or_else(|| kwargs.get("path"))
                .or_else(|| kwargs.get("rule"))
                .map(|node| self.path_display(*node))
                .unwrap_or_else(|| "<unresolved-path>".to_string());
            let receiver = self.receiver_root(func);
            let prefix = receiver
                .as_deref()
                .and_then(|root| self.prefixes.get(root))
                .cloned()
                .unwrap_or_default();
            let path = join_prefix(&prefix, &raw_path);
            let auth = self.determine_auth(definition, &infos, info, receiver.as_deref());
            for method in self.methods_for(info, &kwargs) {
                routes.push(RouteInfo {
                    method,
                    path: path.clone(),
                    handler: handler.clone(),
                    auth,
                    sources: sources.clone(),
                    span: span.clone(),
                    decorator_line,
                });
            }
        }
    }

    fn is_route(&self, info: &DecoratorInfo<'_>) -> bool {
        let Some(func) = info.func else { return false };
        if func.kind() != "attribute" || info.call.is_none() {
            return false;
        }
        HTTP_VERBS.contains(&info.final_name.as_str())
            || info.final_name == "route"
            || info.final_name == "api_route"
    }

    fn methods_for(
        &self,
        info: &DecoratorInfo<'_>,
        kwargs: &HashMap<String, Node<'_>>,
    ) -> Vec<String> {
        if HTTP_VERBS.contains(&info.final_name.as_str()) {
            return vec![info.final_name.to_uppercase()];
        }
        match kwargs.get("methods") {
            None => vec!["GET".to_string()],
            Some(node) => {
                if matches!(node.kind(), "list" | "tuple" | "set") {
                    let mut methods = Vec::new();
                    for child in named_children(*node) {
                        match self.string_value_expr(child) {
                            Some(value) => methods.push(value.to_uppercase()),
                            None => methods.push("UNKNOWN".to_string()),
                        }
                    }
                    if methods.is_empty() {
                        vec!["UNKNOWN".to_string()]
                    } else {
                        methods
                    }
                } else if let Some(single) = self.string_value_expr(*node) {
                    vec![single.to_uppercase()]
                } else {
                    vec!["UNKNOWN".to_string()]
                }
            }
        }
    }

    fn decorator_counts_as_auth(&self, info: &DecoratorInfo<'_>) -> bool {
        let named = self.config.flask_decorator_names.contains(&info.final_name)
            || info
                .dotted
                .as_ref()
                .is_some_and(|d| self.config.flask_decorator_names.contains(d));
        if !named {
            return false;
        }
        if info.final_name == "jwt_required"
            && let Some(call) = info.call
        {
            let (_pos, kwargs) = self.call_arguments(call);
            if kwargs
                .get("optional")
                .is_some_and(|value| value.kind() == "true")
            {
                return false;
            }
        }
        true
    }

    fn determine_auth(
        &mut self,
        definition: Node<'_>,
        infos: &[DecoratorInfo<'_>],
        route_info: &DecoratorInfo<'_>,
        receiver: Option<&str>,
    ) -> AuthStatus {
        // Flask auth decorators (`@jwt_required(optional=True)` does not
        // count: it permits unauthenticated access).
        let flask_auth = infos.iter().any(|info| self.decorator_counts_as_auth(info));
        // A before_request guard protects only routes on its own receiver.
        let before_request_auth =
            receiver.is_some_and(|root| self.before_request_receivers.contains(root));
        // FastAPI Depends/Security auth in parameter defaults/annotations.
        let param_auth = self.params_have_auth_dependency(definition);
        // dependencies=[...] on this route decorator.
        let route_dep_auth = route_info.call.is_some_and(|call| {
            let (_pos, kwargs) = self.call_arguments(call);
            kwargs
                .get("dependencies")
                .is_some_and(|deps| self.dependencies_list_auth(*deps))
        });
        // dependencies=[...] on the router/app constructor.
        let receiver_auth = receiver.is_some_and(|root| self.protected_receivers.contains(root));

        if flask_auth || before_request_auth || param_auth || route_dep_auth || receiver_auth {
            return AuthStatus::Protected;
        }

        let has_custom_decorator = infos.iter().any(|info| {
            !self.is_route(info)
                && !self.config.flask_decorator_names.contains(&info.final_name)
                && !info
                    .dotted
                    .as_ref()
                    .is_some_and(|d| self.config.flask_decorator_names.contains(d))
        });
        let receiver_unknown = receiver.is_none_or(|root| {
            !self.flask_receivers.contains(root) && !self.fastapi_receivers.contains(root)
        });
        if has_custom_decorator || receiver_unknown {
            AuthStatus::Unknown
        } else {
            AuthStatus::Unprotected
        }
    }

    fn params_have_auth_dependency(&mut self, definition: Node<'_>) -> bool {
        let Some(params) = definition.child_by_field_name("parameters") else {
            return false;
        };
        for child in named_children(params) {
            if matches!(
                child.kind(),
                "default_parameter" | "typed_parameter" | "typed_default_parameter"
            ) && self.subtree_has_auth_dependency(child)
            {
                return true;
            }
        }
        false
    }

    fn handler_sources(&mut self, definition: Node<'_>, classes: &[String]) -> Vec<String> {
        let Some(params) = definition.child_by_field_name("parameters") else {
            return Vec::new();
        };
        let mut sources = Vec::new();
        for child in named_children(params) {
            let (name, injected) = match child.kind() {
                "identifier" => (Some(self.text(child)), false),
                "default_parameter" => {
                    let name = child.child_by_field_name("name").map(|n| self.text(n));
                    let injected = child
                        .child_by_field_name("value")
                        .is_some_and(|value| self.subtree_has_dependency_call(value));
                    (name, injected)
                }
                "typed_parameter" => {
                    let name = self.typed_param_name(child);
                    let injected = child
                        .child_by_field_name("type")
                        .is_some_and(|ty| self.subtree_has_dependency_call(ty));
                    (name, injected)
                }
                "typed_default_parameter" => {
                    let name = child
                        .child_by_field_name("name")
                        .map(|n| self.text(n))
                        .or_else(|| self.typed_param_name(child));
                    let injected = child
                        .child_by_field_name("type")
                        .is_some_and(|ty| self.subtree_has_dependency_call(ty))
                        || child
                            .child_by_field_name("value")
                            .is_some_and(|value| self.subtree_has_dependency_call(value));
                    (name, injected)
                }
                "list_splat_pattern" | "dictionary_splat_pattern" => {
                    let name = child.named_child(0).map(|inner| self.text(inner));
                    (name, false)
                }
                _ => (None, false),
            };
            if let Some(name) = name
                && !injected
                && !(!classes.is_empty() && (name == "self" || name == "cls"))
            {
                sources.push(name);
            }
        }
        sources
    }

    fn typed_param_name(&self, child: Node<'_>) -> Option<String> {
        for inner in named_children(child) {
            match inner.kind() {
                "identifier" => return Some(self.text(inner)),
                "list_splat_pattern" | "dictionary_splat_pattern" => {
                    if let Some(id) = inner.named_child(0) {
                        return Some(self.text(id));
                    }
                }
                _ => {}
            }
        }
        None
    }

    // -- dependency-call search -------------------------------------------

    fn subtree_has_auth_dependency(&mut self, node: Node<'_>) -> bool {
        self.search_dependency_calls(node, true)
    }

    fn subtree_has_dependency_call(&mut self, node: Node<'_>) -> bool {
        self.search_dependency_calls(node, false)
    }

    /// Whether this call node is a Depends/Security call naming an auth
    /// dependency (positional, `dependency=` keyword, or quoted form).
    fn dep_call_is_auth(&self, call: Node<'_>) -> bool {
        let (positional, kwargs) = self.call_arguments(call);
        if let Some(first) = positional.first()
            && self.is_auth_dep_name(*first)
        {
            return true;
        }
        if let Some(dep) = kwargs.get("dependency")
            && self.is_auth_dep_name(*dep)
        {
            return true;
        }
        false
    }

    fn is_dep_factory(&self, func: Node<'_>) -> bool {
        self.dep_factories.contains(&self.final_name(func))
    }

    fn quoted_annotation_has_dep(&self, text: &str) -> bool {
        self.dep_factories
            .iter()
            .any(|factory| text.contains(&format!("{factory}(")))
    }

    fn quoted_annotation_has_auth_dep(&self, text: &str) -> bool {
        for factory in &self.dep_factories {
            let needle = format!("{factory}(");
            let mut rest = text;
            while let Some(pos) = rest.find(&needle) {
                let after = rest[pos + needle.len()..].trim_start();
                let name: String = after
                    .chars()
                    .take_while(|c| c.is_alphanumeric() || *c == '_' || *c == '.')
                    .collect();
                let final_segment = name.rsplit('.').next().unwrap_or(&name);
                if self.config.fastapi_dependency_names.contains(final_segment)
                    || self.behavioral_auth_deps.contains(final_segment)
                {
                    return true;
                }
                rest = &rest[pos + needle.len()..];
            }
        }
        false
    }

    fn search_dependency_calls(&mut self, root: Node<'_>, auth_only: bool) -> bool {
        let mut stack: Vec<(Node<'_>, usize)> = vec![(root, 0)];
        while let Some((node, depth)) = stack.pop() {
            if depth > MAX_DEPTH {
                self.truncated = true;
                continue;
            }
            if node.kind() == "string" {
                let text = self.text(node);
                if auth_only {
                    if self.quoted_annotation_has_auth_dep(&text) {
                        return true;
                    }
                } else if self.quoted_annotation_has_dep(&text) {
                    return true;
                }
            }
            if node.kind() == "call"
                && let Some(func) = node.child_by_field_name("function")
                && self.is_dep_factory(func)
            {
                if !auth_only {
                    return true;
                }
                if self.dep_call_is_auth(node) {
                    return true;
                }
            }
            for child in named_children(node).into_iter().rev() {
                stack.push((child, depth + 1));
            }
        }
        false
    }

    fn dependencies_list_auth(&mut self, node: Node<'_>) -> bool {
        match node.kind() {
            "list" | "tuple" | "set" => named_children(node)
                .into_iter()
                .any(|element| self.element_is_auth(element)),
            "identifier" => {
                let name = self.text(node);
                match self.dep_lists.get(&name).copied() {
                    Some(list_node) => self.dependencies_list_auth(list_node),
                    None => false,
                }
            }
            _ => false,
        }
    }

    fn element_is_auth(&mut self, node: Node<'_>) -> bool {
        if node.kind() == "call" {
            let Some(func) = node.child_by_field_name("function") else {
                return false;
            };
            let callee = self.final_name(func);
            if self.is_dep_factory(func) {
                return self.dep_call_is_auth(node);
            }
            return self.config.fastapi_dependency_names.contains(&callee)
                || self.behavioral_auth_deps.contains(&callee);
        }
        self.is_auth_dep_name(node)
    }

    // -- small node helpers -------------------------------------------------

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

    fn final_name(&self, node: Node<'_>) -> String {
        match node.kind() {
            "identifier" => self.text(node),
            "attribute" => node
                .child_by_field_name("attribute")
                .map(|attr| self.text(attr))
                .unwrap_or_default(),
            _ => String::new(),
        }
    }

    fn dotted_text(&self, node: Node<'_>) -> Option<String> {
        let mut segments = Vec::new();
        let mut current = node;
        loop {
            match current.kind() {
                "identifier" => {
                    segments.push(self.text(current));
                    break;
                }
                "attribute" => {
                    segments.push(
                        current
                            .child_by_field_name("attribute")
                            .map(|attr| self.text(attr))?,
                    );
                    current = current.child_by_field_name("object")?;
                }
                _ => return None,
            }
        }
        segments.reverse();
        Some(segments.join("."))
    }

    fn receiver_root(&self, func: Node<'_>) -> Option<String> {
        let mut current = func.child_by_field_name("object")?;
        loop {
            match current.kind() {
                "identifier" => return Some(self.text(current)),
                "attribute" => {
                    current = current.child_by_field_name("object")?;
                }
                _ => return None,
            }
        }
    }

    fn parse_decorator<'t>(&self, decorator: Node<'t>) -> DecoratorInfo<'t> {
        let Some(content) = decorator.named_child(0) else {
            return DecoratorInfo {
                dotted: None,
                final_name: String::new(),
                call: None,
                func: None,
            };
        };
        if content.kind() == "call" {
            let func = content.child_by_field_name("function");
            let dotted = func.and_then(|f| self.dotted_text(f));
            let final_name = func.map(|f| self.final_name(f)).unwrap_or_default();
            return DecoratorInfo {
                dotted,
                final_name,
                call: Some(content),
                func,
            };
        }
        let dotted = self.dotted_text(content);
        let final_name = self.final_name(content);
        DecoratorInfo {
            dotted,
            final_name,
            call: None,
            func: Some(content),
        }
    }

    fn call_arguments<'t>(&self, call: Node<'t>) -> (Vec<Node<'t>>, HashMap<String, Node<'t>>) {
        let mut positional = Vec::new();
        let mut kwargs = HashMap::new();
        let Some(args) = call.child_by_field_name("arguments") else {
            return (positional, kwargs);
        };
        for child in named_children(args) {
            if child.kind() == "keyword_argument" {
                if let (Some(name), Some(value)) = (
                    child.child_by_field_name("name"),
                    child.child_by_field_name("value"),
                ) {
                    kwargs.insert(self.text(name), value);
                }
            } else {
                positional.push(child);
            }
        }
        (positional, kwargs)
    }

    fn string_value(&self, node: Node<'_>) -> Option<String> {
        if node.kind() != "string" {
            return None;
        }
        let mut out = String::new();
        for child in named_children(node) {
            match child.kind() {
                "string_content" => out.push_str(&self.text(child)),
                "interpolation" => return None,
                _ => {}
            }
        }
        Some(out)
    }

    /// Resolve a string expression built from literals, same-file string
    /// constants, parentheses and `+` concatenation.
    fn string_value_expr(&self, node: Node<'_>) -> Option<String> {
        match node.kind() {
            "string" => self.string_value(node),
            "concatenated_string" => {
                let mut out = String::new();
                for child in named_children(node) {
                    out.push_str(&self.string_value_expr(child)?);
                }
                Some(out)
            }
            "identifier" => self.string_constants.get(&self.text(node)).cloned(),
            "parenthesized_expression" => node
                .named_child(0)
                .and_then(|inner| self.string_value_expr(inner)),
            "binary_operator" => {
                let left = node.child_by_field_name("left")?;
                let right = node.child_by_field_name("right")?;
                // Only `+` concatenation resolves; other operators do not
                // produce a static string here.
                let operator = (0..node.child_count())
                    .find_map(|index| node.child(index).map(|c| self.text(c)).filter(|t| t == "+"));
                operator?;
                Some(format!(
                    "{}{}",
                    self.string_value_expr(left)?,
                    self.string_value_expr(right)?
                ))
            }
            _ => None,
        }
    }

    /// Best-effort display for a route path expression: resolved literal
    /// when possible, `{}` placeholders for f-string interpolation, and
    /// `<unresolved-path>` for anything else. The route is still emitted.
    fn path_display(&self, node: Node<'_>) -> String {
        if let Some(value) = self.string_value_expr(node) {
            return value;
        }
        match node.kind() {
            "string" => {
                let mut out = String::new();
                for child in named_children(node) {
                    match child.kind() {
                        "string_content" => out.push_str(&self.text(child)),
                        "interpolation" => out.push_str("{}"),
                        _ => {}
                    }
                }
                if out.is_empty() {
                    "<unresolved-path>".to_string()
                } else {
                    out
                }
            }
            "concatenated_string" => named_children(node)
                .into_iter()
                .map(|child| self.path_display(child))
                .collect(),
            "binary_operator" => match (
                node.child_by_field_name("left"),
                node.child_by_field_name("right"),
            ) {
                (Some(left), Some(right)) => {
                    format!("{}{}", self.path_display(left), self.path_display(right))
                }
                _ => "<unresolved-path>".to_string(),
            },
            "parenthesized_expression" => node
                .named_child(0)
                .map(|inner| self.path_display(inner))
                .unwrap_or_else(|| "<unresolved-path>".to_string()),
            _ => "<unresolved-path>".to_string(),
        }
    }
}

fn decorators_of(definition: Node<'_>) -> Vec<Node<'_>> {
    named_children(definition)
        .into_iter()
        .filter(|child| child.kind() == "decorator")
        .collect()
}

fn named_children(node: Node<'_>) -> Vec<Node<'_>> {
    (0..node.named_child_count())
        .filter_map(|index| u32::try_from(index).ok())
        .filter_map(|index| node.named_child(index))
        .collect()
}

fn children_by_field<'t>(node: Node<'t>, field: &str) -> Vec<Node<'t>> {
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

fn join_prefix(prefix: &str, path: &str) -> String {
    if prefix.is_empty() {
        return path.to_string();
    }
    let prefix = prefix.trim_end_matches('/');
    if path.starts_with('/') {
        format!("{prefix}{path}")
    } else {
        format!("{prefix}/{path}")
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::parser::parse_source;

    fn routes_of_fixture(name: &str) -> Vec<RouteInfo> {
        let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("tests/fixtures")
            .join(name);
        let source = std::fs::read_to_string(&path).expect("read fixture");
        let parsed = parse_source(path.clone(), source).expect("parse fixture");
        assert!(
            !parsed.is_partially_parsed(),
            "fixture {name} must parse cleanly"
        );
        extract_routes(&parsed)
    }

    fn tuples(routes: &[RouteInfo]) -> Vec<(String, String, String, String, usize)> {
        routes
            .iter()
            .map(|r| {
                (
                    r.method.clone(),
                    r.path.clone(),
                    r.handler.clone(),
                    r.auth.to_string(),
                    r.line(),
                )
            })
            .collect()
    }

    fn expected(
        rows: &[(&str, &str, &str, &str, usize)],
    ) -> Vec<(String, String, String, String, usize)> {
        rows.iter()
            .map(|(m, p, h, a, l)| {
                (
                    m.to_string(),
                    p.to_string(),
                    h.to_string(),
                    a.to_string(),
                    *l,
                )
            })
            .collect()
    }

    #[test]
    fn vuln_fixture_routes_exact() {
        let routes = routes_of_fixture("vuln_app.py");
        assert_eq!(
            tuples(&routes),
            expected(&[
                ("GET", "/users/<int:user_id>", "get_user", "Protected", 21),
                ("GET", "/run", "run_command", "Protected", 28),
                ("GET", "/file", "read_file", "Protected", 35),
                ("GET", "/fetch", "fetch_url", "Protected", 42),
                ("POST", "/users", "create_user", "Unprotected", 48),
            ])
        );
    }

    #[test]
    fn vuln_fixture_sources_exclude_injected_params() {
        let routes = routes_of_fixture("vuln_app.py");
        let run = routes
            .iter()
            .find(|r| r.handler == "run_command")
            .expect("run");
        assert_eq!(run.sources, vec!["cmd".to_string()]);
        let fetch = routes
            .iter()
            .find(|r| r.handler == "fetch_url")
            .expect("fetch");
        assert_eq!(fetch.sources, vec!["url".to_string()]);
        let get_user = routes
            .iter()
            .find(|r| r.handler == "get_user")
            .expect("get_user");
        assert_eq!(get_user.sources, vec!["user_id".to_string()]);
    }

    #[test]
    fn safe_fixture_routes_exact() {
        let routes = routes_of_fixture("safe_app.py");
        assert_eq!(
            tuples(&routes),
            expected(&[
                ("GET", "/users/<int:user_id>", "get_user", "Protected", 26),
                ("GET", "/search", "search", "Protected", 33),
                ("POST", "/api/users", "create_user", "Protected", 41),
                ("GET", "/ping", "ping", "Protected", 51),
                ("GET", "/download", "download", "Protected", 60),
                ("GET", "/legacy", "legacy", "Protected", 68),
                ("GET", "/admin/dashboard", "dashboard", "Protected", 75),
            ])
        );
    }

    fn routes_of(src: &str) -> Vec<RouteInfo> {
        let parsed = parse_source("inline.py".into(), src.to_string()).expect("parse inline");
        extract_routes(&parsed)
    }

    #[test]
    fn behavioral_auth_dependency_counts_but_get_db_does_not() {
        let routes = routes_of(
            "from fastapi import Depends, FastAPI, HTTPException\napp = FastAPI()\n\ndef require_login():\n    raise HTTPException(status_code=403)\n\ndef get_db():\n    return object()\n\n@app.get('/a')\ndef a(user=Depends(require_login)):\n    pass\n\n@app.get('/b')\ndef b(db=Depends(get_db)):\n    pass\n\n@app.get('/c')\ndef c(user=Depends(current_user)):\n    pass\n",
        );
        assert_eq!(routes.len(), 3);
        assert_eq!(routes[0].auth, AuthStatus::Protected, "401/403-raising dep");
        assert_eq!(
            routes[1].auth,
            AuthStatus::Unprotected,
            "get_db must not count"
        );
        assert_eq!(
            routes[2].auth,
            AuthStatus::Protected,
            "current_user is a default auth name"
        );
    }

    #[test]
    fn depends_on_non_auth_dependency_is_unprotected() {
        let routes = routes_of(
            "from fastapi import FastAPI, Depends\napp = FastAPI()\n\n@app.get('/db')\ndef h(db=Depends(get_db)):\n    return db\n",
        );
        assert_eq!(routes.len(), 1);
        assert_eq!(routes[0].auth, AuthStatus::Unprotected);
        assert!(
            routes[0].sources.is_empty(),
            "get_db param is injected, not a source"
        );
    }

    #[test]
    fn custom_decorator_is_unknown() {
        let routes = routes_of(
            "from flask import Flask\napp = Flask(__name__)\n\n@app.route('/x')\n@audit_log\ndef h():\n    pass\n",
        );
        assert_eq!(routes.len(), 1);
        assert_eq!(routes[0].auth, AuthStatus::Unknown);
    }

    #[test]
    fn imported_router_is_unknown() {
        let routes =
            routes_of("from other import router\n\n@router.get('/x')\ndef h():\n    pass\n");
        assert_eq!(routes.len(), 1);
        assert_eq!(routes[0].auth, AuthStatus::Unknown);
    }

    #[test]
    fn before_request_guard_protects_flask_routes() {
        let routes = routes_of(
            "from flask import Flask, abort\napp = Flask(__name__)\n\n@app.before_request\ndef check():\n    if not current_user.is_authenticated:\n        abort(401)\n\n@app.route('/x')\ndef h():\n    pass\n",
        );
        assert_eq!(routes.len(), 1);
        assert_eq!(routes[0].auth, AuthStatus::Protected);
    }

    #[test]
    fn api_route_emits_one_row_per_method() {
        let routes = routes_of(
            "from fastapi import FastAPI\napp = FastAPI()\n\n@app.api_route('/x', methods=['GET', 'POST'])\ndef h():\n    pass\n",
        );
        let methods: Vec<&str> = routes.iter().map(|r| r.method.as_str()).collect();
        assert_eq!(methods, vec!["GET", "POST"]);
    }

    #[test]
    fn auth_names_are_configurable() {
        let src = "from flask import Flask\napp = Flask(__name__)\n\n@app.route('/x')\n@staff_only\ndef h():\n    pass\n";
        let parsed = parse_source("inline.py".into(), src.to_string()).expect("parse inline");
        let mut config = AuthConfig::default();
        config
            .flask_decorator_names
            .insert("staff_only".to_string());
        let routes = extract_routes_full(&parsed, &config).routes;
        assert_eq!(routes.len(), 1);
        assert_eq!(routes[0].auth, AuthStatus::Protected);
    }

    #[test]
    fn keyword_and_unresolved_paths_still_emit_routes() {
        let routes = routes_of(
            "from fastapi import FastAPI\napp = FastAPI()\n\n@app.get(path='/kw')\ndef a():\n    pass\n\n@app.get(f'/users/{uid}')\ndef b(uid):\n    pass\n\n@app.get(PATH)\ndef c():\n    pass\n",
        );
        let paths: Vec<&str> = routes.iter().map(|r| r.path.as_str()).collect();
        assert_eq!(paths, vec!["/kw", "/users/{}", "<unresolved-path>"]);
    }

    #[test]
    fn registration_prefixes_and_include_dependencies_apply() {
        let routes = routes_of(
            "from flask import Blueprint, Flask\nfrom fastapi import APIRouter, Depends, FastAPI\napp = Flask(__name__)\nbp = Blueprint('bp', __name__, url_prefix='/api')\napp.register_blueprint(bp, url_prefix='/v2')\n\n@bp.get('/thing')\ndef a():\n    pass\n\nfapp = FastAPI()\nrouter = APIRouter(prefix='/admin')\nfapp.include_router(router, prefix='/root', dependencies=[Depends(get_current_user)])\n\n@router.get('/dash')\ndef b():\n    pass\n",
        );
        assert_eq!(routes.len(), 2);
        assert_eq!(routes[0].path, "/v2/thing");
        assert_eq!(routes[1].path, "/root/admin/dash");
        assert_eq!(routes[1].auth, AuthStatus::Protected);
    }

    #[test]
    fn annotated_assignment_and_factory_scope_receivers() {
        let routes = routes_of(
            "from fastapi import FastAPI\napp: FastAPI = FastAPI()\n\n@app.get('/a')\ndef a():\n    pass\n\ndef create_app():\n    app = FastAPI()\n    @app.get('/b')\n    def b():\n        pass\n    return app\n",
        );
        assert_eq!(routes.len(), 2);
        assert!(
            routes.iter().all(|r| r.auth == AuthStatus::Unprotected),
            "routes: {routes:?}"
        );
    }

    #[test]
    fn constructor_import_aliases_resolve() {
        let routes = routes_of(
            "from fastapi import FastAPI as FA\napp = FA()\n\n@app.get('/x')\ndef h():\n    pass\n",
        );
        assert_eq!(routes.len(), 1);
        assert_eq!(routes[0].auth, AuthStatus::Unprotected);
    }

    #[test]
    fn before_request_on_other_receiver_does_not_protect() {
        let routes = routes_of(
            "from flask import Blueprint, Flask, abort\napp = Flask(__name__)\nbp = Blueprint('bp', __name__)\n\n@bp.before_request\ndef check():\n    if not current_user.is_authenticated:\n        abort(401)\n\n@app.route('/x')\ndef h():\n    pass\n",
        );
        assert_eq!(routes.len(), 1);
        assert_eq!(routes[0].auth, AuthStatus::Unprotected);
    }

    #[test]
    fn before_request_needs_user_check_controlling_denial() {
        let routes = routes_of(
            "from flask import Flask, abort\napp = Flask(__name__)\n\n@app.before_request\ndef check():\n    x = session\n    abort(404)\n\n@app.route('/x')\ndef h():\n    pass\n",
        );
        assert_eq!(routes.len(), 1);
        assert_eq!(routes[0].auth, AuthStatus::Unprotected);

        let routes = routes_of(
            "from flask import Flask, abort\napp = Flask(__name__)\n\n@app.before_request\ndef check():\n    if not g.user:\n        return 401\n\n@app.route('/x')\ndef h():\n    pass\n",
        );
        assert_eq!(routes.len(), 1);
        assert_eq!(routes[0].auth, AuthStatus::Protected);
    }

    #[test]
    fn optional_jwt_is_not_protected() {
        let routes = routes_of(
            "from flask import Flask\napp = Flask(__name__)\n\n@app.route('/x')\n@jwt_required(optional=True)\ndef h():\n    pass\n",
        );
        assert_eq!(routes.len(), 1);
        assert_eq!(routes[0].auth, AuthStatus::Unprotected);
    }

    #[test]
    fn tuple_dependencies_and_dep_list_variables_count() {
        let routes = routes_of(
            "from fastapi import FastAPI, Depends\napp = FastAPI()\nAUTH = [Depends(get_current_user)]\n\n@app.get('/a', dependencies=(Depends(get_current_user),))\ndef a():\n    pass\n\n@app.get('/b', dependencies=AUTH)\ndef b():\n    pass\n",
        );
        assert_eq!(routes.len(), 2);
        assert!(
            routes.iter().all(|r| r.auth == AuthStatus::Protected),
            "routes: {routes:?}"
        );
    }

    #[test]
    fn aliased_and_keyword_depends_count_and_inject() {
        let routes = routes_of(
            "from fastapi import FastAPI, Depends as D\napp = FastAPI()\n\n@app.get('/a')\ndef a(user=D(get_current_user)):\n    pass\n\n@app.get('/b')\ndef b(user=D(dependency=get_current_user), q: str = 'x'):\n    pass\n",
        );
        assert_eq!(routes.len(), 2);
        assert!(
            routes.iter().all(|r| r.auth == AuthStatus::Protected),
            "routes: {routes:?}"
        );
        assert!(routes[0].sources.is_empty());
        assert_eq!(routes[1].sources, vec!["q".to_string()]);
    }

    #[test]
    fn annotated_and_quoted_annotated_dependencies_count() {
        let routes = routes_of(
            "from fastapi import FastAPI, Depends\nfrom typing import Annotated\napp = FastAPI()\n\n@app.get('/a')\ndef a(user: Annotated[object, Depends(get_current_user)]):\n    pass\n\n@app.get('/b')\ndef b(user: \"Annotated[object, Depends(get_current_user)]\"):\n    pass\n",
        );
        assert_eq!(routes.len(), 2);
        assert!(
            routes.iter().all(|r| r.auth == AuthStatus::Protected),
            "routes: {routes:?}"
        );
        assert!(routes.iter().all(|r| r.sources.is_empty()));
    }

    #[test]
    fn security_dependency_counts_as_auth() {
        let routes = routes_of(
            "from fastapi import FastAPI, Security\napp = FastAPI()\n\n@app.get('/a')\ndef a(user=Security(get_current_user)):\n    pass\n",
        );
        assert_eq!(routes.len(), 1);
        assert_eq!(routes[0].auth, AuthStatus::Protected);
    }

    #[test]
    fn app_constructor_dependencies_protect_routes() {
        let routes = routes_of(
            "from fastapi import FastAPI, Depends\napp = FastAPI(dependencies=[Depends(get_current_user)])\n\n@app.get('/a')\ndef a():\n    pass\n",
        );
        assert_eq!(routes.len(), 1);
        assert_eq!(routes[0].auth, AuthStatus::Protected);
    }

    #[test]
    fn tuple_methods_trace_and_async_handlers() {
        let routes = routes_of(
            "from flask import Flask\nfrom fastapi import FastAPI\napp = Flask(__name__)\nfapp = FastAPI()\n\n@app.route('/x', methods=('GET', 'POST'))\nasync def a():\n    pass\n\n@fapp.trace('/t')\nasync def b():\n    pass\n",
        );
        let got: Vec<(&str, &str)> = routes
            .iter()
            .map(|r| (r.method.as_str(), r.path.as_str()))
            .collect();
        assert_eq!(got, vec![("GET", "/x"), ("POST", "/x"), ("TRACE", "/t")]);
    }

    #[test]
    fn method_self_is_not_a_source() {
        let routes = routes_of(
            "from fastapi import FastAPI\napp = FastAPI()\n\nclass Handler:\n    @app.get('/x')\n    def h(self, q: str):\n        pass\n",
        );
        assert_eq!(routes.len(), 1);
        assert_eq!(routes[0].handler, "Handler.h");
        assert_eq!(routes[0].sources, vec!["q".to_string()]);
    }

    #[test]
    fn string_constant_and_concat_prefixes_resolve() {
        let routes = routes_of(
            "from flask import Blueprint, Flask\nPREFIX = '/api'\napp = Flask(__name__)\nbp = Blueprint('bp', __name__, url_prefix=PREFIX + '/v1')\n\n@bp.get('/x')\ndef h():\n    pass\n",
        );
        assert_eq!(routes.len(), 1);
        assert_eq!(routes[0].path, "/api/v1/x");
    }
}
