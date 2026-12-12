//! Python file discovery and tree-sitter parsing (Phase 1).
//!
//! A file with parse errors is kept and counted as partially parsed: its tree
//! is still lowered and analyzed. A file is skipped only when it cannot be
//! read or tree-sitter returns no tree at all.

use std::fmt;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result};
use ignore::WalkBuilder;
use rayon::prelude::*;
use tree_sitter::{Node, Parser, Tree};

/// A file that was skipped: it could not be read, or tree-sitter returned no
/// tree. Parse errors in an otherwise readable file do not land here.
#[derive(Debug, Clone)]
pub struct SkippedFile {
    pub path: PathBuf,
    pub message: String,
}

impl fmt::Display for SkippedFile {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}: {}", self.path.display(), self.message)
    }
}

impl std::error::Error for SkippedFile {}

/// A parsed Python file. When the source has parse errors the tree is still
/// kept (`error_positions` is non-empty) and the file counts as partially
/// parsed rather than skipped.
#[derive(Debug)]
pub struct ParsedFile {
    path: PathBuf,
    source: String,
    tree: Tree,
    /// 1-based (line, column) of each tree-sitter error node.
    error_positions: Vec<(usize, usize)>,
    /// First position where the error-position traversal hit the depth
    /// cap, if it did. The CLI warns about this; positions past the cap
    /// may be missing.
    truncated_at: Option<(usize, usize)>,
}

impl ParsedFile {
    pub fn path(&self) -> &Path {
        &self.path
    }

    pub fn source(&self) -> &str {
        &self.source
    }

    pub fn tree(&self) -> &Tree {
        &self.tree
    }

    pub fn root(&self) -> Node<'_> {
        self.tree.root_node()
    }

    pub fn error_positions(&self) -> &[(usize, usize)] {
        &self.error_positions
    }

    pub fn is_partially_parsed(&self) -> bool {
        !self.error_positions.is_empty()
    }

    pub fn truncated_at(&self) -> Option<(usize, usize)> {
        self.truncated_at
    }

    pub fn is_truncated(&self) -> bool {
        self.truncated_at.is_some()
    }
}

/// Outcome of parsing a set of files, sorted by path for deterministic output.
#[derive(Debug, Default)]
pub struct ParseReport {
    /// Files kept for analysis, including partially parsed ones.
    pub parsed: Vec<ParsedFile>,
    /// Files skipped because they could not be read or produced no tree.
    pub skipped: Vec<SkippedFile>,
}

impl ParseReport {
    pub fn partially_parsed_count(&self) -> usize {
        self.parsed
            .iter()
            .filter(|f| f.is_partially_parsed())
            .count()
    }

    pub fn cleanly_parsed_count(&self) -> usize {
        self.parsed.len() - self.partially_parsed_count()
    }
}

/// Collect `.py` files under `root`, respecting `.gitignore` rules.
///
/// `.gitignore` is honoured even when `root` is not inside a git repository,
/// so scanning a downloaded tarball behaves the same as scanning a checkout.
pub fn collect_python_files(root: &Path) -> Result<Vec<PathBuf>> {
    if root.is_file() {
        return Ok(if is_python_file(root) {
            vec![root.to_path_buf()]
        } else {
            Vec::new()
        });
    }

    let mut files = Vec::new();
    let walker = WalkBuilder::new(root).require_git(false).build();
    for entry in walker {
        let entry = entry.with_context(|| format!("failed to walk {}", root.display()))?;
        let is_file = entry.file_type().is_some_and(|kind| kind.is_file());
        if is_file && is_python_file(entry.path()) {
            files.push(entry.path().to_path_buf());
        }
    }
    files.sort();
    Ok(files)
}

fn is_python_file(path: &Path) -> bool {
    path.extension().is_some_and(|ext| ext == "py")
}

/// Parse Python source. Parse errors do not skip the file: the tree is kept
/// with its error positions recorded. Only a failure to load the grammar or
/// a missing tree yields [`SkippedFile`].
pub fn parse_source(path: PathBuf, source: String) -> std::result::Result<ParsedFile, SkippedFile> {
    let mut parser = Parser::new();
    parser
        .set_language(&tree_sitter_python::LANGUAGE.into())
        .map_err(|err| SkippedFile {
            path: path.clone(),
            message: format!("failed to load python grammar: {err}"),
        })?;

    let tree = parser.parse(&source, None).ok_or_else(|| SkippedFile {
        path: path.clone(),
        message: "tree-sitter returned no parse tree".to_string(),
    })?;

    let mut error_positions = Vec::new();
    let mut truncated_at = None;
    collect_error_positions(tree.root_node(), &mut error_positions, 0, &mut truncated_at);

    Ok(ParsedFile {
        path,
        source,
        tree,
        error_positions,
        truncated_at,
    })
}

/// Read and parse one file. Unreadable files become [`SkippedFile`];
/// files with parse errors are returned as partially parsed.
pub fn parse_file(path: &Path) -> std::result::Result<ParsedFile, SkippedFile> {
    let source = std::fs::read_to_string(path).map_err(|err| SkippedFile {
        path: path.to_path_buf(),
        message: format!("failed to read file: {err}"),
    })?;
    parse_source(path.to_path_buf(), source)
}

/// Parse every file in parallel with rayon. Output order is sorted by path,
/// so results are identical between runs despite parallelism.
pub fn parse_files(paths: &[PathBuf]) -> ParseReport {
    let results: Vec<std::result::Result<ParsedFile, SkippedFile>> =
        paths.par_iter().map(|path| parse_file(path)).collect();

    let mut report = ParseReport::default();
    for result in results {
        match result {
            Ok(parsed) => report.parsed.push(parsed),
            Err(skipped) => report.skipped.push(skipped),
        }
    }
    report.parsed.sort_by(|a, b| a.path.cmp(&b.path));
    report.skipped.sort_by(|a, b| a.path.cmp(&b.path));
    report
}

/// Depth bound for tree traversals: adversarial nesting (e.g. 20k nested
/// parentheses) must degrade gracefully instead of overflowing the stack.
const MAX_DEPTH: usize = 200;

fn collect_error_positions(
    node: Node<'_>,
    positions: &mut Vec<(usize, usize)>,
    depth: usize,
    truncated_at: &mut Option<(usize, usize)>,
) {
    if depth > MAX_DEPTH {
        if truncated_at.is_none() {
            let position = node.start_position();
            *truncated_at = Some((position.row + 1, position.column + 1));
        }
        return;
    }
    if node.is_error() || node.is_missing() {
        let position = node.start_position();
        positions.push((position.row + 1, position.column + 1));
        return;
    }
    for index in 0..node.child_count() {
        if let Some(child) = node.child(index) {
            collect_error_positions(child, positions, depth + 1, truncated_at);
        }
    }
}

/// Whether `kind` occurs anywhere in the subtree rooted at `node`.
pub fn subtree_contains(node: Node<'_>, kind: &str) -> bool {
    subtree_contains_from(node, kind, 0)
}

fn subtree_contains_from(node: Node<'_>, kind: &str, depth: usize) -> bool {
    if depth > MAX_DEPTH {
        return false;
    }
    if node.kind() == kind {
        return true;
    }
    (0..node.child_count()).any(|index| match node.child(index) {
        Some(child) => subtree_contains_from(child, kind, depth + 1),
        None => false,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn valid_source_parses_cleanly() {
        let parsed =
            parse_source("ok.py".into(), "x = 1\n".to_string()).expect("valid source parses");
        assert_eq!(parsed.root().kind(), "module");
        assert_eq!(parsed.source(), "x = 1\n");
        assert!(!parsed.is_partially_parsed());
        assert!(parsed.error_positions().is_empty());
    }

    #[test]
    fn broken_line_does_not_skip_valid_function_in_same_file() {
        let source = "def broken(:\n\ndef good(x):\n    return x + 1\n";
        let parsed = parse_source("mixed.py".into(), source.to_string())
            .expect("file with a broken line must be kept, not skipped");
        assert!(parsed.is_partially_parsed());
        assert!(!parsed.error_positions().is_empty());
        for (line, column) in parsed.error_positions() {
            assert!(*line >= 1 && *column >= 1);
        }
        // The valid function after the broken line is still in the tree.
        assert!(subtree_contains(parsed.root(), "function_definition"));
        assert!(parsed.source().contains("def good(x):"));
    }

    #[test]
    fn empty_source_parses() {
        let parsed =
            parse_source("empty.py".into(), String::new()).expect("empty source should parse");
        assert_eq!(parsed.root().kind(), "module");
        assert!(!parsed.is_partially_parsed());
    }

    #[test]
    fn unreadable_file_is_skipped() {
        let missing = Path::new("definitely-not-present-scanner-test.py");
        let skipped = parse_file(missing).expect_err("missing file must be skipped");
        assert_eq!(skipped.path, missing);
        assert!(skipped.message.contains("failed to read file"));
    }
}
