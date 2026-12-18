//! A static pass over agent code: which `dtc.<api>.<operation>(...)` calls does it make?
//!
//! The result is the `uses` list an admin sees when approving a saved program. It is not the enforcement:
//! `run_restricted` refuses any call outside the approved list at run time. The pass is deliberately strict.
//! Code that touches `dtc` in any way it cannot follow is rejected rather than guessed at.
use oxc_allocator::Allocator;
use oxc_ast::ast::*;
use oxc_ast_visit::{walk, Visit};
use oxc_parser::{ParseOptions, Parser};
use oxc_span::SourceType;
use std::collections::BTreeSet;
use std::fmt;
use std::sync::{Condvar, Mutex};

/// Why a piece of code was refused: a syntax error, or a use of `dtc` (or of dynamic code) the pass cannot follow.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AnalyzeError {
    pub message: String,
    pub line: Option<u32>,
}

impl fmt::Display for AnalyzeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.line {
            Some(line) => write!(f, "line {line}: {}", self.message),
            None => write!(f, "{}", self.message),
        }
    }
}

impl std::error::Error for AnalyzeError {}

const PREFIX: &str = "async function __dtc_body__(){\"use strict\";";

/// The longest program the pass will read. Agent programs are scripts; a recursive parser's stack use grows with every byte of
/// nesting, so the cap and `STACK_BYTES` are chosen together (measured worst case: about 1 KB of stack per source byte in a release
/// build, 8 KB in a debug build).
pub const MAX_SOURCE_BYTES: usize = 64 * 1024;

/// The deepest bracket nesting (`(`, `[`, `{`, a template's `${`) the cheap pre-scan lets through. Real programs stay in single digits.
pub const MAX_NESTING: usize = 200;

/// The analysis runs on its own thread with this much stack. It is address space the kernel hands out as the thread touches it,
/// so a normal program uses a few pages and only hostile input reaches for more. Sized so `MAX_SOURCE_BYTES` of the worst nesting
/// still fits with a wide margin.
const STACK_BYTES: usize = if cfg!(debug_assertions) {
    1 << 30
} else {
    256 << 20
};

/// At most this many analyses at once: each may touch a lot of stack under hostile input.
const MAX_CONCURRENT: usize = 4;

fn refuse(message: impl Into<String>) -> AnalyzeError {
    AnalyzeError {
        message: message.into(),
        line: None,
    }
}

/// A cheap, conservative look at the bracket nesting before the parser sees the code. It skips strings, comments and template text
/// and guesses at regular expressions, so a determined author can fool it. It is not the guarantee (the stack is), only the
/// friendly refusal for the ordinary case and a saving of work for the obvious one.
fn check_nesting(code: &str) -> Result<(), AnalyzeError> {
    let b = code.as_bytes();
    let (mut depth, mut i) = (0usize, 0usize);
    // Inside a template literal the text is skipped until `${` (back to code, remembered on the stack) or the closing backtick.
    let mut templates: Vec<usize> = Vec::new(); // the depth at which each open `${` began
    let mut last_significant: u8 = b';';
    let too_deep = || {
        refuse(format!(
            "the code is nested too deeply (more than {MAX_NESTING} levels of brackets)"
        ))
    };
    while i < b.len() {
        let c = b[i];
        match c {
            b'\'' | b'"' => {
                i += 1;
                while i < b.len() && b[i] != c && b[i] != b'\n' {
                    if b[i] == b'\\' {
                        i += 1;
                    }
                    i += 1;
                }
                last_significant = b'a';
            }
            b'`' => {
                i = skip_template_text(b, i + 1, &mut templates, &mut depth);
                if depth > MAX_NESTING {
                    return Err(too_deep());
                }
                last_significant = b'a';
                continue;
            }
            b'/' if b.get(i + 1) == Some(&b'/') => {
                while i < b.len() && b[i] != b'\n' {
                    i += 1;
                }
                continue;
            }
            b'/' if b.get(i + 1) == Some(&b'*') => {
                i += 2;
                while i + 1 < b.len() && !(b[i] == b'*' && b[i + 1] == b'/') {
                    i += 1;
                }
                i += 2;
                continue;
            }
            b'/' if !matches!(last_significant, b'a' | b')' | b']' | b'}') => {
                // A regular expression: to the closing slash on this line, outside any [...] class.
                i += 1;
                let mut class = false;
                while i < b.len() && b[i] != b'\n' && (class || b[i] != b'/') {
                    match b[i] {
                        b'\\' => i += 1,
                        b'[' => class = true,
                        b']' => class = false,
                        _ => {}
                    }
                    i += 1;
                }
                last_significant = b'a';
            }
            b'(' | b'[' | b'{' => {
                depth += 1;
                if depth > MAX_NESTING {
                    return Err(too_deep());
                }
                last_significant = c;
            }
            b'}' => {
                if templates.last() == Some(&depth) {
                    // The end of a `${...}` inside a template: back to its text.
                    templates.pop();
                    depth = depth.saturating_sub(1);
                    i = skip_template_text(b, i + 1, &mut templates, &mut depth);
                    if depth > MAX_NESTING {
                        return Err(too_deep());
                    }
                    last_significant = b'a';
                    continue;
                }
                depth = depth.saturating_sub(1);
                last_significant = c;
            }
            b')' | b']' => {
                depth = depth.saturating_sub(1);
                last_significant = c;
            }
            c if c.is_ascii_whitespace() => {}
            c if c.is_ascii_alphanumeric() || c == b'_' || c == b'$' || c >= 0x80 => {
                last_significant = b'a'
            }
            c => last_significant = c,
        }
        i += 1;
    }
    Ok(())
}

/// Skips template text from `i` (just past a backtick or a `}` that closed a `${`) to the next `${` (which opens one level and
/// returns to code) or the closing backtick. Returns the index to resume scanning code at.
fn skip_template_text(
    b: &[u8],
    mut i: usize,
    templates: &mut Vec<usize>,
    depth: &mut usize,
) -> usize {
    while i < b.len() {
        match b[i] {
            b'\\' => i += 2,
            b'`' => return i + 1,
            b'$' if b.get(i + 1) == Some(&b'{') => {
                *depth += 1;
                templates.push(*depth);
                return i + 2;
            }
            _ => i += 1,
        }
    }
    i
}

static RUNNING: (Mutex<usize>, Condvar) = (Mutex::new(0), Condvar::new());

struct Slot;
impl Slot {
    fn take() -> Slot {
        let mut n = RUNNING.0.lock().unwrap_or_else(|p| p.into_inner());
        while *n >= MAX_CONCURRENT {
            n = RUNNING.1.wait(n).unwrap_or_else(|p| p.into_inner());
        }
        *n += 1;
        Slot
    }
}
impl Drop for Slot {
    fn drop(&mut self) {
        let mut n = RUNNING.0.lock().unwrap_or_else(|p| p.into_inner());
        *n -= 1;
        RUNNING.1.notify_one();
    }
}

/// Returns every `(api, operation)` the code calls through `dtc`, sorted and without duplicates.
/// The code is the body of an async function, as for `run`.
///
/// Hostile input cannot take the process down: the source is capped (`MAX_SOURCE_BYTES`), bracket nesting is bounded before the
/// parser sees it (`MAX_NESTING`), and the parse and the walk run on a thread with a large explicit stack, so a panic becomes an
/// `AnalyzeError`. (A stack overflow can't be caught, which is why the stack is sized for the cap rather than trusted to the scan.)
pub fn analyze(code: &str) -> Result<Vec<(String, String)>, AnalyzeError> {
    if code.len() > MAX_SOURCE_BYTES {
        return Err(refuse(format!(
            "the code is too large (over {} KiB)",
            MAX_SOURCE_BYTES / 1024
        )));
    }
    check_nesting(code)?;
    let _slot = Slot::take();
    let code = code.to_string();
    let worker = std::thread::Builder::new()
        .name("hmcp-analyze".into())
        .stack_size(STACK_BYTES)
        .spawn(move || analyze_here(&code))
        .map_err(|_| refuse("the code couldn't be analyzed right now; try again"))?;
    match worker.join() {
        Ok(r) => r,
        Err(_) => Err(refuse("the code couldn't be analyzed")),
    }
}

fn analyze_here(code: &str) -> Result<Vec<(String, String)>, AnalyzeError> {
    let source = format!("{PREFIX}{code}\n}}");
    let allocator = Allocator::default();
    let options = ParseOptions {
        preserve_parens: false,
        ..ParseOptions::default()
    };
    let parsed = Parser::new(&allocator, &source, SourceType::script())
        .with_options(options)
        .parse();
    if let Some(first) = parsed.diagnostics.iter().next() {
        return Err(AnalyzeError {
            message: format!("syntax error: {}", first.message),
            line: None,
        });
    }
    // The wrapper must be the whole program: code that closes the wrapper early and goes on is not a function body.
    let whole = parsed.program.body.len() == 1
        && parsed.program.directives.is_empty()
        && matches!(&parsed.program.body[0], Statement::FunctionDeclaration(f) if f.span.end as usize == source.len());
    if !whole {
        return Err(AnalyzeError {
            message: "the code is not a function body".into(),
            line: None,
        });
    }
    let mut finder = Finder {
        source: &source,
        uses: BTreeSet::new(),
        error: None,
    };
    finder.visit_program(&parsed.program);
    match finder.error {
        Some(error) => Err(error),
        None => Ok(finder.uses.into_iter().collect()),
    }
}

struct Finder<'s> {
    source: &'s str,
    uses: BTreeSet<(String, String)>,
    error: Option<AnalyzeError>,
}

impl Finder<'_> {
    fn reject(&mut self, offset: u32, message: &str) {
        if self.error.is_some() {
            return;
        }
        let line = self.source.as_bytes()[..(offset as usize).min(self.source.len())]
            .iter()
            .filter(|b| **b == b'\n')
            .count() as u32
            + 1;
        self.error = Some(AnalyzeError {
            message: message.to_string(),
            line: Some(line),
        });
    }
}

/// The name a member expression reaches: `.name`, or `["name"]` with a string literal. Anything computed is `None`.
fn member_name<'e, 'a>(expr: &'e Expression<'a>) -> Option<(&'e Expression<'a>, String)> {
    match expr {
        Expression::StaticMemberExpression(m) => {
            Some((&m.object, m.property.name.as_str().to_string()))
        }
        Expression::ComputedMemberExpression(m) => match &m.expression {
            Expression::StringLiteral(s) => Some((&m.object, s.value.as_str()?.to_string())),
            _ => None,
        },
        _ => None,
    }
}

/// Matches `dtc.<api>.<operation>` exactly (the callee of a call), and nothing else.
fn dtc_call(callee: &Expression<'_>) -> Option<(String, String)> {
    let (api_expr, operation) = member_name(callee)?;
    let (root, api) = member_name(api_expr)?;
    match root {
        Expression::Identifier(id) if id.name.as_str() == "dtc" => Some((api, operation)),
        _ => None,
    }
}

impl<'a> Visit<'a> for Finder<'_> {
    fn visit_call_expression(&mut self, it: &CallExpression<'a>) {
        if let Some(pair) = dtc_call(&it.callee) {
            self.uses.insert(pair);
            // The callee is accounted for; only the arguments can hide more calls.
            for argument in &it.arguments {
                self.visit_argument(argument);
            }
            return;
        }
        walk::walk_call_expression(self, it);
    }

    fn visit_identifier_reference(&mut self, it: &IdentifierReference<'a>) {
        match it.name.as_str() {
            "dtc" => self.reject(it.span.start, "`dtc` is used in a way the analysis cannot follow: only `dtc.<api>.<operation>(...)` calls are allowed (no aliasing, computed access, passing it on or destructuring)"),
            "eval" | "Function" | "globalThis" => self.reject(it.span.start, "`eval`, `Function` and `globalThis` are not allowed"),
            _ => {}
        }
    }

    fn visit_binding_identifier(&mut self, it: &BindingIdentifier<'a>) {
        if it.name.as_str() == "dtc" {
            self.reject(it.span.start, "`dtc` cannot be redeclared or shadowed");
        }
    }

    fn visit_with_statement(&mut self, it: &WithStatement<'a>) {
        self.reject(it.span.start, "`with` is not allowed");
    }

    fn visit_import_expression(&mut self, it: &ImportExpression<'a>) {
        self.reject(it.span.start, "`import()` is not allowed");
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_scan_counts_real_nesting_and_skips_text() {
        assert!(check_nesting(&format!("return {}1{};", "[".repeat(200), "]".repeat(200))).is_ok());
        assert!(
            check_nesting(&format!("return {}1{};", "[".repeat(201), "]".repeat(201))).is_err()
        );
        assert!(check_nesting(&format!(
            "return {}1{};",
            "`${".repeat(150),
            "}`".repeat(150)
        ))
        .is_ok());
        assert!(check_nesting(&format!(
            "return {}1{};",
            "`${".repeat(250),
            "}`".repeat(250)
        ))
        .is_err());
        assert!(check_nesting(&format!(
            "return '{}' + /[[[[{}/;",
            "[".repeat(500),
            "(".repeat(500)
        ))
        .is_ok());
    }

    #[test]
    fn the_scan_can_be_fooled_which_is_why_the_stack_is_the_guarantee() {
        // `return /"/;` reads as division then a string to the closing quote, hiding what is between.
        let evasive = format!(
            "return /\"/; {}1{}; \"x\";",
            "[".repeat(5000),
            "]".repeat(5000)
        );
        assert!(
            check_nesting(&evasive).is_ok(),
            "if the scan got better, the integration test for the stack needs another evasion"
        );
    }
}
