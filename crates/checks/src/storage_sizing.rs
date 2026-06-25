use crate::util::contractimpl_functions;
use crate::{Check, Finding, Severity};
use proc_macro2::LineColumn;
use syn::spanned::Spanned;
use syn::visit::{self, Visit};
use syn::{Expr, ExprMethodCall, File};

const CHECK_NAME: &str = "large-data-in-instance-storage";

const LARGE_TYPE_HINTS: &[&str] = &[
    "Vec",
    "Map",
    "vec",
    "map",
];

pub struct LargeDataInInstanceStorageCheck;

impl Check for LargeDataInInstanceStorageCheck {
    fn name(&self) -> &str {
        CHECK_NAME
    }

    fn run(&self, file: &File, source: &str) -> Vec<Finding> {
        let mut out = Vec::new();
        for method in contractimpl_functions(file) {
            let fn_name = method.sig.ident.to_string();
            let mut v = StorageSizingVisitor {
                fn_name: fn_name.clone(),
                source,
                out: &mut out,
            };
            v.visit_block(&method.block);
        }
        out
    }
}

fn receiver_chain_contains_storage(expr: &Expr) -> bool {
    match expr {
        Expr::MethodCall(m) => {
            if m.method == "storage" {
                return true;
            }
            receiver_chain_contains_storage(&m.receiver)
        }
        Expr::Field(f) => receiver_chain_contains_storage(&f.base),
        _ => false,
    }
}

fn receiver_chain_contains_instance(expr: &Expr) -> bool {
    match expr {
        Expr::MethodCall(m) => {
            if m.method == "instance" {
                return true;
            }
            receiver_chain_contains_instance(&m.receiver)
        }
        Expr::Field(f) => receiver_chain_contains_instance(&f.base),
        _ => false,
    }
}

fn is_instance_set_call(m: &ExprMethodCall) -> bool {
    m.method == "set" && {
        let rcvr = &m.receiver;
        receiver_chain_contains_storage(rcvr) && receiver_chain_contains_instance(rcvr)
    }
}

fn linecol_to_byte_offset(source: &str, lc: LineColumn) -> Option<usize> {
    let mut line = 1;
    let mut col = 0;
    for (i, c) in source.char_indices() {
        if line == lc.line && col == lc.column {
            return Some(i);
        }
        if c == '\n' {
            line += 1;
            col = 0;
        } else {
            col += 1;
        }
    }
    None
}

fn extract_span_text<'a>(source: &'a str, start: LineColumn, end: LineColumn) -> Option<&'a str> {
    let lo = linecol_to_byte_offset(source, start)?;
    let hi = linecol_to_byte_offset(source, end)?;
    if lo > hi || hi > source.len() {
        return None;
    }
    Some(&source[lo..hi])
}

fn value_suggests_large_type(source: &str, call: &ExprMethodCall) -> bool {
    if call.args.len() < 2 {
        return false;
    }
    let value_arg = &call.args[1];
    let span = value_arg.span();
    let Some(text) = extract_span_text(source, span.start(), span.end()) else {
        return false;
    };
    LARGE_TYPE_HINTS
        .iter()
        .any(|hint| text.contains(hint))
}

struct StorageSizingVisitor<'a> {
    fn_name: String,
    source: &'a str,
    out: &'a mut Vec<Finding>,
}

impl Visit<'_> for StorageSizingVisitor<'_> {
    fn visit_expr_method_call(&mut self, i: &ExprMethodCall) {
        if is_instance_set_call(i) && value_suggests_large_type(self.source, i) {
            self.out.push(Finding {
                check_name: CHECK_NAME.to_string(),
                severity: Severity::Low,
                file_path: String::new(),
                line: i.span().start().line,
                function_name: self.fn_name.clone(),
                description: format!(
                    "`instance().set(…)` in `{}` stores a value that looks like a large data \
                     structure (Vec/Map). Instance storage is loaded on every invocation; \
                     prefer persistent or temporary storage for large collections.",
                    self.fn_name
                ),
            });
        }
        visit::visit_expr_method_call(self, i);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Check;
    use syn::parse_file;

    #[test]
    fn flags_vec_arg_in_instance_set() -> Result<(), syn::Error> {
        let src = r#"
use soroban_sdk::{contractimpl, Env, Symbol, Vec};

pub struct C;

#[contractimpl]
impl C {
    pub fn store(env: Env, items: Vec<i128>) {
        env.storage().instance().set(&Symbol::new(&env, "items"), &items);
    }
}
"#;
        let file = parse_file(src)?;
        let hits = LargeDataInInstanceStorageCheck.run(&file, src);
        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0].severity, Severity::Low);
        assert_eq!(hits[0].function_name, "store");
        Ok(())
    }

    #[test]
    fn flags_vec_literal_in_instance_set() -> Result<(), syn::Error> {
        let src = r#"
use soroban_sdk::{contractimpl, vec, Env, Symbol};

pub struct C;

#[contractimpl]
impl C {
    pub fn store(env: Env) {
        let items = vec![&env, 1i128, 2i128, 3i128];
        env.storage().instance().set(&Symbol::new(&env, "items"), &items);
    }
}
"#;
        let file = parse_file(src)?;
        let hits = LargeDataInInstanceStorageCheck.run(&file, src);
        assert_eq!(hits.len(), 1);
        Ok(())
    }

    #[test]
    fn flags_map_arg_in_instance_set() -> Result<(), syn::Error> {
        let src = r#"
use soroban_sdk::{contractimpl, Env, Map, Symbol};

pub struct C;

#[contractimpl]
impl C {
    pub fn store(env: Env, data: Map<String, i128>) {
        env.storage().instance().set(&Symbol::new(&env, "data"), &data);
    }
}
"#;
        let file = parse_file(src)?;
        let hits = LargeDataInInstanceStorageCheck.run(&file, src);
        assert_eq!(hits.len(), 1);
        Ok(())
    }

    #[test]
    fn ignores_primitive_arg_in_instance_set() -> Result<(), syn::Error> {
        let src = r#"
use soroban_sdk::{contractimpl, Env, Symbol};

pub struct C;

#[contractimpl]
impl C {
    pub fn store(env: Env, amount: i128) {
        env.storage().instance().set(&Symbol::new(&env, "bal"), &amount);
    }
}
"#;
        let file = parse_file(src)?;
        let hits = LargeDataInInstanceStorageCheck.run(&file, src);
        assert!(hits.is_empty());
        Ok(())
    }

    #[test]
    fn ignores_persistent_set() -> Result<(), syn::Error> {
        let src = r#"
use soroban_sdk::{contractimpl, Env, Symbol, Vec};

pub struct C;

#[contractimpl]
impl C {
    pub fn store(env: Env, items: Vec<i128>) {
        env.storage().persistent().set(&Symbol::new(&env, "items"), &items);
    }
}
"#;
        let file = parse_file(src)?;
        let hits = LargeDataInInstanceStorageCheck.run(&file, src);
        assert!(hits.is_empty());
        Ok(())
    }
}
