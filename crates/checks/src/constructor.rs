use crate::util::contractimpl_functions;
use crate::{Check, Finding, Severity};
use syn::spanned::Spanned;
use syn::visit::{self, Visit};
use syn::{Expr, ExprMethodCall, File, Visibility};

const CHECK_NAME: &str = "public-constructor";

const CONSTRUCTOR_NAMES: &[&str] = &["initialize", "init", "setup", "bootstrap"];

pub struct PublicConstructorCheck;

impl Check for PublicConstructorCheck {
    fn name(&self) -> &str {
        CHECK_NAME
    }

    fn run(&self, file: &File, _source: &str) -> Vec<Finding> {
        let mut out = Vec::new();
        for method in contractimpl_functions(file) {
            if !matches!(method.vis, Visibility::Public(_)) {
                continue;
            }
            let name = method.sig.ident.to_string();
            if !CONSTRUCTOR_NAMES.contains(&name.as_str()) {
                continue;
            }
            let mut scan = ConstructorScan::default();
            scan.visit_block(&method.block);
            if !scan.has_instance_set || scan.has_initialized_guard {
                continue;
            }
            let line = method.sig.fn_token.span().start().line;
            out.push(Finding {
                check_name: CHECK_NAME.to_string(),
                severity: Severity::High,
                file_path: String::new(),
                line,
                function_name: name.clone(),
                description: format!(
                    "Public function `{name}` is a constructor-like entrypoint that writes to \
                     instance storage without checking whether the contract is already \
                     initialized. Anyone may re-initialize the contract after deploy, \
                     potentially overwriting the owner or admin."
                ),
            });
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

fn is_instance_has_call(m: &ExprMethodCall) -> bool {
    m.method == "has" && {
        let rcvr = &m.receiver;
        receiver_chain_contains_storage(rcvr) && receiver_chain_contains_instance(rcvr)
    }
}

#[derive(Default)]
struct ConstructorScan {
    has_instance_set: bool,
    has_initialized_guard: bool,
}

impl<'ast> Visit<'ast> for ConstructorScan {
    fn visit_expr_method_call(&mut self, i: &'ast ExprMethodCall) {
        if is_instance_set_call(i) {
            self.has_instance_set = true;
        }
        if is_instance_has_call(i) {
            self.has_initialized_guard = true;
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
    fn flags_initialize_without_guard() -> Result<(), syn::Error> {
        let file = parse_file(
            r#"
use soroban_sdk::{contractimpl, Address, Env, Symbol};

pub struct C;

#[contractimpl]
impl C {
    pub fn initialize(env: Env, admin: Address) {
        env.storage().instance().set(&Symbol::new(&env, "Admin"), &admin);
    }
}
"#,
        )?;
        let hits = PublicConstructorCheck.run(&file, "");
        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0].severity, Severity::High);
        assert_eq!(hits[0].function_name, "initialize");
        Ok(())
    }

    #[test]
    fn flags_init_without_guard() -> Result<(), syn::Error> {
        let file = parse_file(
            r#"
use soroban_sdk::{contractimpl, Address, Env, Symbol};

pub struct C;

#[contractimpl]
impl C {
    pub fn init(env: Env, admin: Address) {
        env.storage().instance().set(&Symbol::new(&env, "Owner"), &admin);
    }
}
"#,
        )?;
        let hits = PublicConstructorCheck.run(&file, "");
        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0].function_name, "init");
        Ok(())
    }

    #[test]
    fn passes_when_guard_present() -> Result<(), syn::Error> {
        let file = parse_file(
            r#"
use soroban_sdk::{contractimpl, Address, Env, Symbol};

pub struct C;

#[contractimpl]
impl C {
    pub fn initialize(env: Env, admin: Address) {
        if env.storage().instance().has(&Symbol::new(&env, "Admin")) {
            panic!("already initialized");
        }
        env.storage().instance().set(&Symbol::new(&env, "Admin"), &admin);
    }
}
"#,
        )?;
        let hits = PublicConstructorCheck.run(&file, "");
        assert!(hits.is_empty());
        Ok(())
    }

    #[test]
    fn ignores_private_init() -> Result<(), syn::Error> {
        let file = parse_file(
            r#"
use soroban_sdk::{contractimpl, Address, Env, Symbol};

pub struct C;

#[contractimpl]
impl C {
    fn initialize(env: Env, admin: Address) {
        env.storage().instance().set(&Symbol::new(&env, "Admin"), &admin);
    }
}
"#,
        )?;
        let hits = PublicConstructorCheck.run(&file, "");
        assert!(hits.is_empty());
        Ok(())
    }

    #[test]
    fn ignores_unrelated_public_fn() -> Result<(), syn::Error> {
        let file = parse_file(
            r#"
use soroban_sdk::{contractimpl, Env};

pub struct C;

#[contractimpl]
impl C {
    pub fn hello(env: Env) {
        let _ = env;
    }
}
"#,
        )?;
        let hits = PublicConstructorCheck.run(&file, "");
        assert!(hits.is_empty());
        Ok(())
    }

    #[test]
    fn flags_setup_without_guard() -> Result<(), syn::Error> {
        let file = parse_file(
            r#"
use soroban_sdk::{contractimpl, Address, Env, Symbol};

pub struct C;

#[contractimpl]
impl C {
    pub fn setup(env: Env, admin: Address) {
        env.storage().instance().set(&Symbol::new(&env, "Admin"), &admin);
    }
}
"#,
        )?;
        let hits = PublicConstructorCheck.run(&file, "");
        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0].function_name, "setup");
        Ok(())
    }

    #[test]
    fn flags_bootstrap_without_guard() -> Result<(), syn::Error> {
        let file = parse_file(
            r#"
use soroban_sdk::{contractimpl, Address, Env, Symbol};

pub struct C;

#[contractimpl]
impl C {
    pub fn bootstrap(env: Env, admin: Address) {
        env.storage().instance().set(&Symbol::new(&env, "Admin"), &admin);
    }
}
"#,
        )?;
        let hits = PublicConstructorCheck.run(&file, "");
        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0].function_name, "bootstrap");
        Ok(())
    }
}
