# Checks reference

This document describes what each Soroban Guard Core check looks for and why it matters.

---

## `missing-require-auth` (High)

**Status:** Phase 1

**What it detects**

In an `impl` block marked with `#[contractimpl]` or `#[soroban_sdk::contractimpl]`, any function whose body:

1. Performs a storage mutation through `env.storage()` (heuristic: method calls `set`, `remove`, `extend_ttl`, `bump`, or `append` on a receiver chain that includes `.storage()`), and  
2. Never calls `env.require_auth()` (parameter name **`env`**: `env.require_auth()`).

**Why it matters**

Contract state updates should be gated. This rule only recognizes `env.require_auth()`, not `user.require_auth()` or `env.require_auth_for_args()`.

**Limitations**

- Only the `Env` binding named `env` counts.
- Static analysis cannot see auth hidden in helpers.

**Fixture:** `test-contracts/vulnerable/`, `test-contracts/safe/`

---

## `unchecked-arithmetic` (Medium)

**Status:** Phase 2

**What it detects**

Inside `#[contractimpl]` methods:

- Binary `+`, `-`, `*` where **both** sides are not integer/string literals (so `1 + 2` is ignored, `a + b` is flagged).
- Compound `+=`, `-=`, `*=` (syn 2 represents these as `ExprBinary` with `AddAssign` / `SubAssign` / `MulAssign`).

**Why it matters**

Wrapping arithmetic on `i128` / `u128` amounts can silently overflow. Prefer `checked_*` or `saturating_*` for token math.

**Limitations**

- May flag harmless loop indices; review context.
- Does not analyze types; it is syntactic.

**Fixture:** `test-contracts/arithmetic-vulnerable/`, `test-contracts/arithmetic-safe/`

---

## `unprotected-admin` (High)

**Status:** Phase 2

**What it detects**

Public (`pub fn`) methods in `#[contractimpl]` whose name **exactly matches** a built-in list of sensitive entrypoints (e.g. `set_owner`, `pause`, `migrate`, `upgrade`, … — see `SENSITIVE_NAMES` in `crates/checks/src/admin.rs`), and whose body contains **no** call to `require_auth` or `require_auth_for_args` on any receiver.

**Why it matters**

Names like `set_owner` strongly suggest privilege; without any auth call the scanner treats the entrypoint as world-callable.

**Limitations**

- Name allowlist only; extend the list as your org sees fit.
- Any `require_auth` / `require_auth_for_args` anywhere in the body clears the finding (no dataflow).

**Fixture:** `test-contracts/admin-vulnerable/`, `test-contracts/admin-safe/`

---

## `unsafe-storage-patterns` (Medium)

**Status:** Phase 2

**What it detects**

1. **Temporary storage writes** — `env.storage().temporary()` in the receiver chain of a storage mutation (`set`, `remove`, `extend_ttl`, `bump`, `append`).
2. **Dynamic `Symbol::new` keys** — `Symbol::new(&env, …)` where the second argument is **not** a string literal (e.g. derived from a parameter). Literal second args like `Symbol::new(&env, "fixed")` are ignored.

**Why it matters**

- Temporary data expires with TTL; it is easy to misuse for long-lived balances or ownership.
- Caller-derived symbol strings are easier to enumerate or collide than fixed `symbol_short!` keys.

**Limitations**

- Does not analyze `symbol_short!(...)` macros beyond normal parsing.
- `Symbol::new` with a `const` or macro-expanded literal may still be flagged if it is not a `syn::Lit::Str`.

**Fixture:** `test-contracts/storage-vulnerable/`, `test-contracts/storage-safe/`

---

## `public-constructor` (High)

**Status:** Phase 3

**What it detects**

Public functions in `#[contractimpl]` blocks named `initialize`, `init`, `setup`, or `bootstrap` that write to instance storage without first checking whether the contract has already been initialised. A proper guard checks `env.storage().instance().has(&key)` before writing.

**Why it matters**

A constructor that can be called by anyone after deploy allows an attacker to overwrite the stored owner/admin, effectively taking control of the contract.

**Limitations**

- Only recognises `instance().has(…)` anywhere in the body as a guard; it does not verify the guard is reached before every write.
- Only flags the four common names listed above.

---

## `large-data-in-instance-storage` (Low)

**Status:** Phase 3

**What it detects**

Calls to `env.storage().instance().set(…)` where the value argument's source text contains `Vec`, `Map`, `vec`, or `map` — hinting at a large collection being stored in instance storage.

**Why it matters**

Instance storage is deserialised on every contract invocation. Storing large vectors or maps there makes every call expensive. Prefer `env.storage().persistent()` or `env.storage().temporary()` for collections.

**Limitations**

- Heuristic based on type-name mentions in the source; may miss indirect uses or flag false positives.
- Does not evaluate the actual size of the data.

---

## Configuration: `soroban-guard.toml`

**Status:** Phase 3

You can extend the behaviour of configurable checks by placing a `soroban-guard.toml` file in the scan root directory.

### Fields

| Field | Type | Applies to | Description |
|-------|------|------------|-------------|
| `extra_sensitive_names` | `string[]` | `unprotected-admin` | Additional function names (snake_case) treated as privileged admin entrypoints. Merged with the built-in `SENSITIVE_NAMES` list. |

### Example

```toml
# soroban-guard.toml
extra_sensitive_names = [
    "set_controller",
    "update_params",
    "set_paused",
]
```
