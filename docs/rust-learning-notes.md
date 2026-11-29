# Rust Learning Notes — building Themis

> Written while the project was still called `assinador`; crate names and
> paths below were updated to `themis-icp` / `themis-icp-server` (see the last
> section on renaming a crate).

Running notes captured while building this crate, one section per implementation
task. The goal is to learn Rust through real code, so each section explains the
Rust-specific reasoning behind what we wrote.

---

## Task 1 — Workspace + config/error scaffold

### Crate vs. workspace
- A **crate** is Rust's unit of compilation: one library *or* one binary.
- A **workspace** is a set of crates sharing one `Cargo.lock` and one `target/`
  build dir. We use one so the lib and (later) the server build together with
  locked-in-step dependency versions.
- `Cargo.toml` is the manifest (like `package.json` / `pyproject.toml`).

### `workspace.dependencies`
Declare a version once at the workspace root, then write `serde.workspace = true`
in each crate. No version drift between crates.

### `#[derive(...)]` — derive macros
Ask the compiler to generate trait impls instead of hand-writing them:
- `Debug` → printable with `{:?}` (diagnostics/tests).
- `Clone` → adds `.clone()` for an explicit deep copy. Rust never deep-copies
  heap data implicitly; you opt in.
- `Error` (from `thiserror`) → wires up `std::error::Error`.

### `thiserror` and `#[error("...")]`
Each enum variant gets a `Display` string. `{0}` interpolates the variant's
first field, so `BadRequest("x")` displays as just `x`. `.to_string()` uses this.

### Enums are sum types
`SigningError` is *exactly one of* its variants; variants can carry data
(`ConfigError(String)`) or not (`Unauthorized`). When you `match`, the compiler
forces you to handle every variant — error handling is exhaustive, not hopeful.

### `Result<T, E>`, `?`, `map_err`, closures
- Fallible functions return `Result<T, E>` — `Ok(v)` or `Err(e)`. No exceptions.
- `?` = early-return-on-error: if `Err`, return it now; if `Ok`, unwrap and
  continue. One character.
- `.map_err(|e| ...)` converts one error type into another. `|e| ...` is a
  closure (lambda); `|_|` ignores the argument.

### Struct literal + `Self`
`Ok(Self { base_url, client_id, client_secret })` — `Self` is the type being
`impl`'d. Field shorthand works when locals share the field names.

### Module wiring
- `pub mod config;` → "there is a file `config.rs`; expose it as a module."
- `pub use config::VidaasConfig;` → re-export at crate root, so users write
  `themis_icp::VidaasConfig`.
- `use crate::error::SigningError;` → import; `crate::` is this crate's root.

### `#[cfg(test)] mod tests`
Conditional compilation — the test module only exists during `cargo test`, never
in the shipped build. `use super::*;` pulls in the parent module's items.
`matches!(value, Pattern)` returns a bool for "does this match this variant?".

### Footgun noted
`std::env::remove_var` is unsafe across threads; Cargo runs tests in parallel by
default, so env-var tests are a known hazard.

---

## Task 2 — PKCE (verifier + S256 challenge)

### What PKCE is
Stops an attacker who steals an authorization `code` from using it. Generate a
random secret (`verifier`), send only `SHA256(verifier)` (the `challenge`) when
starting auth, and reveal the `verifier` only at the final token exchange. The
server checks they match.

### Byte strings and slices
- `b"ABC...~"` is a *byte string literal*: `&[u8; 65]`, annotated as `&[u8]` (a
  *slice* = a view into bytes whose length isn't known at compile time).
- `const CHARSET` is baked into the binary at compile time.
- We index ASCII *bytes* (cheap) rather than `char`s.

### Iterator chains
```rust
(0..43)                          // Range, an Iterator yielding 0..=42
    .map(|_| { ... a char ... }) // transform each item; |_| ignores the counter
    .collect()                   // consume into a collection
```
`.collect()` is polymorphic — it builds whatever the return type demands (here a
`String` from `char`s). Idiomatic Rust: lazy iterator → collect, no manual loop.

### `as` casts
`CHARSET[idx] as char` — `as` is an explicit primitive cast (`u8` → `char`),
safe here because charset bytes are valid ASCII.

### Immutable by default
`let mut rng` — variables are immutable unless you write `mut`. `gen_range`
mutates RNG state, so it needs `mut`. The compiler makes you announce mutation.

### Traits unlock methods via `use`
`gen_range` lives on the `Rng` trait; `new/update/finalize` on the `Digest`
trait. **A trait's methods are callable only if the trait is in scope.** That's
why we `use rand::Rng;` and `use sha2::Digest;` even though we never name them —
importing the trait turns on its methods. Classic newcomer gotcha.

### Hashing flow
`Sha256::new()` → `update(data)` (repeatable) → `finalize()` (digest bytes), then
`URL_SAFE_NO_PAD.encode(...)` (the `Engine` trait provides `.encode`).

### Visibility granularity
`generate_code_verifier` is `pub` (public API). `generate_pkce_challenge` is
`pub(crate)` (internal to this crate only). Rust has `pub`, `pub(crate)`,
`pub(super)`, and private (default).

### Testing against a spec
`challenge_matches_known_vector` checks our output against the official RFC 7636
Appendix B vector. Passing proves the hash + base64url encoding is byte-exact —
the kind of thing that's otherwise silently wrong.

---

## Task 3 — Low-level `VidaasClient` (client token + user discovery)

### `async` / `.await`
Network calls don't block a thread. An `async fn` returns a **future** — a value
representing "work not finished yet." `.await` pauses the function until the
future resolves, letting the runtime do other work meanwhile. Futures are
**lazy**: nothing runs until something `.await`s them. `#[tokio::test]` provides
the async runtime that drives our test futures to completion.

### serde derive
- `#[derive(Serialize)]` → struct becomes JSON we send (the request bodies).
- `#[derive(Deserialize)]` → JSON we receive becomes a struct (the responses).
- `response.json().await` parses the body into whatever type the binding asks
  for (`let token: TokenResponse = ...`). Type inference drives the parse target.

### `&self` borrowing
Methods take `&self` — a shared, read-only **borrow**. The caller keeps
ownership; the method only reads. Because no method needs exclusive (`&mut`)
access, many can run concurrently behind a shared `Arc` later. This is the
ownership/borrowing model: at any time you have either many shared readers
(`&T`) or exactly one writer (`&mut T`), enforced at compile time.

### Why no client-token cache
`rx` builds a fresh client per call; we mirror that by fetching the client token
inline in each method that needs it. The payoff: every method is `&self` (not
`&mut self`), so `VidaasClient` is trivially `Send + Sync` and shareable.

### `reqwest` builder pattern
`self.client.post(url).bearer_auth(t).json(&body).send().await` chains builder
methods, each returning the builder, until `.send()` fires the request. `.form(&[
(k, v), ... ])` sends `application/x-www-form-urlencoded` (OAuth token endpoints
want forms, not JSON).

### `.clone()` where we hand off owned data
`self.config.client_id.clone()` — the request struct owns its `String` fields, so
we clone out of the borrowed `&self`. We *could* restructure to borrow, but
cloning a short credential string is cheap and clearer.

### `&str` vs `String`
- `String` = owned, growable, heap-allocated text.
- `&str` = a borrowed view into text you don't own.
Take `&str` in parameters (`cpf: &str`) to accept either without forcing a copy;
store/return `String` when you need ownership.

### The dead-code lint as truth-teller
`expires_in` warns "never read" right now because only `access_token` is used so
far. It's not noise — it's accurate. The warning disappears in Task 5 when
`exchange_code` reads `expires_in`. Rust warns about genuinely unused code.

### `#[allow(dead_code)]`
On `token_type` we suppress the lint deliberately: the field documents the JSON
shape and helps deserialization clarity even though we never read it.

### Testing with `wiremock`
`MockServer::start()` spins up a real local HTTP server on a random port. We
`Mock::given(method("POST")).and(path("/...")).respond_with(...)` to script
responses, point our client's `base_url` at `server.uri()`, and assert on real
HTTP round-trips — no network, fully deterministic.

---

## Task 4 — Push authorization + polling

### `Option<T>` — Rust's type-safe "nullable"
A value is either `Some(x)` or `None`; **there is no `null`**. `authorization_token:
Option<String>` is absent (`None`) until the user approves, then `Some("tok")`.
The compiler forces you to handle the `None` case, so "forgot to null-check"
bugs don't compile. Helpers: `.is_none()`, `.as_deref()` (turns
`Option<String>` into `Option<&str>` for easy comparison with `Some("tok")`).

### serde field renaming
VIDaaS sends camelCase (`authorizationToken`); Rust convention is snake_case
(`authorization_token`). `#[serde(rename = "authorizationToken")]` maps the JSON
key to the Rust field, so the wire format and our code each stay idiomatic.

### Returning a tuple
`poll_authentication` returns `(PollAuthResponse, u16)`. A **tuple** is an
anonymous, fixed-size group of values — great for a one-off "two things" return
without defining a named struct. Destructure with `let (body, status) = ...`.

### `match` on status codes (exhaustive, with `_`)
```rust
match status {
    200 => { ... }
    304 => { ... }
    _   => Err(...),   // catch-all; required because integers have many values
}
```
`match` must cover every possibility; `_` is the wildcard arm. The compiler
won't let you forget a case (for an enum it would name the missing variants).

### String parsing as `Option`, not sentinels
`text.strip_prefix("code=")` returns `Option<&str>` — `Some(rest)` if the prefix
matched, `None` otherwise. We chain:
```rust
text.strip_prefix("code=")          // Option<&str>
    .map(|c| c.to_string())          // Option<String> — transform the Some, leave None
    .ok_or_else(|| SigningError::...) // Option<T> -> Result<T, E>: Some->Ok, None->Err
```
`ok_or_else` takes a closure that builds the error only when needed (vs `ok_or`
which eagerly builds it). This "convert absence into a typed error" pattern is
everywhere in Rust.

### `unwrap_or_else` for fallback values
`response.text().await.unwrap_or_else(|_| "Unknown error".to_string())` — if
reading the body errors, substitute a default instead of propagating. Use this
when you genuinely want a fallback, not a `?` early return.

### Inline format args
`format!("Push authorization failed: {status} - {body}")` — recent Rust lets you
name variables directly inside `{}` instead of positional `{}` + trailing args.

---

## Task 5 — Code exchange + batch signing

### `Vec<T>` — growable heap array
`Vec<DocumentForSignature>` is like Python's `list`/Java's `ArrayList`. Owned and
heap-allocated. `.is_empty()`, `.len()`, indexing `vec[0]`. `vec![]` is the
empty-vec macro.

### serde attributes for shaping JSON
- `#[serde(skip_serializing_if = "Option::is_none")]` on `pdf_signature_page`:
  when serializing (sending), omit the field entirely if it's `None`. Keeps the
  request body clean and matches what VIDaaS expects.
- `#[serde(default)]` on `file_base64_signed`: when deserializing (receiving), if
  the field is missing, fall back to the type's `Default` (empty `String`)
  instead of failing the parse. Defensive against responses that omit it.

### Guard clause + early `return`
```rust
if documents.is_empty() {
    return Err(SigningError::ValidationError("...".to_string()));
}
```
Validate inputs up front and bail with an explicit `return Err(...)`. Note: most
Rust functions end with a *tail expression* (no `return`, no `;`), but an early
exit in the middle needs the explicit `return` keyword.

### `if/else` is an expression
```rust
if body.len() < 100 { body } else { "See logs for details".to_string() }
```
Rust's `if/else` *evaluates to a value*, so we use it inline as a `format!`
argument. Both branches must produce the same type (`String` here). This replaces
the ternary `?:` operator other languages have.

### Ownership move into the request
`let request = SignatureRequest { hashes: documents };` — `documents` is **moved**
into the struct (not copied). After this line you can no longer use `documents`;
ownership transferred. That's fine because we computed `doc_ids`/length checks
*before* moving (in the adapter, Task 7) — order matters under move semantics.

### Trait bounds surface in surprising places
`.unwrap_err()` requires the `Ok` type to implement `Debug` (so it can print the
unexpected value if it has to panic). That's why the empty-list test forced us to
add `Debug` to `SignatureResponse`/`SignatureResult`. Lesson: a method can demand
traits on a type parameter you didn't think about; the compiler tells you exactly
which trait and where to add it.

---

## Task 6 — The signing port (trait + DTOs)

### A `trait` is an interface
A trait declares methods a type promises to provide. It's Rust's polymorphism
mechanism — **no class inheritance**. Any type can implement any trait. Here
`DocumentSigningPort` defines `sign_documents` + `provider_name`; `VidaasSigner`
(Task 9) will implement it, and a hypothetical SafeWeb signer could implement the
same trait so callers swap providers without code changes.

### Supertraits: `: Send + Sync`
`pub trait DocumentSigningPort: Send + Sync` means "every implementor must also be
`Send` and `Sync`."
- `Send` = safe to **move** to another thread.
- `Sync` = safe to **share** (`&T`) across threads.
These are *auto traits* the compiler derives automatically when all fields
qualify. We require them because the async runtime (tokio) schedules tasks across
a thread pool, so a trait object used in async code must be thread-safe.

### `#[async_trait]`
Plain Rust traits have limited support for `async fn` methods, so the
`async-trait` crate rewrites an async trait method into one returning a boxed
future (`Pin<Box<dyn Future>>`). You annotate both the trait and every `impl`
with `#[async_trait]`. Slight allocation cost, but it's the standard pattern for
async traits today.

### Manual `Display` vs derived
`SigningError` got `Display` for free via `thiserror`'s `#[error("...")]`. Here we
hand-write it to see the machinery:
```rust
impl std::fmt::Display for DocumentSigningError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self { Self::ProviderError(msg) => write!(f, "...: {msg}"), ... }
    }
}
```
`write!(f, ...)` writes into the provided formatter buffer (not stdout). `Display`
is what `.to_string()` and `{}` use. `impl std::error::Error for ... {}` — an
empty impl; the trait's methods all have defaults, we just opt into the marker so
the type counts as a "real error."

### `&'static str` return
`fn provider_name(&self) -> &'static str` — `'static` is a **lifetime**: this
string reference lives for the entire program (it's a string literal baked into
the binary, like `"VIDaaS"`). Returning `&'static str` avoids allocating a
`String` for a constant. First taste of explicit lifetimes.

---

## Task 7 — VIDaaS signing adapter

### `Arc<T>` — shared ownership across threads
**A**tomically **R**eference-**C**ounted pointer. Lets multiple owners share one
heap value; the value is dropped when the last `Arc` goes away. The adapter holds
`Arc<VidaasClient>`, and the signer (Task 9) will hold another `Arc` to the *same*
client. `arc.clone()` is cheap — it bumps an atomic counter, it does NOT copy the
client. Contrast `Rc<T>` (single-thread, non-atomic, faster) — we need `Arc`
because async tasks cross threads.

### Implementing the trait
```rust
#[async_trait]
impl DocumentSigningPort for VidaasSigningAdapter { ... }
```
This is where we fulfill the contract from Task 6. The `impl Trait for Type`
syntax is how a type "becomes a" `DocumentSigningPort`. Both the trait and this
impl carry `#[async_trait]`.

### Associated functions vs methods
`Self::prepare_document(doc)` has no `self` parameter — it's an **associated
function** (like a static method), called on the type. `self.client.sign_documents(...)`
is a **method** (takes `&self`). `documents.iter().map(Self::prepare_document)`
passes the associated function as a value — functions are first-class.

### `.iter()` vs `.into_iter()`
`documents.iter()` yields `&UnsignedDocument` (borrows; the `Vec` stays usable
afterward). We borrow here because we still need `documents` later (for `.len()`).
`.into_iter()` would consume and yield owned values. Choosing borrow-vs-consume is
a constant Rust decision driven by what you need afterward.

### Slice indexing + byte-literal comparison
`signed_bytes.len() < 4 || &signed_bytes[0..4] != b"%PDF"` validates the PDF
magic number. `&signed_bytes[0..4]` is a sub-slice (the first 4 bytes); `b"%PDF"`
is a 4-byte literal. The `len() < 4` check comes first because indexing `[0..4]`
on a shorter slice would **panic** — short-circuit `||` guards against it.

### `.find()` → `Option` → `.ok_or_else()`
```rust
response.signatures.iter()
    .find(|s| &s.id == expected_id)   // Option<&SignatureResult>
    .ok_or_else(|| DocumentSigningError::ProviderError(...))?  // -> Result, then ?
```
We match signatures back to inputs **by id** rather than trusting array order —
defensive against a provider reordering the batch. `Vec::with_capacity(n)`
pre-allocates so the push loop never reallocates.

### The `Debug` lesson, again
`.unwrap_err()` in the test forced `SignedDocument: Debug` (hence `Vec<SignedDocument>:
Debug`). The compiler printed the exact `#[derive(Debug)]` to add and where. Same
pattern as Task 5 — internalize it: **test ergonomics (`unwrap`, `assert_eq`)
often dictate which derives your types need.**

---

## Task 8 — Signing dispatcher

### Trait objects: `dyn Trait`
`Arc<dyn DocumentSigningPort>` stores a value whose concrete type is **erased** —
we know only that it implements the trait. This enables **dynamic dispatch**: a
hidden vtable pointer routes `.sign_documents()` to the actual implementation at
runtime. So `get_signer("vidaas")` can hand back *any* signer behind the trait.

### Static vs dynamic dispatch
- **Static** (e.g. `Self::prepare_document`, generics `<T: Trait>`): the compiler
  knows the exact type and inlines the call. Zero runtime cost, larger binary.
- **Dynamic** (`dyn Trait`): one indirection through a vtable; type chosen at
  runtime. Tiny cost, but flexible — needed when the set of types isn't known at
  the call site. The dispatcher *is* that "choose at runtime" point.

### Why `Arc<dyn ...>` and not `Box<dyn ...>`
`Box<dyn T>` = single owner on the heap. `Arc<dyn T>` = shared owner. We use `Arc`
because the same signer may be referenced from multiple places (dispatcher,
callers) and across threads.

### Returning a borrow: `-> Result<&Arc<dyn ...>, E>`
`get_signer` returns a **reference** into the dispatcher (`&self.vidaas`), not a
clone. The caller borrows it for as long as the dispatcher lives. Cheap, and the
borrow checker guarantees the dispatcher outlives the returned reference.

### Tuple struct + testing via a stub
`struct StubSigner(&'static str);` is a **tuple struct** — fields by position, not
name; accessed as `self.0`. In the test we implement the trait for this fake,
returning canned data. This is the real payoff of trait-based design: we test the
dispatcher with zero network, zero VIDaaS — just a stand-in that satisfies the
contract. Note `match` used as an assertion: an unexpected arm calls `panic!` to
fail the test (we can't `unwrap_err` here because `&Arc<dyn Trait>` isn't `Debug`).

---

## Task 9 — `VidaasSigner` facade (the full flow)

### Composition over inheritance
`VidaasSigner` *has-a* `Arc<VidaasClient>` and *has-a* `VidaasSigningAdapter`
(which holds a `.clone()` of the same `Arc`, so both share one client). Rust has
no class inheritance — you build bigger behavior by **composing** smaller pieces
and delegating to them. This is the recommended design everywhere in Rust.

### A small enum as a return type
`pub enum Approval { Pending, Approved }` — instead of returning a bare `bool` or
a raw HTTP status, we return a self-documenting type. Callers `match` on it and
the meaning is obvious. Cheap to define, much clearer API.

### Delegation impl
```rust
#[async_trait]
impl DocumentSigningPort for VidaasSigner {
    async fn sign_documents(&self, token, docs) -> ... {
        self.adapter.sign_documents(token, docs).await   // just forward
    }
}
```
The signer *is-a* `DocumentSigningPort` (so it slots into the dispatcher and any
trait-based caller), but the actual work lives in the adapter. Thin forwarding
wrappers like this are idiomatic and keep responsibilities separated.

### The exchange code (corrected by a live test — see Task 14)
`exchange(authorization_token, verifier)` passes the **`authorization_token`
returned by polling** — NOT the original push `code`. The push `code` is only
for polling. The `full_flow_begin_poll_exchange` test wires all four mocked
endpoints and proves the orchestration end-to-end. (The design originally guessed
the push code was exchanged; the live smoke test proved otherwise — see Task 14.)

### `matches!` as a boolean assertion
`assert!(matches!(signer.poll(..).await.unwrap(), Approval::Pending))` — checks
the *variant* without caring about contents, inline in an `assert!`. Handy when
the enum variant carries no data you need to inspect.

---

## Part 1 complete

The `themis-icp` library crate is done: config, errors, PKCE, the low-level
`VidaasClient`, the `DocumentSigningPort` trait + adapter + dispatcher, and the
`VidaasSigner` facade — **18 tests, all green, zero clippy warnings.** Next:
Part 2 wraps this in an axum HTTP microservice.

---

## Task 10 — Server scaffold (axum app, state, error mapping, /health)

### Binary vs library crate (and why we have both)
A binary crate has `fn main()` and runs; a library crate is imported by others.
**Integration tests in `tests/` compile as separate crates that can only import a
crate's _library_, not its binary.** So `themis-icp-server` declares both targets
in `Cargo.toml`:
```toml
[lib]
name = "themis_icp_server"   # note: underscores — crate names can't have dashes
path = "src/lib.rs"
[[bin]]
name = "themis-icp-server"
path = "src/main.rs"
```
`main.rs` stays a thin shell (read env → build state → serve); all real logic
lives in the lib so tests can reach it via `use themis_icp_server::app::...`.

### Shared state with `#[derive(Clone)]`
```rust
#[derive(Clone)]
pub struct AppState { signer: Arc<VidaasSigner>, api_token: Option<String> }
```
axum hands each request a clone of the state, so it must be `Clone`. Cloning is
cheap: `Arc::clone` bumps a counter, `Option<String>` clones a short string. The
expensive `VidaasSigner` is shared, never duplicated.

### The router and handler references
```rust
Router::new()
    .route("/health", get(|| async { "ok" }))           // inline async closure
    .route("/v1/auth/start", post(crate::handlers::auth_start))
    .with_state(state)
```
`get`/`post` wrap a handler for that method. The `/health` handler is an inline
`async` closure returning `&str` (axum turns it into a `200 text/plain`). Others
reference named `async fn`s. `.with_state(state)` makes `AppState` injectable.

### `IntoResponse` — making our error a response
A handler's return type must convert into an HTTP response. We implement
`IntoResponse` for `ApiError`:
```rust
impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        (self.status, Json(json!({ "error": self.code, "detail": self.detail }))).into_response()
    }
}
```
A `(StatusCode, Json<...>)` tuple already implements `IntoResponse`, so we build
that and delegate. Now any handler can return `Result<T, ApiError>` and an `Err`
becomes a JSON body + status automatically.

### Mapping library errors at the boundary
`ApiError::from_signing` / `from_document` `match` each library error variant to a
`(StatusCode, code)` pair. This is the **anti-corruption layer**: the crate speaks
pt-BR domain errors; the HTTP edge translates them to status codes + machine
codes. `impl Into<String>` in `bad_request` accepts both `&str` and `String` (the
`Into` trait is the generic "convertible to" bound).

### Spawning a server inside a test
The integration test binds `127.0.0.1:0` (port 0 = "OS, pick a free port"),
reads the chosen port from `local_addr()`, `tokio::spawn`s the server as a
background task, and hits it with a real `reqwest` client. Fully real HTTP,
self-contained, parallel-safe (every test gets its own port).

---

## Task 11 — Auth endpoints (start / poll / exchange) + sign

### Boundary DTOs vs library types
Each endpoint defines its own request/response structs (`StartRequest`,
`StartResponse`, …). These are the **JSON wire contract**, deliberately separate
from the library's `PushAuthorization`/`AccessToken`. The HTTP edge owns its
format; if the library's internal types change, the wire contract needn't. We
translate between them by hand in each handler (`auth.code` → `StartResponse.code`).

### Destructuring extractors in the parameter list
```rust
async fn auth_start(
    State(state): State<AppState>,   // pull AppState out of the State wrapper
    Json(req): Json<StartRequest>,   // parse+destructure the JSON body
) -> Result<Json<StartResponse>, ApiError>
```
`State(state)` and `Json(req)` are **patterns** in the parameter position — axum
gives you `State<AppState>`, the pattern unwraps it to `state`. Ordering matters
in axum: body-consuming extractors like `Json<T>` must come **last**. `Query(q):
Query<PollQuery>` does the same for the `?code=...` query string.

### Function-as-value error mapping
`.map_err(ApiError::from_signing)` passes the function `from_signing` directly —
no closure needed, because its signature `fn(SigningError) -> ApiError` is exactly
what `map_err` wants. (Compare the `sign` handler, which needs a closure
`|e| ApiError::bad_request(format!(...))` because it adds context.)

### `match` producing a value, used inline
```rust
let status = match state.signer.poll(&q.code).await.map_err(...)? {
    Approval::Approved => "approved",
    Approval::Pending  => "pending",
};
```
The whole `match` evaluates to the `&'static str` we store in `status`. We `?`
the `Result` first (propagating errors as `ApiError`), then match the `Approval`.

### Consuming iterator with `into_iter().map().collect()`
In `sign`, `signed.into_iter().map(|s| SignDocOut { ... }).collect()` consumes the
`Vec<SignedDocument>` and builds a `Vec<SignDocOut>`, base64-encoding bytes on the
way out. `into_iter` (not `iter`) because we own `signed` and can move each `s`.
The decode loop uses a plain `for d in req.documents` (also consuming) so it can
move `d.id`/`d.alias` into `UnsignedDocument` and `?`-propagate a decode error as
a 400 per document.

---

## Task 12 — /v1/sign integration test

### Test both the happy path and the failure path
- `sign_returns_base64_signed_pdf`: valid base64 PDF in → signed base64 PDF out,
  decoded and checked for the `%PDF` header. Proves the whole edge: JSON decode →
  base64 decode → library sign (mock VIDaaS) → base64 encode → JSON.
- `sign_rejects_invalid_base64`: garbage base64 → HTTP **400**. Proves the error
  branch produces the right status, not a 500 or a panic.

A suite that only checks success tells you nothing about failure behavior —
asserting the 400 is as important as asserting the signed bytes.

### Navigating untyped JSON in tests
`resp["signed"][0]["pdf_base64"].as_str().unwrap()` indexes a
`serde_json::Value`. Indexing a `Value` with `[...]` returns another `Value`;
`.as_str()` attempts to view it as a string (`Option<&str>`). Convenient for
tests where defining a full response struct would be overkill — in production
code you'd usually deserialize into a typed struct instead.

### `cargo test` filtering: names, not files
`cargo test -p themis-icp-server auth_flow` filters by **test function name**, so
it matched nothing (the function is `start_poll_exchange_round_trip`). To run a
whole integration-test file, use `--test auth_flow` (the file/target name). Bare
`cargo test` runs everything across the workspace.

---

## Task 14 — Live smoke test (and a real bug it caught)

We ran a live signature from Python against production VIDaaS through the
running microservice. It worked end-to-end — but only after a bug that **no unit
test could have caught**, because every test mocked VIDaaS and we'd mocked it
according to our (wrong) assumption.

### The bug: which code do you exchange?
The VIDaaS push flow has TWO code-like values:
- `code` (X) — returned by `/authorize`; used only to **poll** for approval.
- `authorization_token` (Y) — returned by polling once approved.

We exchanged **X** and got `{"error":"invalid_grant"}`. The correct value is
**Y**. The spec had flagged this as an ambiguity and guessed X (because rx's
service method is *named* `exchange_and_store(authorization_code, ...)`), but
reading rx's UI layer showed the working call passes `resp.authorization_token`
(Y) into that misleadingly-named parameter.

### Lessons
1. **Mocks encode your assumptions.** A green mock-based suite proves the code
   does what you *think* the API does — not what it *actually* does. Live/contract
   tests are the only thing that validates the assumption itself.
2. **Surface error bodies at the boundary.** Our first failure said only
   "400 Bad Request". We were blind until we changed `exchange_code` to include
   VIDaaS's response body (`invalid_grant`) and the Python client to print the
   server's JSON `detail`. *Capture the upstream error body* — it's the difference
   between minutes and hours of debugging.
3. **Read the working caller, not just the named API.** The function signature
   said `authorization_code`; the truth was in *who called it and with what*.
4. **`enum` variants can carry data.** The fix changed `Approval::Approved` to
   `Approval::Approved { authorization_token: String }`, so the approval result
   carries the token forward — a clean, type-safe way to thread the value from
   poll into exchange. Pattern: `if let Approval::Approved { authorization_token }
   = ... { break authorization_token; }` (a `loop` that breaks *with a value*).

---

## Done — both parts, verified live

Library + microservice complete, 22 tests green, and a **real ICP-Brasil
signature** produced against production VIDaaS (`/Type /Sig`, `/SubFilter
/PBAD.PAdES`). The one bug that mocks hid was caught and fixed by the live run.

---

## Bird ID — Task 1 — Dependencies, MSRV and the signature policy

### `const` and fixed-size arrays (`[u8; 32]`)
`PA_PADES_AD_RB_V1_3` in `pades/policy.rs` is a `const`: the value is computed at
compile time and inlined wherever it's used — no allocation, no runtime init.
Its hash field is `[u8; 32]`, an array whose length is **part of the type**. A
SHA-256 digest is always 32 bytes, so the type itself rules out "a 31-byte hash";
compare with `Vec<u8>` (any length, heap-allocated) or `&[u8]` (a borrowed slice
of any length). Strings in a `const` are `&'static str`: they live in the binary
for the whole program, so no owner is needed.

### `include_bytes!`
`const PA: &[u8] = include_bytes!("../../tests/fixtures/PA_PAdES_AD_RB_v1_3.der");`
embeds the file into the compiled test binary as a `&'static [u8; N]`. The path is
relative to the **source file**, not the crate root. We keep it inside
`#[cfg(test)]`, so the 4.7 KB file never ends up in the library users get.

### Crate features
`der = { version = "0.7", features = ["derive", "oid", "alloc"] }` turns on
optional parts of a crate (here: `#[derive(Sequence)]`, OID types, heap-backed
types). Features are **additive and unified**: if any crate in the graph enables
a feature, everyone gets it. That's why `der/std` reaches us indirectly through
`x509-cert`'s default features.

### MSRV (Minimum Supported Rust Version)
`rust-version = "1.88"` declares the oldest compiler the crate supports; the CI
`msrv` job checks it with `dtolnay/rust-toolchain@1.88`. MSRV is about the whole
dependency **graph**, not only our code: `lopdf 0.47` pulls `aes 0.9.4`, which
needs Rust 1.89. Fix: `cargo update -p aes --precise 0.9.2` pins an older,
compatible version in `Cargo.lock` (and the lock file is committed). Never run a
broad `cargo update` afterwards, or the pin is lost.

### DER/ASN.1 as TLV (tag, length, value)
DER encodes everything as **Tag, Length, Value**. The policy file starts with
`30 82 12 68`: tag `0x30` = SEQUENCE, `0x82` = "the length takes the next 2
bytes", `0x1268` = 4712 bytes of value (4 + 4712 = 4716, the file size). It ends
with `04 20` + 32 bytes: tag `0x04` = OCTET STRING, length `0x20` = 32 — the
policy's own hash. The test proves that hash is SHA-256 of `body[4..]` (the
fields after the outer header), i.e. the *internal* hash, which differs from the
SHA-256 of the whole file published on the LPA list.

### TDD: RED is "doesn't compile"
The first `cargo test -p themis-icp pades::policy` failed with
`E0425: cannot find value PA_PADES_AD_RB_V1_3` — in Rust, a missing item is a
compile error, which counts as the failing step before writing the constant.

## Bird ID — Task 2 — `SignerCertificate`

### PEM × DER
DER is the binary ASN.1 encoding of the certificate; PEM is the same bytes in
base64 between `-----BEGIN CERTIFICATE-----` / `-----END CERTIFICATE-----` lines,
so it survives JSON and e-mail. `from_pem` finds the **first** BEGIN…END block
(a provider may send the whole chain), decodes it with `der::pem::decode_vec`
and hands the bytes to `from_der`. The test `parses_pem_and_keeps_the_original_der`
decodes the base64 "by hand" and compares.

### Constructors that return `Result`
`pub fn from_der(der: &[u8]) -> Result<Self, PadesError>` — Rust has no
"constructor that throws": a fallible constructor is just an associated function
returning `Result`. The `?` operator plus `map_err` turns the library's error
into our `PadesError::InvalidCertificate(String)`:
`Certificate::from_der(der).map_err(|e| invalid(&format!("DER malformado: {e}")))?`.
(`TryFrom<&[u8]>` would be the trait-based alternative; named functions read
better when there are two input formats.)

### Keeping the original bytes
`struct SignerCertificate { der: Vec<u8>, parsed: Certificate }` stores both.
The CMS signature hashes the certificate (`signingCertificateV2`) and embeds it;
both must be the exact bytes the CA issued. Re-encoding the parsed struct is
*usually* identical (test `parsed_matches_the_kept_der`), but "usually" is not
good enough for a hash.

### `SystemTime`
`validity.not_after.to_system_time()` converts the ASN.1 time (UTCTime before
2050, GeneralizedTime after — our test cert ends in 2126) into
`std::time::SystemTime`, which supports `<=` and `+ Duration`. `is_valid_at`
includes both ends, as RFC 5280 says.

### Manual `Debug` to keep the CPF out of logs
The subject CN is `NOME:CPF`. A `#[derive(Debug)]` would print it, so
`impl fmt::Debug for SignerCertificate` prints only `der_len` and `not_after`
and ends with `finish_non_exhaustive()` (renders `..`, signalling hidden
fields). The test `debug_hides_the_subject_and_its_cpf` guards it.

### Temporary `allow(dead_code)`
`#[cfg_attr(not(test), allow(dead_code))]` on `parsed()` silences "never used"
only in the non-test build, until Task 6 uses it; `cfg_attr(cond, attr)` applies
`attr` only when `cond` holds.

## Bird ID — Task 3 — Signed attributes (DER)

### `#[derive(Sequence)]`
`#[derive(Clone, Debug, PartialEq, Eq, Sequence)] struct IssuerSerial { issuer: GeneralNames, serial_number: SerialNumber }`
generates both `Encode` and `Decode` for an ASN.1 `SEQUENCE`: the fields are
encoded in declaration order, so the struct *is* the ASN.1 definition. Field
names are free (`serial_number` for `serialNumber`); only order and types matter.

### `OPTIONAL` and `DEFAULT` become `Option<T>` (or vanish)
`issuer_serial: Option<IssuerSerial>` — `None` is simply not written.
`ESSCertIDv2.hashAlgorithm` is `DEFAULT id-sha256`, and DER forbids encoding a
value equal to its DEFAULT, so for SHA-256 the field never appears: our
`EssCertIdV2` has no such field at all. (A struct that also accepted other hash
algorithms would need `#[asn1(default = ...)]`.)

### `SET OF` is sorted in DER
DER requires the elements of a `SET OF` sorted by their encoded bytes.
`SetOfVec::try_from(attrs)` sorts on construction, so the order we write the
four attributes in `build` doesn't matter. The output order (contentType,
messageDigest, sigPolicyId, signingCertificateV2) matches the Valid reference.

### OIDs as constants
`const SIG_POLICY_ID: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.113549.1.9.16.2.15");`
— `new_unwrap` is a `const fn`: an invalid string fails **at compile time**.
The policy OID comes from a `&'static str` field at runtime, so there we use
the fallible `ObjectIdentifier::new(policy.oid)` and map the error.

### Implicit tags: why the signed bytes start with `0x31`
Inside `SignerInfo` the attributes are `[0] IMPLICIT SET OF Attribute`, written
with tag `0xA0` (implicit = the context tag *replaces* the `SET` tag). RFC 5652
§5.4 says the signature covers the *explicit* `SET OF` encoding, so
`SignedAttributes::der()` encodes the plain `SetOfVec` (tag `0x31`) and
`sha256()` hashes that. `GeneralName::DirectoryName` is the opposite case:
`Name` is a CHOICE, which cannot be tagged implicitly, so `[4]` is EXPLICIT
(wraps the `SEQUENCE`) — `openssl asn1parse` shows `cont [ 4 ]` then `SEQUENCE`.

### `Any` vs `AnyRef<'a>`
An attribute value is `ANY`. `AnyRef<'a>` *borrows* its bytes from the input
buffer (zero-copy decoding, tied to lifetime `'a`); `Any` *owns* a `Vec<u8>`.
We build values from temporaries, so we need the owned one:
`Any::encode_from(&uri)` (it requires `Tagged + EncodeValue`, i.e. "knows its
tag and can write its value", which is why `attribute` takes
`value: &(impl Tagged + EncodeValue)`). Going back: `any.decode_as::<OctetString>()`.

### Byte-identical test as the oracle
`sig_policy_id_is_byte_identical_to_the_valid_reference` compares our
`SignaturePolicyId::to_der()` with the hex bytes cut from a PDF signed by Valid.
If it ever fails, `openssl asn1parse -inform DER` on both sides shows where the
TLV trees diverge.

## Bird ID — Task 4 — Verifying the raw signature and assembling `SignedData`

### RSA PKCS#1 v1.5 and `DigestInfo`
A PKCS#1 v1.5 signature over SHA-256 does not sign the 32-byte hash alone: it
signs `DigestInfo ::= SEQUENCE { AlgorithmIdentifier(sha256), OCTET STRING hash }`,
a DER prefix that says *which* hash this is. A PSC that signs the bare hash
produces a mathematically valid RSA signature that every verifier rejects. The
test `rejects_a_signature_of_the_bare_hash_without_digest_info` builds exactly
that with `private_key().sign(Pkcs1v15Sign::new_unprefixed(), hash)` and checks
we answer `SignatureMismatch`.

### `Verifier` and `PrehashSigner`: two traits, two jobs
`VerifyingKey::<Sha256>::new(public_key).verify(signed_attrs_der, &signature)`
— `Verifier::verify` takes the **message** and hashes it itself; the type
parameter `<Sha256>` picks both the hash and the `DigestInfo` prefix. The test
double does the opposite, like Bird ID, which only ever sees the hash:
`SigningKey::<Sha256>::new(key).sign_prehash(hash)` (`hazmat::PrehashSigner`,
"hazmat" because you promise the bytes really are a SHA-256). Traits are only
usable when in scope, hence `use rsa::signature::Verifier;`.

### Verify before embedding
`assemble` calls `verify_raw_signature` first, so a CMS with a wrong signature
can never be built — the guarantee lives in the type that produces the bytes,
not in every caller remembering to check. Every format or math error is
collapsed into one variant with `.map_err(|_| PadesError::SignatureMismatch)`:
the caller doesn't need to know *why* the bytes were wrong.

### `Any::from_der` to wrap one structure in another
`ContentInfo.content` is `[0] EXPLICIT ANY`. We encode the `SignedData`
first, then `Any::from_der(&signed_data.to_der()?)` turns those bytes back into
an owned "any TLV" value that `ContentInfo` can hold. On the way back the test
does `content_info.content.decode_as::<SignedData>()`.

### Newtypes without the convenience impl
`CertificateSet(pub SetOfVec<CertificateChoices>)` only implements
`TryFrom<Vec<_>>` with the `cms/std` feature. Instead of adding a feature we
build the inner set and wrap it: `SetOfVec::try_from(vec![..]).map(CertificateSet)`
— a tuple-struct name is also a function `fn(SetOfVec<_>) -> CertificateSet`.

### Testing raw DER order
`SetOfVec` re-sorts when **decoding**, so decode-based tests can't notice if
`der()` ever emits attributes out of order. `signed_attributes_der_is_in_strict_der_order`
walks the raw TLVs with `SliceReader::tlv_bytes()` and compares neighbours as
byte slices (`pair[0] < pair[1]` — slices compare lexicographically).

## Bird ID — Task 5 — Preparing the PDF (incremental update, `ByteRange`, `/Contents`)

### PDF structure and incremental updates
A PDF is a list of numbered objects (`12 0 obj … endobj`), a cross-reference
table (`xref`: object number → byte offset) and a `trailer` pointing at the
catalog (`/Root`). An **incremental update** appends new versions of changed
objects plus a new xref section whose trailer has `/Prev` (the previous xref).
Nothing before the old end of file changes, which is what keeps earlier
signatures valid. `lopdf::IncrementalDocument::create_from(pdf.to_vec(), doc)`
keeps the original bytes and a `new_document` for the appended objects;
`opt_clone_object_to_new_document(id)` copies an old object into the update so
we can modify it (the page gets a widget in `/Annots`, the catalog an
`/AcroForm`). The test `original_bytes_are_an_untouched_prefix` checks
`p.bytes[..pdf.len()] == pdf` for both a classic xref and an xref stream.

### Placeholders, then patching bytes in place
The digest must cover the final file, but the final file contains the
signature. The way out: write `/ByteRange[0 1000000000 1000000000 1000000000]`
(fixed-width numbers) and `/Contents<000…0>` (16,384 zero bytes as hex), then,
**only in the appended part**, find both markers and overwrite the numbers with
the real offsets padded with spaces — the file length never changes. Later
`embed` writes the CMS as lowercase hex over the zeros.

### Slices, `windows()` and offset arithmetic
`hay[from..].windows(needle.len()).position(|w| w == needle)` slides a window
over a `&[u8]`; the position is relative to `from`, so we add it back to get an
absolute `usize` offset. `find_once` also rejects a second occurrence, so a
weird PDF can never make us patch the wrong place. Indexing past the end of a
slice panics, which is why `bytes.get(..pdf.len()) != Some(pdf)` (returns
`Option`) is used for the prefix check instead of `&bytes[..pdf.len()]`.

### Lifetimes in parsing: borrow or own?
A search function can return a borrowed view: `fn find<'a>(hay: &'a [u8], ..)
-> Option<&'a [u8]>` — the result lives as long as the buffer. In the tests,
`fn resolve<'a>(doc: &'a Document, obj: &'a Object) -> &'a Object` does exactly
that. `PreparedPdf`, however, **owns** `bytes: Vec<u8>`: the output is a new,
longer buffer that we still mutate, so borrowing the caller's `&[u8]` would be
both wrong (it's a different buffer) and would tie `PreparedPdf` to the
caller's lifetime.

### `embed(self, ..)`: consuming methods
`fn embed(mut self, cms_der: &[u8]) -> Result<Vec<u8>, _>` takes `self` by
value: the `PreparedPdf` is moved in, its `Vec` is patched and returned without
a copy, and the compiler forbids using the prepared PDF afterwards (no
"embed twice" bug). `mut self` just lets the body mutate what it now owns.

### Clone, modify, put back (working around the borrow checker)
To append to `/Fields` we need `&mut` to the AcroForm dictionary *and* `&mut
IncrementalDocument` (to clone an indirect `/Fields` array). Both live in the
same document, so we clone the dictionary out (`get_dictionary(id).cloned()`),
modify it with `append_to_array(&mut inc, &mut dict, b"Fields", ..)`, and
`set_object(id, dict)` back. Small dictionaries make the clone cheap.

### Encrypted PDFs: `is_encrypted()` is not enough
lopdf silently decrypts a PDF whose user password is empty and drops
`/Encrypt` from the trailer, so `is_encrypted()` is `false`. We also check
`was_encrypted()`; removing that check makes `rejects_garbage_and_encrypted_input`
fail (the file would be "signed" with re-encrypted objects).

## Bird ID — Task 6 — `sign_documents`, `RawHashSigner` and `verify_integrity`

### A trait as the contract with whoever holds the key
`RawHashSigner` is all the `pades` module needs from a PSC: "give me RSA
signatures for these SHA-256 hashes, in order". Bird ID implements it in
production, `TestKeySigner` in tests, and any other hash-only provider can
plug in later. `sign_documents` takes `signer: &dyn RawHashSigner` — a *trait
object*: one compiled function that calls the method through a vtable,
instead of a generic `<S: RawHashSigner>` that is compiled again per type.
`Send + Sync` in `pub trait RawHashSigner: Send + Sync` lets the server share
one signer between tokio tasks.

### `async_trait`
Plain `async fn` in traits can't be used through `dyn` yet, so
`#[async_trait]` rewrites `async fn sign_sha256(..)` into a method that
returns `Pin<Box<dyn Future + Send>>`. The attribute must be on **both** the
trait and every `impl` (see `TestKeySigner`, `WrongSigner`, and the test
doubles `CountingSigner`/`ShortSigner` in `pades/mod.rs`).

### `impl From<PadesError> for DocumentSigningError` and `?`
`?` does more than return early: on `Err(e)` it returns `Err(From::from(e))`.
With

```rust
impl From<PadesError> for DocumentSigningError {
    fn from(err: PadesError) -> Self {
        match err {
            PadesError::InvalidPdf(_) | PadesError::EncryptedPdf => {
                DocumentSigningError::InvalidDocument(err.to_string())
            }
            other => DocumentSigningError::InvalidSignedDocument(other.to_string()),
        }
    }
}
```

`pdf::prepare(..)?` inside a function returning `DocumentSigningError` just
works, and the input/result split of spec §10 lives in one place. The `|`
pattern matches either variant; `other` binds everything else.

### `zip` and collecting into `Result`
`pending.into_iter().zip(signatures)` walks two vectors in lockstep (it stops
at the shorter one, which is why the length is checked first). The closure
returns `Result<SignedDocument, _>`, and `.collect::<Result<Vec<_>, _>>()`
stops at the first `Err` — that is how one bad signature fails the whole
batch with no explicit loop.

### Injecting the clock
`sign_documents` receives `signing_time: SystemTime` instead of calling
`SystemTime::now()`. Tests pass `fixed_time()`, so
`output_is_deterministic_for_a_fixed_time` can compare two signed PDFs byte
for byte (PKCS#1 v1.5 has no randomness). It is a `fn`, not a `const`:
`UNIX_EPOCH + Duration` is not a `const fn`.

### Borrowing through a recursive walk
`verify_integrity` finds the last signature field with
`fn collect_signature<'a>(doc: &'a Document, .., found: &mut Option<&'a Dictionary>)`:
the dictionary it stores borrows from `doc`, and the `'a` tells the compiler
that `found` can't outlive the document. A depth limit alone does not stop
hostile `/Kids`: a field listing the same child twice at every level makes the
walk exponential while staying shallow. So the walk also keeps a
`HashSet<ObjectId>` of the references it has entered and skips repeats; each
field is then visited at most once, and the depth limit only bounds recursion.

## Bird ID — Task 7 — `BirdIdConfig`

### `impl Into<String>` in constructors
`BirdIdConfig::new(api_base_url: impl Into<String>, ..)` accepts a `&str`
literal, a `String`, or anything else convertible, and calls `.into()` once
inside. Callers write `BirdIdConfig::new(BIRDID_DEFAULT_BASE_URL, .., "cid", ..)`
without sprinkling `.to_string()`; a caller that already owns a `String`
moves it in without a copy.

### Closures capturing the environment
`from_lookup` builds two small helpers out of closures:

```rust
let optional = |name: &str| get(name).filter(|v| !v.is_empty());
let required = |name: &str| {
    optional(name).ok_or_else(|| SigningError::ConfigError(format!("{name} não definida")))
};
```

`optional` *captures* `get` (borrowed), and `required` captures `optional`.
No struct, no extra parameters — the closures carry their context with them.
`from_env` is then a one-liner, `Self::from_lookup(|name| std::env::var(name).ok())`,
and the tests pass `|name| vars.get(name).map(|v| v.to_string())` over a
`HashMap`. That is dependency injection with a closure: the tests never touch
the process environment (which is global and shared between parallel tests).

### Why a partial configuration is an error
The two URLs travel together: `match (optional("BIRDID_BASE_URL"), optional("BIRDID_PORTAL_URL"))`
has four arms — `(None, None)` means production, `(Some, Some)` means
homologation, and the two mixed arms return a `ConfigError` naming the
missing variable. Silently filling the gap with the production default would
mix a homologation API with the production portal: a wrong setup that looks
like it works. Matching on a tuple makes all four cases visible and the
compiler checks none is forgotten.

### A manual `Debug` to hide the secret
`#[derive(Debug)]` would print `client_secret`, and configs end up in logs.
`impl fmt::Debug for BirdIdConfig` uses `f.debug_struct("BirdIdConfig")`
with `.field("client_secret", &"***")`, keeping the usual `{:?}` shape
without the secret.

## Bird ID — Task 8 — `BirdIdClient` (discovery and authorization)

### `#[serde(default)]` instead of `Option<T>`
`OAuthStartResponse` marks `challenge`, `can_notify`, `notified` and
`auth_ttl` with `#[serde(default)]`: when the key is missing the field gets
`Default::default()` (`""`, `false`, `0`) instead of failing. Use it when
"absent" and "the neutral value" mean the same thing — "no `can_notify`" is
"cannot notify". Use `Option<T>` when absence must stay visible, as with the
holder fields below. Unknown keys (`ws_token`, `client_name`, the misspelled
`envionment`) are ignored by default, so no field is needed for them.

### Why not `#[serde(alias)]` for the holder's CPF
The portal sends `username`; the API's token endpoint sends
`authorized_identification`. `#[serde(alias = "authorized_identification")]`
would accept either — but a response carrying *both* fails with
"duplicate field". So `OAuthTokenResponse` has two `Option<String>` fields
and an accessor that coalesces them:

```rust
pub fn holder(&self) -> Option<&str> {
    [&self.username, &self.authorized_identification]
        .into_iter()
        .filter_map(|field| field.as_deref())
        .find(|value| !value.is_empty())
}
```

`as_deref` turns `&Option<String>` into `Option<&str>` without cloning;
returning `Option<&str>` borrows from `self`.

### A generic `send<T: DeserializeOwned>`
All four calls share one `send` that maps transport failures, HTTP error
statuses and bad JSON. It is generic over the response type: `T:
DeserializeOwned` is a *trait bound* — "any type serde can build from owned
data". The caller picks `T` by the annotation on the result
(`let found: UserDiscoveryResponse = self.send(req, "user-discovery").await?;`)
or explicitly with turbofish (`send::<serde_json::Value>(..)`). The compiler
generates one copy of `send` per `T` (monomorphization).

### `&'static str` for the step name
`step: &'static str` accepts only string literals (or other data living for
the whole program). The step travels inside `Rejection` and into logs, so it
must not borrow from anything temporary; and it can be compared with
`matches!(step, "certificate-discovery" | "signature")` at no cost.

### No `Debug` on a type that carries a token
`OAuthTokenResponse` deliberately does not derive `Debug`: `{:?}` on it would
print the access token. Without the impl, any attempt to log it with `{:?}`
fails at compile time — the type system enforces the "never log tokens" rule.

## Bird ID — Task 9 — `BirdIdClient` (certificate and hash signature)

### Hex-encoding bytes with an iterator
`encode_hash` turns the 32-byte SHA-256 into 64 lowercase hex characters:

```rust
pub(crate) fn encode_hash(hash: &[u8; 32]) -> String {
    hash.iter().map(|byte| format!("{byte:02x}")).collect()
}
```

`iter()` yields `&u8`; `map` turns each into a two-character `String`
(`02` = pad to width 2 with zeros, `x` = lowercase hex); `collect()` builds
the result. `collect` is generic over the target collection — the return type
`String` tells it to concatenate, because `String` implements
`FromIterator<String>`. The same call could build a `Vec<String>` instead.
`&[u8; 32]` (a fixed-size array) rather than `&[u8]` makes "a SHA-256 has
exactly 32 bytes" a compile-time fact.

### Borrowing structs for `Serialize`, and what `'a` promises
`HashToSign<'a>` and the private `SignatureRequest<'a>` hold `&'a str` and
`&'a [u8; 32]` instead of owned `String`s. The request body is built from the
caller's data and serialized immediately, so nothing needs to be copied. The
lifetime `'a` is the compiler's guarantee that the struct never outlives the
data it borrows: a `HashToSign` built from a local `String` cannot escape the
function that owns that string. In a method signature,
`hashes: &[HashToSign<'_>]` says "some lifetime, I don't need to name it".
Fields that must be computed (`hash: String`, the hex text) are owned, and
constants use `&'static str`.

### A manual `Debug` that hides personal data
The certificate alias looks like `NAME:CPF-2` and the PEM subject carries the
CPF too. `#[derive(Debug)]` would print both, so `DiscoveredCertificate` gets
an `impl fmt::Debug` that shows only the lengths and ends with
`finish_non_exhaustive()` (rendered as `..`, signalling hidden fields). It
still has `Debug` — so it can sit inside other `Debug` types and `{:?}`
in tests — but `{:?}` can no longer leak the CPF. Compare with
`OAuthTokenResponse` (Task 8), which has no `Debug` at all: there the compiler
refuses every attempt to print it.

### `#[serde(default)]` on a `Vec`
`{"status":"N"}` has no `certificates` key. `#[serde(default)]` on
`certificates: Vec<DiscoveredCertificate>` fills it with `Vec::default()`
(empty), so "no certificates" is `Ok(vec![])` rather than a parse error.

## Bird ID — Task 10 — `BirdIdSigner` (authorization)

### An enum with data as the result of interpretation
`BirdIdCallback::outcome` turns an untrusted body into a closed set of cases:

```rust
pub enum BirdIdOutcome {
    Approved { short_token: String, token: String },
    Invalid(&'static str),
}
```

Each variant carries exactly what the next step needs: `Approved` holds the
two strings to correlate and exchange, `Invalid` a fixed reason. The caller
`match`es and the compiler checks that every case is handled. Because the
enum is `#[non_exhaustive]`, callers outside the crate must add a `_ =>` arm,
so a future variant (say, `Denied`) is not a breaking change.
`Invalid(&'static str)` — not `String` — means the reason is always one of the
literals in the source, never text copied from the request.

### `let ... else` for early returns
```rust
let Some(short_token) = non_empty(self.short_token) else {
    return BirdIdOutcome::Invalid("missing short_token");
};
```

If the pattern matches, `short_token` is bound for the rest of the function;
otherwise the `else` block runs, and it must diverge (`return`, `panic!`,
`continue`...). It keeps the happy path flat instead of nesting `match`es.
`jwt_claims` uses the same idea with a tuple pattern to demand *exactly*
three parts:

```rust
let (Some(_header), Some(payload), Some(_signature), None) =
    (parts.next(), parts.next(), parts.next(), parts.next())
else {
    return None;
};
```

### Base64 URL-safe without padding
A JWT is `base64url(header).base64url(payload).base64url(signature)`. The
URL-safe alphabet uses `-` and `_` instead of `+` and `/`, and JWTs drop the
trailing `=`. The `base64` crate makes that an explicit engine:
`URL_SAFE_NO_PAD.decode(...)`. The `?` after `.ok()` turns a decoding error
into an early `None` from a function returning `Option`.

### Digits only: `chars().filter(char::is_ascii_digit)`
```rust
fn digits(s: &str) -> String {
    s.chars().filter(char::is_ascii_digit).collect()
}
```

`char::is_ascii_digit` has signature `fn(&char) -> bool`, exactly what
`filter` passes (a reference to each item), so the method can be named
directly instead of writing `|c| c.is_ascii_digit()`. `"123.456.789-09"` and
`"12345678909"` both become `"12345678909"`. An empty result is rejected
explicitly: two strings with no digits would otherwise compare equal.

### Why the callback proves nothing by itself
The callback URL is public and the JWT is HS256 signed with a secret only
Bird ID has, so `outcome()` decodes the payload **without** checking the
signature. `Approved` only means "well-formed and coherent". The real proof is
`exchange`: only Bird ID accepts a genuine JWT on `oauth/token` (a forged one
gets 401 → `Unauthorized`), and the CPF it returns must match the one we
started with (`HolderMismatch` otherwise, including when no CPF comes back).

## Bird ID — Task 11 — `BirdIdSigner` as `DocumentSigningPort` + dispatcher

### A struct that borrows: `BirdIdHashSigner<'a>`
```rust
struct BirdIdHashSigner<'a> {
    client: &'a BirdIdClient,
    token: &'a str,
    alias: &'a str,
    modulus_len: usize,
}
```

`pades::sign_documents` needs "something that signs hashes" (`&dyn
RawHashSigner`). The Bird ID one only lives for the duration of one
`sign_documents` call, so instead of cloning the HTTP client, the access token
and the alias into an owned struct, it **borrows** them. The lifetime `'a`
says "this struct cannot outlive the things it points to": the compiler
refuses any code that would keep a `BirdIdHashSigner` after
`access_token` or the chosen `alias` are gone (for instance, storing it in a
field of `BirdIdSigner` or returning it). In the `impl` we write
`impl RawHashSigner for BirdIdHashSigner<'_>`: `'_` means "any lifetime, I
don't need to name it".

### Choosing the certificate with iterator adapters and `max_by_key`
```rust
let chosen = readable
    .filter(|(_, _, certificate)| certificate.is_valid_at(now) && certificate.has_rsa_key())
    .max_by_key(|(_, _, certificate)| certificate.not_after());
```

`readable` is itself a lazy iterator (`enumerate` + `filter_map` that parses
each PEM and drops the unreadable ones). `max_by_key` consumes it and returns
`Option<item>`: `None` when nothing passed the filter, which becomes the
`ProviderError("Nenhum certificado válido encontrado no Bird ID")`. This is
the critical rule: Bird ID signs with an **expired** certificate without
complaining, so we never send it an alias we did not check ourselves.
`SystemTime` implements `Ord`, so `not_after()` works as a key directly.

### Matching by `id`, not by position
```rust
let mut by_id: HashMap<String, String> =
    signatures.into_iter().map(|s| (s.id, s.raw_signature)).collect();
requests.iter().map(|r| {
    let raw = by_id.remove(&r.id).ok_or_else(|| /* ProviderError */)?;
    decode_raw_signature(&r.id, &raw, self.modulus_len)
}).collect()
```

`collect()` builds a `HashMap` from `(key, value)` pairs. Walking the
**requests** (not the response) gives back the signatures in request order,
whatever order Bird ID used. `remove` hands over the owned `String` (no
clone). The final `collect()` into `Result<Vec<_>, _>` stops at the first
`Err`: a missing id means no PDF at all is returned.

### `impl wiremock::Respond`: a mock that computes its answer
```rust
impl Respond for SigningBird {
    fn respond(&self, request: &Request) -> ResponseTemplate { ... }
}
```

A `ResponseTemplate` is a fixed answer; a type that implements `Respond` can
look at the request first. The test double reads the JSON body, decodes each
hex hash and **really signs it** with the test key, so the whole chain
(discovery → selection → PAdES → `/signature` → verification) runs for real.
Flags (`reversed`, `wrapped`, `drop_last`, `zeros`, `strip_leading_zeros`)
plus `..Default::default()` (struct update syntax) build each variant.

### Converting errors at the boundary
```rust
fn to_doc_err(err: SigningError) -> DocumentSigningError {
    match err {
        SigningError::Unauthorized(r) => DocumentSigningError::AuthenticationError(r),
        SigningError::InsufficientCredits(r) => DocumentSigningError::InsufficientCredits(r),
        SigningError::NetworkError => DocumentSigningError::NetworkError(err.to_string()),
        SigningError::Rejected(r) => DocumentSigningError::Rejected(r),
        other => DocumentSigningError::ProviderError(other.to_string()),
    }
}
```

The client speaks `SigningError`; the port speaks `DocumentSigningError`.
Each arm **moves** the `Rejection` from one enum to the other (no copy). In the
`NetworkError` arm `err` is still usable because a unit-variant pattern binds
nothing. `.map_err(to_doc_err)?` applies it at every call site.

### Left-padding a short RSA signature
An RSA signature is an integer; serialized, it must have exactly the modulus
length (256 bytes for RSA-2048). About 1 in 256 signatures starts with `0x00`,
and a provider may drop it. `decode_raw_signature` puts the zeros back
(`vec![0; missing]` + `append`); a longer signature is left as is and the
verification in `assemble` refuses it.

## Bird ID — Task 14 — The live example (`examples/birdid_live.rs`)

### Cargo examples
A file in `crates/themis-icp/examples/` is a small program that uses the crate
**as an outside user would**: it only sees the public API (`use themis_icp::...`),
and it may use the crate's normal dependencies *and* its dev-dependencies
(`tokio`, `tracing-subscriber`). Run it with
`cargo run -p themis-icp --example birdid_live -- <args>`; everything after `--`
goes to the program. `cargo test` and `cargo clippy --all-targets` compile it, so
it cannot silently rot, but it never runs in CI (it needs the real Bird ID).

Because the example is outside the crate, `#[non_exhaustive]` applies to it:
`match callback.outcome()` needs a final `_ =>` arm even though today
`BirdIdOutcome` has only two variants.

### `#[tokio::main]` and `ExitCode`
```rust
#[tokio::main]
async fn main() -> ExitCode {
    match run().await {
        Ok(()) => ExitCode::SUCCESS,
        Err(message) => { eprintln!("erro: {message}"); ExitCode::FAILURE }
    }
}
```
`main` cannot be `async` by itself: something has to drive the futures. The
`#[tokio::main]` macro rewrites it into a plain `fn main` that builds a Tokio
runtime and calls `block_on` on the body. Keeping the logic in
`async fn run() -> Result<(), String>` lets every step use `?`, and `main` only
decides the exit code.

### A minimal HTTP server with `tokio::net::TcpListener`
```rust
let listener = TcpListener::bind(("127.0.0.1", args.port)).await?;
let (mut stream, peer) = listener.accept().await?;
let n = stream.read(&mut chunk).await?;          // AsyncReadExt
stream.write_all(response.as_bytes()).await;     // AsyncWriteExt
```
`bind` opens the port, `accept` waits for the next connection and hands back a
`TcpStream`. `read`/`write_all` come from the `AsyncReadExt`/`AsyncWriteExt`
extension traits, which must be imported (`use tokio::io::{...}`) for the
methods to exist. The example reads until the blank line (`\r\n\r\n`), takes
`Content-Length` from the headers, reads that many body bytes and answers with
a fixed `HTTP/1.1 200 OK` + `Connection: close`. That is enough for one webhook;
a real service uses axum (as `themis-icp-server` does). The listener is bound
**before** `begin_authorization`, so a fast callback cannot arrive at a closed
port.

### Timeouts around futures
```rust
let token = timeout(wait, wait_for_callback(&listener, &path, &auth.short_token))
    .await
    .map_err(|_| "tempo esgotado ...".to_string())??;
```
`tokio::time::timeout` wraps any future and returns `Result<T, Elapsed>`. Here
`T` is itself a `Result<String, String>`, hence the double `??`: the first `?`
handles the timeout, the second the error from `wait_for_callback`. The same
trick (`timeout(READ_TIMEOUT, read_request(..))`) keeps one slow connection
from blocking the accept loop.

### Match guards
```rust
match callback.outcome() {
    BirdIdOutcome::Approved { short_token: received, token } if received == short_token => return Ok(token),
    BirdIdOutcome::Approved { .. } => eprintln!("callback ignorado: é de outra autorização"),
    BirdIdOutcome::Invalid(reason) => eprintln!("callback ignorado: {reason}"),
    _ => eprintln!("callback ignorado"),
}
```
`if` after a pattern is a *guard*: the arm only matches when the condition is
true; otherwise matching continues with the next arm. `short_token: received`
renames the field while destructuring, because `short_token` is already the
name of the function parameter.

### External checks (`scripts/check_pades.sh`)
Not Rust, but part of the safety net: `pdfsig` (poppler) validates the ETSI
sample, and since it does not know `/SubFilter /PBAD.PAdES`, the ICP-Brasil
sample is checked with `openssl cms -verify` on the CMS and the bytes covered by
`/ByteRange` (extracted by `scripts/extract_cms.py`). Note that `cargo test`
runs integration tests with the **crate** directory as the working directory,
so `PADES_SAMPLES_DIR` must be an absolute path to land in the workspace
`target/`.

## Bird ID — Task 15 — Release 0.4.0: versioning, MSRV and the live result

### The live result (2026-11-29, production)
The library path was tested end to end with a real Bird ID e-CPF A3 (cloud)
certificate, using the `birdid_live` example (no server): QR scanned → callback
through ngrok → `exchange` (token for 604800 s) → `certificate-discovery`
returned both certificates of the account and the selection **picked the valid
one and skipped the expired one** → signed in 3.0 s → `verify_integrity` OK →
`qpdf --check` OK, `openssl cms -verify` OK → **validar.iti.gov.br: "Assinatura
aprovada", "Assinatura Eletrônica Qualificada"** (MP 2.200-2/01, Lei 14.063/20).
So the PAdES built locally by the `pades` module, with `/SubFilter
/PBAD.PAdES`, is accepted by the official validator (spec risk R4 closed).

### Semver before 1.0 and `#[non_exhaustive]`
Cargo treats `0.x` versions specially: `0.3 → 0.4` is a *breaking* bump
(a requirement of `"0.3"` will not pick up 0.4.0), while `0.4.0 → 0.4.1` is
compatible. We bumped the minor because the MSRV went up and the public enums
gained variants. Adding a variant is normally breaking (an exhaustive `match`
stops compiling), but `SigningError` and `DocumentSigningError` were already
`#[non_exhaustive]`:
```rust
#[non_exhaustive]
pub enum SigningError { /* ..., */ HolderMismatch, InsufficientCredits(Rejection) }
```
Outside the crate, the compiler forces every `match` on them to have a `_ =>`
arm, so code written against 0.3 keeps compiling against 0.4. Inside the crate
the attribute has no effect (the crate itself can still match exhaustively).

### `rust-version` (MSRV) and pinning a transitive dependency
`rust-version = "1.88"` in `Cargo.toml` is a promise: the crate compiles with
Rust 1.88 or newer (the CI `msrv` job checks it). But dependencies have their
own `rust-version`, and `aes 0.9.3+` (pulled in by `lopdf`) declares 1.89. Our
`Cargo.lock` pins it:
```bash
cargo update -p aes --precise 0.9.2   # rust-version 1.85
```
`Cargo.lock` is not published with a library, so downstream users on exactly
1.88 must pin it too, or set `[resolver] incompatible-rust-versions =
"fallback"` in `.cargo/config.toml` (Cargo then prefers versions whose
`rust-version` fits the toolchain). That is why the release avoids a broad
`cargo update`: it would silently undo the pin.

### Bumping the version only changes the lockfile entry
Changing `version = "0.4.0"` in `crates/themis-icp/Cargo.toml` updates the
crate's own entry in `Cargo.lock` the next time Cargo resolves (any `cargo
build`/`metadata`), without touching the other entries. The server depends on
the library by `path = "../themis-icp"` with no version requirement, so it needs
no change. No git tag and no `cargo publish` were done: releasing is a separate
decision.

### A second store instead of a generic one (`birdid_pending.rs`)
The Bird ID server needs the same "pending → result → consumed once" store as
SafeWeb, plus a per-entry context (the holder's CPF, needed when the callback
exchanges the JWT). Making `pending::PendingStore` generic would have touched
SafeWeb code that must stay byte-for-byte identical, so Bird ID got its own
`BirdIdPendingStore` and reuses the SafeWeb pieces only by import:
```rust
pub use crate::pending::StoreFull;        // re-export: callers see one error type
use crate::pending::{MAX_PENDING, PENDING_TTL};
```
Two details worth noticing:
- `BirdIdApproval` (holds the access token) deliberately has **no `Debug`**,
  so `{:?}` cannot leak it into a log; consequently the tests compare with
  `assert!(a == b)` instead of `assert_eq!`, which needs `Debug` to print the
  values on failure. `BirdIdPendingKind` (data-free) does derive `Debug`, and
  `kind()` lets a handler inspect the state without touching the secret.
- A pattern can bind and test at the same time:
  `Some(Entry { status: slot @ BirdIdPendingStatus::Pending, cpf, .. })` matches
  only pending entries, while giving `&mut` access to both the status slot and
  the CPF (cleared once the result is in).

## Bird ID server — Task 2 — Routes, callback with in-callback exchange

### Optional state plus a chaining constructor
`AppState::new(vidaas, safeweb)` could not change signature (existing tests call
it), so Bird ID is switched on with a method that takes `self` by value and
returns it:
```rust
pub fn with_birdid(mut self, signer: BirdIdSigner) -> Self {
    self.birdid = Some(Arc::new(signer));
    self
}
// AppState::new(None, None).with_birdid(signer)
```
Each handler then turns `Option<Arc<BirdIdSigner>>` into a 400 with
`.ok_or_else(|| ApiError::not_configured("birdid"))?`.

### An async handler that calls out and maps the error with `match`
The callback awaits `signer.exchange(&token, &cpf)` and picks the HTTP status
from the error variant. A *match guard* reads a field of the matched value:
```rust
Err(SigningError::Rejected(rejection)) if rejection.status >= 500 => /* 502 */,
Err(err) => /* 401 */,
```

### Never hold a `Mutex` across `.await`
`pending_context` returns a **copy** of the CPF and releases the lock inside
`with_map`; only then does the handler `.await` the network call. Holding a
`std::sync::MutexGuard` across an `.await` would block every other request
touching the store (and makes the future `!Send`, which axum rejects).

### Public vs protected routes
Routes added before `.route_layer(require_token)` get the API-token check;
the callback is added to the outer `Router` so the Bird can call it without
our token.

### `std::mem::take` to free a secret
`drop(std::mem::take(cpf))` swaps an empty `String` into the slot and drops
the old one, freeing its buffer; `cpf.clear()` would keep the allocation.
Freed is not wiped: the bytes stay in memory until the allocator reuses them
(os bytes não são zerados; isso exigiria `zeroize`).

## Renaming a crate (`assinador` → `themis-icp`)

A crate published on crates.io **cannot be renamed**: the name is the
package's identity, and `assinador 0.4.0` stays there forever. "Renaming" means
publishing a **new** package (`themis-icp`) and pointing users to it. Because
the import path changes (`use assinador::...` → `use themis_icp::...`), the new
package starts at 0.5.0, a breaking bump under 0.x semver, even though no
function changed.

Two names are involved and Cargo converts between them:
- the **package name** (`themis-icp`, in `[package] name`, on crates.io, in
  `cargo test -p themis-icp`) may contain dashes;
- the **crate name** used in Rust code (`themis_icp`) cannot, so Cargo turns
  each `-` into `_`. The same happens to the server: package
  `themis-icp-server`, lib `themis_icp_server`, and the integration test
  macro `env!("CARGO_BIN_EXE_themis-icp-server")` uses the *binary* name
  (dashes kept).

A dependent can keep its old code with **`package =` aliasing**:
```toml
[dependencies]
assinador = { package = "themis-icp", version = "0.5" }
```
The key on the left (`assinador`) is the name the crate gets **inside this
project** (`use assinador::...`); `package` says which crates.io package to
download. Aliasing is local to the dependent: the library itself does not
know about it. It also helps when two versions of one crate are needed side
by side (`old = { package = "x", version = "1" }`, `new = { package = "x",
version = "2" }`).

Things that silently depend on the old name and need checking on a rename:
- `tracing` targets default to the module path, so a log filter like
  `Targets::new().with_target("assinador", ...)` or `RUST_LOG=assinador=debug`
  stops matching and logs just disappear (no error). The test helper that
  captures logs had to switch to `"themis_icp"`.
- Environment variables are part of the deployment contract. The server
  reads `THEMIS_API_TOKEN` first and falls back to `ASSINADOR_API_TOKEN`
  (with a warning), so existing deployments keep working. The lookup takes
  the source as a closure (`impl Fn(&str) -> Option<String>`), so a unit test
  can feed a fake environment instead of mutating the process's real one
  (`std::env::set_var` is `unsafe` since edition 2024 because other threads,
  such as parallel tests, may be reading it).
