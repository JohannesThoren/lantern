# CLAUDE.md

Guidance for Claude (and humans) working in this repository.

## What this is

**Lantern** – a minimal self-hosted knowledge base: Rust (axum 0.8) + SQLite (rusqlite, bundled, FTS5) +
server-rendered HTML (maud) + htmx. No JS framework, no build step for the frontend.
The UI language is **English**.

## Commands

```bash
LANTERN_ADMIN_PASSWORD=devpassword cargo run          # dev server on :8080 (data in ./data)
cargo build                                       # must build with zero warnings
cargo clippy                                      # must pass: unwrap/expect are denied
CC_x86_64_unknown_linux_musl=musl-gcc \
  cargo build --release --target x86_64-unknown-linux-musl   # static binary, as in Docker
docker compose up -d --build                      # production-like run
```

There is no test suite yet. Verify changes by running the server and exercising the flow with
`curl` (send `-H "Origin: http://127.0.0.1:8080"` on POSTs, or the CSRF check returns 403)
and, for UI changes, by looking at the page in a browser.

## Architecture

- `main.rs` – router and config from env vars. Routes use axum 0.8 syntax: `/a/{id}`.
- `db.rs` – schema (created in `db::open`, no migration framework), `User`, and the permission
  helpers. **All** permission decisions go through `readable_categories`, `writable_categories`,
  `can_read`, `can_write`.
- `auth.rs` – extractors `CurrentUser` and `AdminUser`, sessions, TOTP MFA, account page,
  and the `same_origin` middleware (CSRF check + security headers incl. CSP).
- `oidc.rs` – single sign-on (authorization code + PKCE, state bound to a browser cookie, nonce).
  Users are matched on (`auth_provider = 'oidc'`, `external_id = sub`), **never** by username.
  Group sync only runs when `LANTERN_OIDC_GROUP_PREFIX` is set. Provider groups with the prefix are
  created if missing (`groups.source = 'sso'`) and the user's memberships in prefixed groups follow the
  provider on every sign-in. Memberships in groups without the prefix are never touched.
  SSO sessions store the provider's refresh/access token; `CurrentUser` calls `oidc::verify_session`, which
  re-checks with the provider every `recheck_secs` (one request per session claims the check), re-syncs
  groups, and deletes the session when the provider rejects the token.
- `articles.rs`, `files.rs`, `admin.rs` – handlers.
- `error.rs` – `AppError`/`AppResult`: unexpected errors are logged and answered with a plain 500.
- `md.rs` – Markdown → HTML. Code blocks are pulled out, highlighted with syntect, replaced by a
  nonce placeholder, the rest is sanitized with ammonia, then the highlighted blocks are put back.
- `views.rs` – every page and partial (maud). Partials for htmx return a fragment, not a full page.
- `static/` – `app.css`, `app.js`, vendored `htmx.min.js`; embedded with `include_str!`.

State: `AppState { db: Arc<Mutex<Connection>>, … }`. Hold the lock briefly; never across `.await`.
Run Argon2 hashing in `tokio::task::spawn_blocking`.

## Rules

- **Permissions:** every handler that touches an article or file must check `can_read`/`can_write`.
  Hidden content returns **404, not 403**, so its existence doesn't leak. Search must filter by
  readable categories. Images inherit the read permission of their article.
- **Can edit implies can read.** `category_perms` has one row per (category, group) = read;
  `can_write = 1` adds edit. `everyone` (`db::ALL_GROUP`) is implicit for all users.
- **Never render user HTML unsanitized.** Markdown goes through `md::render`. In maud, only use
  `PreEscaped` for output of `md::render` or HTML you built yourself with escaped input.
- **Every save creates a revision.** Updates use optimistic locking (`WHERE version = ?`);
  a mismatch must show a conflict, never overwrite.
- **No `unwrap()` or `expect()` anywhere, ever** – not in handlers, startup code, tests or `Lazy` statics.
  Handlers return `AppResult` (`error.rs`) and use `?`; startup errors print a message and exit.
  Lock the database with `st.conn()`, which recovers from a poisoned mutex instead of panicking.
  Non-panicking fallbacks (`unwrap_or`, `unwrap_or_default`, `unwrap_or_else`) are fine.
  Enforced with `#![deny(clippy::unwrap_used, clippy::expect_used)]` in `main.rs`; run `cargo clippy`.
- **Keep it minimal.** No new JS dependencies; prefer htmx attributes. No inline `<script>` or
  external hosts (the CSP forbids them). Pure-Rust crates preferred so the musl build stays simple
  (syntect uses `regex-fancy`, not onig, for this reason).
- **Docker image stays small:** Alpine runtime + the single static binary. Don't add packages.
- UI text is English. Dates are shown relative (`views::rel_time`).

## Gotchas

- The editor's colored Markdown is a `<pre>` layer behind a transparent `<textarea>`.
  Both must have identical font, size, line-height, padding and wrapping (`.hl` / `.hl-wrap textarea`
  in `app.css`), or the caret drifts from the text.
- Uploaded images may exist before their article is saved (`files.article_id IS NULL`). They are
  linked on save by `articles::link_files`, based on `/files/F-…` references in the content.
- File type is detected from the bytes (`files::sniff`), not the name. SVG is deliberately not allowed.
- The first admin is only created when the `users` table is empty and `LANTERN_ADMIN_PASSWORD` is set.
- All configuration is `LANTERN_*` environment variables. The database file is `lantern.db`.
- Article IDs keep the `KB-0001` format and files `F-0001`; changing them breaks existing links.
- The ID token is not signature-checked: it comes straight from the token endpoint over TLS
  (OIDC Core 3.1.3.7). Never accept an ID token from the browser.
- SSO users have no password and no local MFA; `LANTERN_REQUIRE_MFA` only applies to local accounts.
- Columns added after the first schema are listed in `added` in `db::open` and created only if missing
  (checked with `pragma_table_info`). New columns go there, since there is no migration framework.
- SSO refresh tokens are stored in the `sessions` table. Treat the database as a secret.
- Sign-in throttling is per account (`users.login_fails`, `locked_until`): wrong passwords *and* wrong MFA codes
  count, and the counter resets only after a complete sign-in. TOTP codes are single-use (`totp_last_step`).
- Render Markdown **after** releasing the database lock. Articles are capped at `articles::MAX_CONTENT`.
- Versions are permission-checked against the category they were saved in (`revisions.category_id`).
- See `SECURITY.md` for the audit and what was accepted as out of scope.
- Data is not encrypted at rest by design; the README tells operators to use disk encryption.
