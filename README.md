# Lantern

**Find the right instruction fast.** Lantern is a minimal, self-hosted knowledge base for **routines, system documentation and installation guides**.
One small Rust binary, one SQLite file, no JavaScript framework, and a ~16 MB Docker image.

![Search](docs/screenshots/search.png)

## Why

Team knowledge usually ends up scattered across chat threads, wikis nobody updates and
personal notes. This app is built to make the most common action – *finding the right
instruction fast* – as quick as possible, and writing one almost as quick:

- The start page is a search box. Type, and results update as you type.
- Every article gets a permanent ID (`KB-0042`) you can paste into a ticket or chat.
- Commands are one click away from your clipboard.

## Features

| | |
|---|---|
| **Search** | Live full-text search (SQLite FTS5), category filter, jump straight to an ID by typing `KB-42` |
| **Articles** | Markdown, automatic IDs, `[[KB-0001]]` links between articles, tables, images |
| **Code** | Server-side syntax highlighting for 50+ languages and a **Copy** button on every block |
| **Editor** | Markdown colored as you type, live preview, paste or drag-and-drop images |
| **History** | Every save is a version. View or restore any old version. Concurrent edits are detected, never silently overwritten |
| **Permissions** | Groups decide who can **read** and who can **edit**, per category |
| **Sign-in** | Single sign-on through any OpenID Connect provider (Authentik, Keycloak, Entra ID, Google, Okta …) with group sync, and/or local accounts with TOTP two-factor (MFA) |
| **Security** | Argon2 passwords, PKCE for SSO, CSRF protection, strict CSP, sanitized HTML |
| **Footprint** | Single static binary (~8 MB), Alpine-based image (~16 MB), one data folder to back up |

## Screenshots

<table>
  <tr>
    <td width="50%"><img src="docs/screenshots/search-results.png" alt="Live search results"><br><sub><b>Live search</b> – results update while typing</sub></td>
    <td width="50%"><img src="docs/screenshots/editor.png" alt="Editor with colored Markdown and preview"><br><sub><b>Editor</b> – colored Markdown and live preview</sub></td>
  </tr>
  <tr>
    <td><img src="docs/screenshots/admin-categories.png" alt="Category permissions"><br><sub><b>Permissions</b> – read and edit groups per category</sub></td>
    <td><img src="docs/screenshots/mfa-setup.png" alt="MFA setup with QR code"><br><sub><b>MFA</b> – scan a QR code with any authenticator app</sub></td>
  </tr>
  <tr>
    <td><img src="docs/screenshots/login.png" alt="Sign in with SSO or a local account"><br><sub><b>Sign in</b> – single sign-on or local account</sub></td>
    <td><img src="docs/screenshots/admin-users.png" alt="Users with SSO and group tags"><br><sub><b>Users</b> – SSO users and groups synced from the provider</sub></td>
  </tr>
  <tr>
    <td><img src="docs/screenshots/history.png" alt="Version history"><br><sub><b>History</b> – every save is a version you can restore</sub></td>
    <td></td>
  </tr>
</table>

<details>
<summary>Full article view</summary>

![Article with highlighted code blocks and an image](docs/screenshots/article.png)

</details>

## Quick start (Docker)

```bash
git clone <this repo> lantern && cd lantern
# Edit docker-compose.yml: set LANTERN_ADMIN_PASSWORD
docker compose up -d --build
```

Open <http://localhost:8080> and sign in as `admin`.

Then set things up in this order:

1. **Admin → Groups** – create groups, e.g. `ops`, `network`.
2. **Admin → Categories** – create categories, e.g. *Routines*, *Systems*, *Installation*, and tick which groups can read and edit.
3. **Admin → Users** – create users and add them to groups.
4. **Account** – enable MFA for yourself.

## Single sign-on (OIDC)

Lantern can sign users in through any OpenID Connect provider.

1. In your provider, create an OIDC application (confidential client, authorization code flow) with the redirect URI
   `https://<your lantern address>/login/oidc/callback`.
2. Set the variables below and restart.

```yaml
LANTERN_PUBLIC_URL: https://lantern.example.com
LANTERN_OIDC_ISSUER: https://auth.example.com/application/o/lantern
LANTERN_OIDC_CLIENT_ID: lantern
LANTERN_OIDC_CLIENT_SECRET: change-me
LANTERN_OIDC_NAME: Authentik            # shown as "Sign in with Authentik"
LANTERN_OIDC_ADMIN_GROUP: lantern-admins  # optional
```

How it behaves:

- A user is created automatically on first sign-in and matched on the provider's subject (`sub`)
  from then on. An existing local account with the same name is **never** taken over; the SSO user gets a suffix.
- **Group sync needs a prefix.** Set `LANTERN_OIDC_GROUP_PREFIX`, e.g. `lantern-`. Without it, the
  provider's groups are ignored and groups are managed by hand under **Admin → Users**.
- With a prefix, every provider group starting with it (from the `groups` claim in the ID token or the
  userinfo endpoint) is **created automatically** the first time someone signs in with it, and the user's
  memberships in those groups are synced on every sign-in. You only give the groups access under
  **Admin → Categories**. SSO-created groups are marked **SSO** under **Admin → Groups**.
- The provider owns the prefixed groups: memberships in them set by hand are replaced at the next sign-in.
  Groups without the prefix are never touched, so you can still add SSO users to them by hand.
- Set `LANTERN_OIDC_CREATE_GROUPS=false` to only match prefixed groups that already exist in Lantern.
  Keycloak-style paths (`/lantern-ops`) lose the leading slash.
- **Access is re-checked while signed in.** Every `LANTERN_OIDC_RECHECK_SECONDS` (default 5 minutes)
  Lantern refreshes the user's tokens with the provider and re-syncs groups and admin role. A user who
  is removed from a group loses that access within that time; a user who is disabled or signed out at the
  provider is signed out of Lantern. This needs a refresh token: some providers (Authentik, Entra ID)
  only send one when `offline_access` is in `LANTERN_OIDC_SCOPES`. Without a refresh token the session
  ends when the access token expires.
- If the provider can't be reached, users stay signed in for `LANTERN_OIDC_MAX_OFFLINE_SECONDS`
  (default 1 hour) after the last successful check, then they are signed out.
- Members of `LANTERN_OIDC_ADMIN_GROUP` become admins (and lose admin when removed from it).
- Two-factor for SSO users is handled by the provider. Lantern's own MFA applies to local accounts only.
- Set `LANTERN_LOCAL_LOGIN=false` to hide the username/password form. Keep a way back in: if the
  provider is down, nobody can sign in.

## Permission model

```
User ──member of──▶ Group ──can read / can edit──▶ Category ──contains──▶ Articles ──contain──▶ Images
```

- `everyone` is a built-in group that automatically contains every signed-in user.
- **Can edit implies can read.**
- Articles a user cannot read do not exist for them: they don't appear in search and return 404.
- Images inherit the read permission of the article they belong to.
- Admins can read and edit everything and manage users, groups and categories.

## Configuration

All configuration is through environment variables.

| Variable | Default | Description |
|---|---|---|
| `LANTERN_ADMIN_PASSWORD` | – | Password for the first admin (min 8 chars). Required on first start unless SSO is configured; ignored afterwards |
| `LANTERN_ADMIN_USER` | `admin` | Username for the first admin |
| `LANTERN_DATA` | `./data` (`/data` in Docker) | Where the database and images are stored. In Docker it must be writable by uid 10001 (the compose file uses a named volume, which is) |
| `LANTERN_ADDR` | `0.0.0.0:8080` | Listen address |
| `LANTERN_SECURE_COOKIES` | `false` | Set to `true` when served over HTTPS |
| `LANTERN_REQUIRE_MFA` | `false` | Require every local account to set up MFA before using the app |
| `LANTERN_PUBLIC_URL` | – | The address users open, e.g. `https://lantern.example.com`. Required for SSO |
| `LANTERN_LOCAL_LOGIN` | `true` | Set `false` to allow SSO sign-in only |
| `LANTERN_OIDC_ISSUER` | – | Provider issuer URL. Setting it (with client ID and public URL) enables SSO |
| `LANTERN_OIDC_CLIENT_ID` | – | Client ID from the provider |
| `LANTERN_OIDC_CLIENT_SECRET` | – | Client secret (omit for public clients) |
| `LANTERN_OIDC_NAME` | `SSO` | Button text: "Sign in with …" |
| `LANTERN_OIDC_SCOPES` | `openid profile email groups` | Requested scopes |
| `LANTERN_OIDC_GROUPS_CLAIM` | `groups` | Claim that holds the user's groups |
| `LANTERN_OIDC_ADMIN_GROUP` | – | Provider group whose members become admins |
| `LANTERN_OIDC_CREATE_GROUPS` | `true` | Create Lantern groups for new prefixed provider groups at sign-in |
| `LANTERN_OIDC_RECHECK_SECONDS` | `300` | How often a signed-in SSO user is re-checked with the provider (min 30) |
| `LANTERN_OIDC_MAX_OFFLINE_SECONDS` | `3600` | How long SSO users stay signed in while the provider is unreachable |
| `LANTERN_OIDC_GROUP_PREFIX` | – | **Required for group sync.** Provider groups starting with this prefix are synced (case-insensitive) |

## Running in production

- **Security:** see [SECURITY.md](SECURITY.md) for the audit and the security model. Accounts are locked
  for 1–15 minutes after 5 wrong passwords or MFA codes. An admin can unlock someone at once by setting
  a new password for them. `LANTERN_OIDC_ISSUER` must be `https://`.

- **Put it behind a reverse proxy with HTTPS** (nginx, Caddy, Traefik …) and set `LANTERN_SECURE_COOKIES=true`.
  The app checks that the `Origin` of every POST matches the `Host` header, so the proxy must pass `Host` through unchanged.
- **Encryption at rest:** the app stores data unencrypted. Put the data folder on an encrypted disk
  (LUKS, ZFS native encryption, or your cloud provider's volume encryption).
- **Backups:** everything lives in the data folder (`lantern.db` + `files/`). For a consistent
  copy while running:

  ```bash
  sqlite3 data/lantern.db ".backup data/backup.db"
  ```

- **Health check:** the image runs `lantern healthcheck`, which Docker uses to mark the container healthy.
- **Lost phone?** An admin can reset a user's MFA under **Admin → Users**.

## Development

Requirements: Rust (stable, edition 2024).

```bash
LANTERN_ADMIN_PASSWORD=devpassword cargo run
# → http://localhost:8080, sign in as admin / devpassword
```

Build the same static binary the Docker image uses:

```bash
rustup target add x86_64-unknown-linux-musl
CC_x86_64_unknown_linux_musl=musl-gcc cargo build --release --target x86_64-unknown-linux-musl
```

### Project layout

```
src/
  main.rs      Router, config, healthcheck
  db.rs        Schema, permission helpers (can_read / can_write)
  auth.rs      Sign-in, sessions, MFA, account page, CSRF/CSP middleware
  oidc.rs      Single sign-on (OpenID Connect, PKCE)
  articles.rs  Search, view, edit, save, history, restore, preview
  files.rs     Image upload and permission-checked serving
  admin.rs     Users, groups, categories
  md.rs        Markdown → sanitized HTML with highlighted code
  views.rs     All HTML (maud templates)
static/
  app.css      All styles
  app.js       Editor highlighting, image paste/drop, copy buttons (~200 lines)
  htmx.min.js  Live search and preview
```

### Tech

[axum](https://github.com/tokio-rs/axum) · [SQLite](https://sqlite.org) + FTS5 via [rusqlite](https://github.com/rusqlite/rusqlite) ·
[maud](https://maud.lambda.xyz) · [htmx](https://htmx.org) · [pulldown-cmark](https://github.com/pulldown-cmark/pulldown-cmark) ·
[ammonia](https://github.com/rust-ammonia/ammonia) · [syntect](https://github.com/trishume/syntect) ·
[argon2](https://github.com/RustCrypto/password-hashes) · [totp-rs](https://github.com/constantoine/totp-rs) ·
[reqwest](https://github.com/seanmonstar/reqwest) (rustls)

## License

Lantern is free software, licensed under the
[GNU Affero General Public License v3.0 or later](LICENSE) (`AGPL-3.0-or-later`).

In short:

- You may use, study, change and share Lantern, also commercially.
- If you share Lantern or a changed version, you must share the full source code under the same license.
- If you run a changed version as a service that other people use over a network, you must offer
  those users the source code of your version. Running it as a web app does not get around the license.
- The license can never be taken away from code that has already been released under it.

The full terms are in [LICENSE](LICENSE). The vendored `static/htmx.min.js` is htmx, licensed under 0BSD.
Rust dependencies use permissive licenses (MIT, Apache-2.0, BSD, ISC, MPL-2.0 and similar)
that are compatible with the AGPL.
