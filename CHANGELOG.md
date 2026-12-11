# Changelog

## Unreleased

- Licensed under AGPL-3.0-or-later. See [LICENSE](LICENSE).
- Docker: the default compose file uses a named data volume, and a permission error on the data folder now explains how to fix it.

## v0.1.0 – 2026-12-10

First release.

### Features

- Search-first knowledge base with full-text search (SQLite FTS5) and direct jumps to `KB-0001`-style IDs.
- Markdown articles with syntax-highlighted code blocks, a colored editor and live preview.
- Images by paste or drag-and-drop. Images inherit the permission of their article.
- Categories with read/edit permission per group. Hidden content returns 404.
- Full version history with restore and conflict detection.
- Local accounts with Argon2 passwords and optional or required TOTP MFA.
- Single sign-on (OIDC, authorization code + PKCE):
  - groups are synced and created automatically, which requires a prefix
  - the admin role can come from a provider group
  - access is re-checked with the provider while users are signed in
- Static ~8 MB binary in a small Alpine Docker image, running as a non-root user.

### Security

A full audit was done before the release. All findings are fixed; details are in [SECURITY.md](SECURITY.md).

- Accounts are locked for 1–15 minutes after 5 wrong passwords or MFA codes. Before this, the MFA code could be brute-forced.
- TOTP codes are single-use, so they can't be replayed.
- Changing the password or turning MFA on/off signs out all other sessions.
- MFA can't be replaced with a new authenticator while it is on.
- The SSO issuer must use HTTPS (plain HTTP only on loopback, for development).
- Old versions of an article are checked against the category they were saved in, so content can't leak from hidden categories.
- No `unwrap()`/`expect()` anywhere: errors give a logged 500 instead of taking the server down. Enforced with clippy.
- Markdown is rendered outside the database lock. Articles are capped at 512 KB, and each user can have at most 50 unsaved uploads.
- The sign-in page no longer shows text from the SSO callback URL. HSTS and CSP `form-action` were added.
