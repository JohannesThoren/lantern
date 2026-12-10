# Security

## Reporting a problem

Open a private security advisory on GitHub (Security → Report a vulnerability) rather than a public issue.

## Audit – December 2026

A manual review of the whole code base (about 3 100 lines of Rust and JavaScript), plus `cargo audit` on
all 269 dependencies. Every finding below was fixed in the same change and verified with a request-level test.

### Findings

| # | Severity | Finding | Fix |
|---|----------|---------|-----|
| 1 | **High** | **MFA could be brute-forced.** Wrong codes were limited per pending session (5), but someone with the password could start new sessions without limit. That allowed unlimited guesses at the 6-digit code. Passwords had no throttling either. | Failed passwords and MFA codes now count per account. From the 6th failure the account is locked for 1, 2, 4 … minutes (max 15). The counter is only reset after a *complete* sign-in, so a correct password alone doesn't reset it. During a lock-out the error message and timing are the same as for a wrong password. |
| 2 | Medium | **TOTP codes could be replayed.** A code stayed valid for its whole ±30 s window, even after use. | The last used time step is stored; a code from that step or earlier is rejected. Comparison is constant-time. |
| 3 | Medium | **Availability: 177 `unwrap()` calls and a mutex that could be poisoned.** A single database or disk error (e.g. full disk) panicked while holding the database lock. Every later request then panicked as well, until a restart. | No `unwrap`/`expect` anywhere: handlers return `AppResult`, errors are logged and answered with a plain 500. The lock recovers from poisoning. Enforced by `#![deny(clippy::unwrap_used, clippy::expect_used)]`. |
| 4 | Medium | **Old versions leaked content from hidden categories.** If an article was moved from a restricted category to an open one, its earlier versions (and their titles in the history) could be read by anyone who can read the new category. | Each version is checked against the read permission of the category it was saved in, for viewing, history and restore. |
| 5 | Medium | **Plain-HTTP SSO provider was accepted.** The ID token's signature is not checked (it comes straight from the token endpoint, OIDC Core 3.1.3.7), so TLS is what authenticates it. | `LANTERN_OIDC_ISSUER` must be `https://`. Plain HTTP is only allowed on loopback, for development. |
| 6 | Medium | **Changing the password or MFA did not end other sessions.** A stolen session stayed valid for up to 14 days. | Password change and MFA on/off now sign out all other sessions of that user. |
| 7 | Low | **MFA could be replaced without the old authenticator.** A hijacked session could swap in the attacker's TOTP secret. | Setting up MFA while it is on is refused. Turn it off first, which requires a valid code. |
| 8 | Low | **Database lock held while rendering Markdown.** One large article could stall every other request. Article size was unlimited. | Rendering happens after the lock is released. Articles are capped at 512 KB. |
| 9 | Low | **Unlimited unsaved uploads.** Any writer could fill the disk with images never saved in an article. | Max 50 unsaved images per user. |
| 10 | Low | **Text injection on the sign-in page.** `/login/oidc/callback?error_description=…` showed attacker-chosen text, e.g. a fake support number. | The provider's text is logged, not shown. Only a sanitized error code is displayed. |
| 11 | Low | **Missing headers.** No HSTS and no `form-action` in the CSP. | `Strict-Transport-Security` is sent when `LANTERN_SECURE_COOKIES=true`; the CSP now has `form-action 'self'`. Server-side validation of group names was added too. |

### Checked and found sound

- **Access control:** every article, version, history and image handler checks `can_read`/`can_write`. Hidden content returns 404. Search filters by readable categories. Moving an article needs write access to both categories.
- **XSS:** Markdown is sanitized by ammonia after rendering. `hx-*`/`data-*` attributes, `style` and `<script>` are stripped. Highlighted code is built from escaped text. The CSP blocks inline scripts and external hosts, including tracking images. The editor's highlighter escapes before adding markup.
- **SQL injection:** all values are bound parameters. The only formatted SQL holds integer ids, and FTS input is reduced to quoted alphanumeric tokens.
- **CSRF:** every non-GET request needs an `Origin`/`Referer` matching `Host`, and cookies are `SameSite=Lax`.
- **Sessions:** 256-bit random tokens in `HttpOnly` cookies. A new token is issued at every sign-in, so session fixation doesn't work.
- **Passwords:** Argon2id, run off the async runtime. Unknown users get the same timing as known ones.
- **Uploads:** the file type is read from the bytes (png/jpg/gif/webp only, no SVG). Files are stored under numeric names, served with `nosniff`, and inherit the article's permission.
- **SSO:** PKCE S256, state bound to a browser cookie, nonce, and iss/aud/azp/exp checks. Users are matched on `sub`, never on username. Group sync is limited to a prefix. Access is re-checked with the provider while signed in.
- **Container:** static binary on Alpine, runs as uid 10001.

### Accepted / out of scope

- `style-src 'unsafe-inline'` is required by syntect's highlighted code. User content can't use it, because ammonia removes `style` attributes.
- The ID token signature is not verified. This is allowed by OIDC Core 3.1.3.7 since the token comes from the token endpoint over TLS (now enforced, see #5).
- Data at rest is not encrypted by the app. Use disk encryption (LUKS, ZFS native encryption). The database holds TOTP secrets and SSO refresh tokens.
- Lock-out is per account, so an attacker can keep someone locked out for up to 15 minutes at a time. That is the usual trade-off against online guessing. Put the app behind a reverse proxy with rate limiting if this matters.
- Signing out of Lantern doesn't sign the user out at the SSO provider.
- `cargo audit`: no vulnerabilities. One warning: `bincode` 1.3.3 (pulled in by syntect) is unmaintained (RUSTSEC-2025-0141). It is only used to load syntect's built-in syntax definitions, never on user input.
