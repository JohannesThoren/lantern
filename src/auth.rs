// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Johannes Thorén

//! Sign-in: local accounts with TOTP MFA, sessions, the `CurrentUser`/`AdminUser` extractors,
//! the account page, and the CSRF/security-header middleware. SSO lives in `oidc.rs`.

use argon2::password_hash::{rand_core::OsRng, PasswordHash, PasswordHasher, PasswordVerifier, SaltString};
use argon2::Argon2;
use axum::extract::{FromRequestParts, Request, State};
use axum::http::{request::Parts, HeaderValue, Method, StatusCode};
use axum::middleware::Next;
use axum::response::{IntoResponse, Redirect, Response};
use axum::Form;
use axum_extra::extract::cookie::{Cookie, CookieJar, SameSite};
use rand::RngCore;
use rusqlite::{params, Connection, OptionalExtension};
use serde::Deserialize;
use totp_rs::{Algorithm, Secret, TOTP};

use crate::db::{self, User};
use crate::error::{AppError, AppResult};
use crate::{views, AppState};

pub const COOKIE: &str = "lantern_session";
const SESSION_SECS: i64 = 60 * 60 * 24 * 14;
const PENDING_SECS: i64 = 60 * 5;
/// Wrong codes allowed within one pending MFA session.
const MAX_MFA_FAILS: i64 = 5;
/// Wrong passwords or MFA codes per account before it is locked for a while.
const FREE_FAILS: i64 = 5;
/// Longest lock-out after repeated failures.
const MAX_LOCK_SECS: i64 = 15 * 60;
const TOTP_STEP: u64 = 30;
const SIGN_IN_FAILED: &str = "Wrong username or password, or too many attempts. Wait a few minutes and try again.";

pub fn hash_password(pw: &str) -> Option<String> {
    let salt = SaltString::generate(&mut OsRng);
    Argon2::default().hash_password(pw.as_bytes(), &salt).ok().map(|h| h.to_string())
}

pub fn verify_password(pw: &str, hash: &str) -> bool {
    PasswordHash::new(hash)
        .map(|h| Argon2::default().verify_password(pw.as_bytes(), &h).is_ok())
        .unwrap_or(false)
}

/// Hashes off the async runtime (Argon2 is deliberately slow).
pub async fn hash_password_async(pw: String) -> AppResult<String> {
    tokio::task::spawn_blocking(move || hash_password(&pw))
        .await?
        .ok_or_else(|| AppError("password hashing failed".into()))
}

pub fn new_token() -> String {
    let mut b = [0u8; 32];
    rand::thread_rng().fill_bytes(&mut b);
    b.iter().map(|x| format!("{x:02x}")).collect()
}

pub fn totp_for(secret_b32: &str, username: &str) -> Option<TOTP> {
    let bytes = Secret::Encoded(secret_b32.to_string()).to_bytes().ok()?;
    TOTP::new(Algorithm::SHA1, 6, 1, TOTP_STEP, bytes, Some("Lantern".into()), username.replace(':', "_")).ok()
}

fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len() && a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

/// Checks a TOTP code and returns the time step it belongs to. Accepts the previous, current and
/// next step (clock drift). Codes from a step at or before `last_step` are rejected, so a code that
/// was already used (or seen over someone's shoulder) cannot be replayed.
pub fn verify_code(secret_b32: &str, username: &str, code: &str, last_step: i64) -> Option<i64> {
    let code: String = code.chars().filter(|c| c.is_ascii_digit()).collect();
    let totp = totp_for(secret_b32, username)?;
    let now = u64::try_from(db::now()).ok()?;
    let mut hit = None;
    for t in [now.saturating_sub(TOTP_STEP), now, now + TOTP_STEP] {
        let step = (t / TOTP_STEP) as i64;
        // No early exit: every candidate is compared, so timing doesn't reveal which one matched.
        if ct_eq(totp.generate(t).as_bytes(), code.as_bytes()) && step > last_step {
            hit = Some(step);
        }
    }
    hit
}

pub fn new_totp_secret() -> Option<String> {
    match Secret::generate_secret().to_encoded() {
        Secret::Encoded(s) => Some(s),
        Secret::Raw(_) => None,
    }
}

fn token_from(parts: &Parts) -> Option<String> {
    CookieJar::from_headers(&parts.headers).get(COOKIE).map(|c| c.value().to_string())
}

fn to_login(parts: &Parts, to: &'static str) -> Response {
    if parts.headers.contains_key("hx-request") {
        let mut r = StatusCode::UNAUTHORIZED.into_response();
        r.headers_mut().insert("HX-Redirect", HeaderValue::from_static(to));
        r
    } else {
        Redirect::to(to).into_response()
    }
}

/// Signed-in user who has passed MFA. Otherwise the browser is sent to the right step.
pub struct CurrentUser(pub User);

impl FromRequestParts<AppState> for CurrentUser {
    type Rejection = Response;

    async fn from_request_parts(parts: &mut Parts, state: &AppState) -> Result<Self, Self::Rejection> {
        let Some(t) = token_from(parts) else { return Err(to_login(parts, "/login")) };
        // SSO sessions are re-checked with the provider so revoked access ends while signed in.
        let is_sso: bool = state
            .conn()
            .query_row("SELECT oidc = 1 FROM sessions WHERE token = ?1", [&t], |r| r.get(0))
            .optional()
            .map_err(|e| AppError::from(e).into_response())?
            .unwrap_or(false);
        if is_sso {
            let ok = match &state.oidc {
                Some(oidc) => crate::oidc::verify_session(state, oidc, &t).await,
                None => {
                    // SSO was switched off: its sessions can no longer be checked.
                    end_session(state, &t);
                    false
                }
            };
            if !ok {
                return Err(to_login(parts, "/login"));
            }
        }
        let row = state
            .conn()
            .query_row(
                "SELECT u.id, u.username, u.is_admin, s.mfa_ok, u.totp_secret IS NOT NULL OR u.auth_provider != 'local'
                 FROM sessions s JOIN users u ON u.id = s.user_id
                 WHERE s.token = ?1 AND s.expires_at > ?2",
                params![t, db::now()],
                |r| {
                    Ok((
                        User { id: r.get(0)?, username: r.get(1)?, is_admin: r.get::<_, i64>(2)? == 1 },
                        r.get::<_, i64>(3)? == 1,
                        r.get::<_, bool>(4)?,
                    ))
                },
            )
            .optional()
            .map_err(|e| AppError::from(e).into_response())?;
        match row {
            None => Err(to_login(parts, "/login")),
            Some((_, false, _)) => Err(to_login(parts, "/login/mfa")),
            Some((u, true, has_mfa)) => {
                let path = parts.uri.path();
                if state.require_mfa && !has_mfa && !path.starts_with("/account") && path != "/logout" {
                    return Err(to_login(parts, "/account"));
                }
                Ok(CurrentUser(u))
            }
        }
    }
}

/// Admin requirement on top of CurrentUser.
pub struct AdminUser(pub User);

impl FromRequestParts<AppState> for AdminUser {
    type Rejection = Response;

    async fn from_request_parts(parts: &mut Parts, state: &AppState) -> Result<Self, Self::Rejection> {
        let CurrentUser(u) = CurrentUser::from_request_parts(parts, state).await?;
        if u.is_admin { Ok(AdminUser(u)) } else { Err((StatusCode::FORBIDDEN, "Admin required").into_response()) }
    }
}

/// CSRF protection: state-changing requests must come from the same host (Origin/Referer).
/// Also sets the security headers on every response.
pub async fn same_origin(State(st): State<AppState>, req: Request, next: Next) -> Response {
    if req.method() != Method::GET && req.method() != Method::HEAD {
        let host = req.headers().get("host").and_then(|h| h.to_str().ok()).unwrap_or("");
        let src = req
            .headers()
            .get("origin")
            .or_else(|| req.headers().get("referer"))
            .and_then(|h| h.to_str().ok());
        let ok = !host.is_empty()
            && src
                .and_then(|s| s.split("://").nth(1))
                .map(|s| s.split('/').next() == Some(host))
                .unwrap_or(false);
        if !ok {
            return (StatusCode::FORBIDDEN, "Invalid request origin").into_response();
        }
    }
    let mut res = next.run(req).await;
    let h = res.headers_mut();
    // 'unsafe-inline' for styles is needed by syntect's highlighted code (style attributes).
    // User HTML can't use it: ammonia strips style attributes and <style>.
    h.insert(
        "content-security-policy",
        HeaderValue::from_static(
            "default-src 'self'; img-src 'self' data:; style-src 'self' 'unsafe-inline'; script-src 'self'; \
             object-src 'none'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'",
        ),
    );
    h.insert("x-content-type-options", HeaderValue::from_static("nosniff"));
    h.insert("referrer-policy", HeaderValue::from_static("same-origin"));
    if st.secure_cookies {
        h.insert("strict-transport-security", HeaderValue::from_static("max-age=31536000"));
    }
    res
}

pub fn login_view(st: &AppState, error: Option<&str>) -> views::Page {
    let sso = st.oidc.as_ref().map(|o| o.cfg.name.as_str());
    views::login(error, sso, st.local_login)
}

pub async fn login_page(State(st): State<AppState>) -> impl IntoResponse {
    login_view(&st, None)
}

fn end_session(st: &AppState, token: &str) {
    if let Err(e) = st.conn().execute("DELETE FROM sessions WHERE token = ?1", [token]) {
        db::tracing_log(&format!("could not delete session: {e}"));
    }
}

/// Signs the user out everywhere except the given session (after a password or MFA change).
fn end_other_sessions(conn: &Connection, uid: i64, keep: &str) -> rusqlite::Result<()> {
    conn.execute("DELETE FROM sessions WHERE user_id = ?1 AND token != ?2", params![uid, keep])?;
    Ok(())
}

fn insert_session(conn: &Connection, uid: i64, secs: i64, mfa_ok: bool) -> rusqlite::Result<String> {
    let token = new_token();
    conn.execute("DELETE FROM sessions WHERE expires_at < ?1", [db::now()])?;
    conn.execute(
        "INSERT INTO sessions(token, user_id, expires_at, mfa_ok) VALUES (?1, ?2, ?3, ?4)",
        params![token, uid, db::now() + secs, mfa_ok as i64],
    )?;
    Ok(token)
}

/// Creates a fully signed-in session (used after SSO) and returns its cookie.
pub fn create_session(st: &AppState, uid: i64) -> AppResult<Cookie<'static>> {
    let token = insert_session(&st.conn(), uid, SESSION_SECS, true)?;
    Ok(session_cookie(st, token, SESSION_SECS))
}

fn session_cookie(st: &AppState, token: String, secs: i64) -> Cookie<'static> {
    Cookie::build((COOKIE, token))
        .path("/")
        .http_only(true)
        .same_site(SameSite::Lax)
        .secure(st.secure_cookies)
        .max_age(time::Duration::seconds(secs))
        .build()
}

/// Counts a failed password or MFA code. From the 6th failure the account is locked for
/// 1, 2, 4 … minutes (max 15), which stops online guessing of passwords and of MFA codes.
fn record_failure(conn: &Connection, uid: i64) -> rusqlite::Result<()> {
    let fails: i64 =
        conn.query_row("UPDATE users SET login_fails = login_fails + 1 WHERE id = ?1 RETURNING login_fails", [uid], |r| {
            r.get(0)
        })?;
    if fails >= FREE_FAILS {
        let secs = (60i64 << (fails - FREE_FAILS).min(10)).min(MAX_LOCK_SECS);
        conn.execute("UPDATE users SET locked_until = ?2 WHERE id = ?1", params![uid, db::now() + secs])?;
        db::tracing_log(&format!("user id {uid} locked for {secs} s after {fails} failed sign-in attempts"));
    }
    Ok(())
}

fn record_success(conn: &Connection, uid: i64) -> rusqlite::Result<()> {
    conn.execute("UPDATE users SET login_fails = 0, locked_until = 0 WHERE id = ?1", [uid])?;
    Ok(())
}

#[derive(Deserialize)]
pub struct LoginForm {
    username: String,
    password: String,
}

pub async fn login(State(st): State<AppState>, jar: CookieJar, Form(f): Form<LoginForm>) -> AppResult {
    if !st.local_login {
        return Ok(login_view(&st, Some("Password sign-in is disabled. Use single sign-on.")).into_response());
    }
    let row: Option<(i64, Option<String>, bool, i64)> = st
        .conn()
        .query_row(
            "SELECT id, password_hash, totp_secret IS NOT NULL, locked_until FROM users
             WHERE username = ?1 AND auth_provider = 'local'",
            [f.username.trim()],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
        )
        .optional()?;
    let pw = f.password;
    let ok = match row {
        Some((id, Some(hash), has_mfa, locked_until)) if locked_until <= db::now() => {
            let good = tokio::task::spawn_blocking(move || verify_password(&pw, &hash)).await?;
            if !good {
                record_failure(&st.conn(), id)?;
            }
            good.then_some((id, has_mfa))
        }
        _ => {
            // Unknown user, SSO user or locked account: spend the same time as a real check.
            let _ = tokio::task::spawn_blocking(move || hash_password(&pw)).await;
            None
        }
    };
    let Some((uid, has_mfa)) = ok else {
        return Ok(login_view(&st, Some(SIGN_IN_FAILED)).into_response());
    };
    let secs = if has_mfa { PENDING_SECS } else { SESSION_SECS };
    let token = {
        let conn = st.conn();
        // With MFA the failure counter is only reset once the code is right too.
        if !has_mfa {
            record_success(&conn, uid)?;
        }
        insert_session(&conn, uid, secs, !has_mfa)?
    };
    let to = if has_mfa { "/login/mfa" } else { "/" };
    Ok((jar.add(session_cookie(&st, token, secs)), Redirect::to(to)).into_response())
}

pub async fn mfa_page() -> impl IntoResponse {
    views::mfa_login(None)
}

#[derive(Deserialize)]
pub struct CodeForm {
    pub code: String,
}

pub async fn mfa_verify(State(st): State<AppState>, jar: CookieJar, Form(f): Form<CodeForm>) -> AppResult {
    let Some(token) = jar.get(COOKIE).map(|c| c.value().to_string()) else {
        return Ok(Redirect::to("/login").into_response());
    };
    let conn = st.conn();
    let row: Option<(i64, String, String, i64, i64, i64)> = conn
        .query_row(
            "SELECT u.id, u.username, u.totp_secret, u.totp_last_step, u.locked_until, s.mfa_fails
             FROM sessions s JOIN users u ON u.id = s.user_id
             WHERE s.token = ?1 AND s.mfa_ok = 0 AND s.expires_at > ?2 AND u.totp_secret IS NOT NULL",
            params![token, db::now()],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?, r.get(5)?)),
        )
        .optional()?;
    let Some((uid, username, secret, last_step, locked_until, fails)) = row else {
        return Ok(Redirect::to("/login").into_response());
    };
    // A lock set while this pending session was open applies here too.
    if locked_until > db::now() {
        conn.execute("DELETE FROM sessions WHERE token = ?1", [&token])?;
        return Ok(login_view(&st, Some(SIGN_IN_FAILED)).into_response());
    }
    if let Some(step) = verify_code(&secret, &username, &f.code, last_step) {
        conn.execute("UPDATE users SET totp_last_step = ?2 WHERE id = ?1", params![uid, step])?;
        record_success(&conn, uid)?;
        conn.execute(
            "UPDATE sessions SET mfa_ok = 1, mfa_fails = 0, expires_at = ?2 WHERE token = ?1",
            params![token, db::now() + SESSION_SECS],
        )?;
        drop(conn);
        return Ok((jar.add(session_cookie(&st, token, SESSION_SECS)), Redirect::to("/")).into_response());
    }
    record_failure(&conn, uid)?;
    if fails + 1 >= MAX_MFA_FAILS {
        conn.execute("DELETE FROM sessions WHERE token = ?1", [&token])?;
        return Ok(login_view(&st, Some("Too many wrong codes. Sign in again.")).into_response());
    }
    conn.execute("UPDATE sessions SET mfa_fails = mfa_fails + 1 WHERE token = ?1", [&token])?;
    Ok(views::mfa_login(Some("Wrong code. Try again.")).into_response())
}

pub async fn logout(State(st): State<AppState>, jar: CookieJar) -> Response {
    if let Some(c) = jar.get(COOKIE) {
        end_session(&st, c.value());
    }
    (jar.remove(Cookie::build(COOKIE).path("/").build()), Redirect::to("/login")).into_response()
}

// ---------- Account: MFA and password ----------

struct AccountState {
    mfa_enabled: bool,
    pending: Option<String>,
    sso: bool,
    totp_secret: Option<String>,
    last_step: i64,
}

fn account_state(st: &AppState, uid: i64) -> rusqlite::Result<AccountState> {
    st.conn().query_row(
        "SELECT totp_secret, totp_pending, auth_provider != 'local', totp_last_step FROM users WHERE id = ?1",
        [uid],
        |r| {
            let secret: Option<String> = r.get(0)?;
            Ok(AccountState {
                mfa_enabled: secret.is_some(),
                pending: r.get(1)?,
                sso: r.get(2)?,
                totp_secret: secret,
                last_step: r.get(3)?,
            })
        },
    )
}

fn current_token(jar: &CookieJar) -> String {
    jar.get(COOKIE).map(|c| c.value().to_string()).unwrap_or_default()
}

pub fn account_view(st: &AppState, u: &User, msg: Option<&str>, err: Option<&str>) -> AppResult {
    let a = account_state(st, u.id)?;
    if a.sso {
        let name = st.oidc.as_ref().map(|o| o.cfg.name.as_str()).unwrap_or("SSO");
        return Ok(views::account_sso(u, name).into_response());
    }
    let setup = a.pending.and_then(|s| {
        let t = totp_for(&s, &u.username)?;
        Some((t.get_qr_base64().ok()?, s))
    });
    Ok(views::account(u, a.mfa_enabled, st.require_mfa, setup.as_ref().map(|(q, s)| (q.as_str(), s.as_str())), msg, err)
        .into_response())
}

pub async fn account(State(st): State<AppState>, CurrentUser(u): CurrentUser) -> AppResult {
    account_view(&st, &u, None, None)
}

pub async fn mfa_start(State(st): State<AppState>, CurrentUser(u): CurrentUser) -> AppResult {
    let a = account_state(&st, u.id)?;
    if a.sso {
        return Ok(Redirect::to("/account").into_response());
    }
    // Replacing an active authenticator needs the old one: turn MFA off first (that asks for a code).
    if a.mfa_enabled {
        return account_view(&st, &u, None, Some("MFA is already on. Turn it off first to set up a new authenticator."));
    }
    let secret = new_totp_secret().ok_or_else(|| AppError("could not create a TOTP secret".into()))?;
    st.conn().execute("UPDATE users SET totp_pending = ?2 WHERE id = ?1", params![u.id, secret])?;
    Ok(Redirect::to("/account").into_response())
}

pub async fn mfa_confirm(
    State(st): State<AppState>,
    CurrentUser(u): CurrentUser,
    jar: CookieJar,
    Form(f): Form<CodeForm>,
) -> AppResult {
    let a = account_state(&st, u.id)?;
    let Some(secret) = a.pending else { return Ok(Redirect::to("/account").into_response()) };
    let Some(step) = verify_code(&secret, &u.username, &f.code, a.last_step) else {
        return account_view(&st, &u, None, Some("Wrong code. Check your phone's clock and try again."));
    };
    {
        let conn = st.conn();
        conn.execute(
            "UPDATE users SET totp_secret = totp_pending, totp_pending = NULL, totp_last_step = ?2 WHERE id = ?1",
            params![u.id, step],
        )?;
        end_other_sessions(&conn, u.id, &current_token(&jar))?;
    }
    account_view(&st, &u, Some("MFA is enabled. You were signed out on your other devices."), None)
}

pub async fn mfa_disable(
    State(st): State<AppState>,
    CurrentUser(u): CurrentUser,
    jar: CookieJar,
    Form(f): Form<CodeForm>,
) -> AppResult {
    if st.require_mfa {
        return account_view(&st, &u, None, Some("MFA is required on this server and cannot be turned off."));
    }
    let a = account_state(&st, u.id)?;
    let step = a.totp_secret.as_deref().and_then(|s| verify_code(s, &u.username, &f.code, a.last_step));
    let Some(step) = step else {
        return account_view(&st, &u, None, Some("Wrong code."));
    };
    {
        let conn = st.conn();
        conn.execute("UPDATE users SET totp_secret = NULL, totp_last_step = ?2 WHERE id = ?1", params![u.id, step])?;
        end_other_sessions(&conn, u.id, &current_token(&jar))?;
    }
    account_view(&st, &u, Some("MFA is turned off."), None)
}

#[derive(Deserialize)]
pub struct PwForm {
    current: String,
    new: String,
}

pub async fn change_password(
    State(st): State<AppState>,
    CurrentUser(u): CurrentUser,
    jar: CookieJar,
    Form(f): Form<PwForm>,
) -> AppResult {
    if f.new.chars().count() < 8 {
        return account_view(&st, &u, None, Some("The new password must be at least 8 characters."));
    }
    let hash: Option<String> = st
        .conn()
        .query_row("SELECT password_hash FROM users WHERE id = ?1 AND auth_provider = 'local'", [u.id], |r| r.get(0))
        .optional()?
        .flatten();
    let cur = f.current;
    let ok = match hash {
        Some(h) => tokio::task::spawn_blocking(move || verify_password(&cur, &h)).await?,
        None => false,
    };
    if !ok {
        record_failure(&st.conn(), u.id)?;
        return account_view(&st, &u, None, Some("Current password is incorrect."));
    }
    let new_hash = hash_password_async(f.new).await?;
    {
        let conn = st.conn();
        conn.execute("UPDATE users SET password_hash = ?2 WHERE id = ?1", params![u.id, new_hash])?;
        end_other_sessions(&conn, u.id, &current_token(&jar))?;
    }
    account_view(&st, &u, Some("Password changed. You were signed out on your other devices."), None)
}
