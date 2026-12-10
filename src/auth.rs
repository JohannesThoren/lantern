//! Inloggning: lokala konton + TOTP-MFA. Byggt så att en OIDC-leverantör kan
//! läggas till senare: användare har `auth_provider` och `external_id`, och resten
//! av appen använder bara `db::User` från `CurrentUser`.

use argon2::password_hash::{rand_core::OsRng, PasswordHash, PasswordHasher, PasswordVerifier, SaltString};
use argon2::Argon2;
use axum::extract::{FromRequestParts, Request, State};
use axum::http::{request::Parts, Method, StatusCode};
use axum::middleware::Next;
use axum::response::{IntoResponse, Redirect, Response};
use axum::Form;
use axum_extra::extract::cookie::{Cookie, CookieJar, SameSite};
use rand::RngCore;
use rusqlite::{params, OptionalExtension};
use serde::Deserialize;
use totp_rs::{Algorithm, Secret, TOTP};

use crate::db::{self, User};
use crate::{views, AppState};

pub const COOKIE: &str = "lantern_session";
const SESSION_SECS: i64 = 60 * 60 * 24 * 14;
const PENDING_SECS: i64 = 60 * 5;
const MAX_MFA_FAILS: i64 = 5;

pub fn hash_password(pw: &str) -> String {
    let salt = SaltString::generate(&mut OsRng);
    Argon2::default().hash_password(pw.as_bytes(), &salt).unwrap().to_string()
}

pub fn verify_password(pw: &str, hash: &str) -> bool {
    PasswordHash::new(hash)
        .map(|h| Argon2::default().verify_password(pw.as_bytes(), &h).is_ok())
        .unwrap_or(false)
}

pub fn new_token() -> String {
    let mut b = [0u8; 32];
    rand::thread_rng().fill_bytes(&mut b);
    b.iter().map(|x| format!("{x:02x}")).collect()
}

pub fn totp_for(secret_b32: &str, username: &str) -> Option<TOTP> {
    let bytes = Secret::Encoded(secret_b32.to_string()).to_bytes().ok()?;
    TOTP::new(Algorithm::SHA1, 6, 1, 30, bytes, Some("Lantern".into()), username.replace(':', "_")).ok()
}

pub fn check_code(secret_b32: &str, username: &str, code: &str) -> bool {
    let code: String = code.chars().filter(|c| c.is_ascii_digit()).collect();
    totp_for(secret_b32, username)
        .map(|t| t.check_current(&code).unwrap_or(false))
        .unwrap_or(false)
}

pub fn new_totp_secret() -> String {
    match Secret::generate_secret().to_encoded() {
        Secret::Encoded(s) => s,
        _ => unreachable!(),
    }
}

fn token_from(parts: &Parts) -> Option<String> {
    CookieJar::from_headers(&parts.headers).get(COOKIE).map(|c| c.value().to_string())
}

fn to_login(parts: &Parts, to: &str) -> Response {
    if parts.headers.contains_key("hx-request") {
        let mut r = StatusCode::UNAUTHORIZED.into_response();
        r.headers_mut().insert("HX-Redirect", to.parse().unwrap());
        r
    } else {
        Redirect::to(to).into_response()
    }
}

/// Inloggad användare med klar MFA. Annars skickas man till rätt steg.
pub struct CurrentUser(pub User);

impl FromRequestParts<AppState> for CurrentUser {
    type Rejection = Response;

    async fn from_request_parts(parts: &mut Parts, state: &AppState) -> Result<Self, Self::Rejection> {
        let Some(t) = token_from(parts) else { return Err(to_login(parts, "/login")) };
        // SSO sessions are re-checked with the provider so revoked access ends while signed in.
        let is_sso: bool = {
            let conn = state.db.lock().unwrap();
            conn.query_row("SELECT oidc = 1 FROM sessions WHERE token = ?1", [&t], |r| r.get(0))
                .optional()
                .unwrap()
                .unwrap_or(false)
        };
        if is_sso {
            let ok = match &state.oidc {
                Some(oidc) => crate::oidc::verify_session(state, oidc, &t).await,
                None => {
                    // SSO was switched off: its sessions can no longer be checked.
                    state.db.lock().unwrap().execute("DELETE FROM sessions WHERE token = ?1", [&t]).unwrap();
                    false
                }
            };
            if !ok {
                return Err(to_login(parts, "/login"));
            }
        }
        let row = {
            let conn = state.db.lock().unwrap();
            conn.query_row(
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
            .unwrap()
        };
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

/// Admin-krav ovanpå CurrentUser.
pub struct AdminUser(pub User);

impl FromRequestParts<AppState> for AdminUser {
    type Rejection = Response;

    async fn from_request_parts(parts: &mut Parts, state: &AppState) -> Result<Self, Self::Rejection> {
        let CurrentUser(u) = CurrentUser::from_request_parts(parts, state).await?;
        if u.is_admin { Ok(AdminUser(u)) } else { Err((StatusCode::FORBIDDEN, "Admin required").into_response()) }
    }
}

/// Enkelt CSRF-skydd: POST måste komma från samma värd (Origin/Referer).
pub async fn same_origin(req: Request, next: Next) -> Response {
    if req.method() != Method::GET && req.method() != Method::HEAD {
        let host = req.headers().get("host").and_then(|h| h.to_str().ok()).unwrap_or("");
        let src = req
            .headers()
            .get("origin")
            .or_else(|| req.headers().get("referer"))
            .and_then(|h| h.to_str().ok());
        let ok = src
            .and_then(|s| s.split("://").nth(1))
            .map(|s| s.split('/').next() == Some(host))
            .unwrap_or(false);
        if !ok {
            return (StatusCode::FORBIDDEN, "Invalid request origin").into_response();
        }
    }
    let mut res = next.run(req).await;
    let h = res.headers_mut();
    h.insert(
        "content-security-policy",
        "default-src 'self'; img-src 'self' data:; style-src 'self' 'unsafe-inline'; script-src 'self'; \
         object-src 'none'; base-uri 'none'; frame-ancestors 'none'"
            .parse()
            .unwrap(),
    );
    h.insert("x-content-type-options", "nosniff".parse().unwrap());
    h.insert("referrer-policy", "same-origin".parse().unwrap());
    res
}

pub fn login_view(st: &AppState, error: Option<&str>) -> views::Page {
    let sso = st.oidc.as_ref().map(|o| o.cfg.name.as_str());
    views::login(error, sso, st.local_login)
}

pub async fn login_page(State(st): State<AppState>) -> impl IntoResponse {
    login_view(&st, None)
}

/// Creates a fully signed-in session (used after SSO) and returns its cookie.
pub fn create_session(st: &AppState, uid: i64) -> Cookie<'static> {
    let token = new_token();
    let conn = st.db.lock().unwrap();
    conn.execute("DELETE FROM sessions WHERE expires_at < ?1", [db::now()]).unwrap();
    conn.execute(
        "INSERT INTO sessions(token, user_id, expires_at, mfa_ok) VALUES (?1, ?2, ?3, 1)",
        params![token, uid, db::now() + SESSION_SECS],
    )
    .unwrap();
    drop(conn);
    session_cookie(st, token, SESSION_SECS)
}

#[derive(Deserialize)]
pub struct LoginForm {
    username: String,
    password: String,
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

pub async fn login(State(st): State<AppState>, jar: CookieJar, Form(f): Form<LoginForm>) -> Response {
    if !st.local_login {
        return login_view(&st, Some("Password sign-in is disabled. Use single sign-on.")).into_response();
    }
    let row: Option<(i64, Option<String>, bool)> = {
        let conn = st.db.lock().unwrap();
        conn.query_row(
            "SELECT id, password_hash, totp_secret IS NOT NULL FROM users WHERE username = ?1 AND auth_provider = 'local'",
            [f.username.trim()],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
        )
        .optional()
        .unwrap()
    };
    let pw = f.password.clone();
    let ok = match row {
        Some((id, Some(hash), has_mfa)) => {
            let good = tokio::task::spawn_blocking(move || verify_password(&pw, &hash)).await.unwrap();
            good.then_some((id, has_mfa))
        }
        _ => {
            // Jämn tidsåtgång oavsett om användaren finns.
            let _ = tokio::task::spawn_blocking(move || hash_password(&pw)).await;
            None
        }
    };
    let Some((uid, has_mfa)) = ok else {
        return login_view(&st, Some("Wrong username or password")).into_response();
    };
    let token = new_token();
    let secs = if has_mfa { PENDING_SECS } else { SESSION_SECS };
    {
        let conn = st.db.lock().unwrap();
        conn.execute("DELETE FROM sessions WHERE expires_at < ?1", [db::now()]).unwrap();
        conn.execute(
            "INSERT INTO sessions(token, user_id, expires_at, mfa_ok) VALUES (?1, ?2, ?3, ?4)",
            params![token, uid, db::now() + secs, !has_mfa as i64],
        )
        .unwrap();
    }
    let to = if has_mfa { "/login/mfa" } else { "/" };
    (jar.add(session_cookie(&st, token, secs)), Redirect::to(to)).into_response()
}

pub async fn mfa_page() -> impl IntoResponse {
    views::mfa_login(None)
}

#[derive(Deserialize)]
pub struct CodeForm {
    pub code: String,
}

pub async fn mfa_verify(State(st): State<AppState>, jar: CookieJar, Form(f): Form<CodeForm>) -> Response {
    let Some(token) = jar.get(COOKIE).map(|c| c.value().to_string()) else {
        return Redirect::to("/login").into_response();
    };
    let row: Option<(String, String, i64)> = {
        let conn = st.db.lock().unwrap();
        conn.query_row(
            "SELECT u.username, u.totp_secret, s.mfa_fails FROM sessions s JOIN users u ON u.id = s.user_id
             WHERE s.token = ?1 AND s.mfa_ok = 0 AND s.expires_at > ?2 AND u.totp_secret IS NOT NULL",
            params![token, db::now()],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
        )
        .optional()
        .unwrap()
    };
    let Some((username, secret, fails)) = row else {
        return Redirect::to("/login").into_response();
    };
    let conn = st.db.lock().unwrap();
    if check_code(&secret, &username, &f.code) {
        conn.execute(
            "UPDATE sessions SET mfa_ok = 1, mfa_fails = 0, expires_at = ?2 WHERE token = ?1",
            params![token, db::now() + SESSION_SECS],
        )
        .unwrap();
        return (jar.add(session_cookie(&st, token, SESSION_SECS)), Redirect::to("/")).into_response();
    }
    if fails + 1 >= MAX_MFA_FAILS {
        conn.execute("DELETE FROM sessions WHERE token = ?1", [&token]).unwrap();
        return login_view(&st, Some("Too many wrong codes. Sign in again.")).into_response();
    }
    conn.execute("UPDATE sessions SET mfa_fails = mfa_fails + 1 WHERE token = ?1", [&token]).unwrap();
    views::mfa_login(Some("Wrong code. Try again.")).into_response()
}

pub async fn logout(State(st): State<AppState>, jar: CookieJar) -> Response {
    if let Some(c) = jar.get(COOKIE) {
        let conn = st.db.lock().unwrap();
        conn.execute("DELETE FROM sessions WHERE token = ?1", [c.value()]).unwrap();
    }
    (jar.remove(Cookie::build(COOKIE).path("/").build()), Redirect::to("/login")).into_response()
}

// ---------- Konto: MFA och lösenord ----------

fn account_state(st: &AppState, uid: i64) -> (bool, Option<String>) {
    let conn = st.db.lock().unwrap();
    conn.query_row(
        "SELECT totp_secret IS NOT NULL, totp_pending FROM users WHERE id = ?1",
        [uid],
        |r| Ok((r.get(0)?, r.get(1)?)),
    )
    .unwrap()
}

fn is_sso(st: &AppState, uid: i64) -> bool {
    let conn = st.db.lock().unwrap();
    conn.query_row("SELECT auth_provider != 'local' FROM users WHERE id = ?1", [uid], |r| r.get(0))
        .unwrap()
}

pub fn account_view(st: &AppState, u: &User, msg: Option<&str>, err: Option<&str>) -> Response {
    let (enabled, pending) = account_state(st, u.id);
    let setup = pending.and_then(|s| {
        let t = totp_for(&s, &u.username)?;
        Some((t.get_qr_base64().ok()?, s))
    });
    if is_sso(st, u.id) {
        return views::account_sso(u, st.oidc.as_ref().map(|o| o.cfg.name.as_str()).unwrap_or("SSO")).into_response();
    }
    views::account(u, enabled, st.require_mfa, setup.as_ref().map(|(q, s)| (q.as_str(), s.as_str())), msg, err)
        .into_response()
}

pub async fn account(State(st): State<AppState>, CurrentUser(u): CurrentUser) -> Response {
    account_view(&st, &u, None, None)
}

pub async fn mfa_start(State(st): State<AppState>, CurrentUser(u): CurrentUser) -> Response {
    if is_sso(&st, u.id) {
        return Redirect::to("/account").into_response();
    }
    {
        let conn = st.db.lock().unwrap();
        conn.execute("UPDATE users SET totp_pending = ?2 WHERE id = ?1", params![u.id, new_totp_secret()])
            .unwrap();
    }
    Redirect::to("/account").into_response()
}

pub async fn mfa_confirm(State(st): State<AppState>, CurrentUser(u): CurrentUser, Form(f): Form<CodeForm>) -> Response {
    let (_, pending) = account_state(&st, u.id);
    let Some(secret) = pending else { return Redirect::to("/account").into_response() };
    if !check_code(&secret, &u.username, &f.code) {
        return account_view(&st, &u, None, Some("Wrong code. Check your phone's clock and try again."));
    }
    {
        let conn = st.db.lock().unwrap();
        conn.execute(
            "UPDATE users SET totp_secret = totp_pending, totp_pending = NULL WHERE id = ?1",
            [u.id],
        )
        .unwrap();
    }
    account_view(&st, &u, Some("MFA is enabled."), None)
}

pub async fn mfa_disable(State(st): State<AppState>, CurrentUser(u): CurrentUser, Form(f): Form<CodeForm>) -> Response {
    if st.require_mfa {
        return account_view(&st, &u, None, Some("MFA is required on this server and cannot be turned off."));
    }
    let secret: Option<String> = {
        let conn = st.db.lock().unwrap();
        conn.query_row("SELECT totp_secret FROM users WHERE id = ?1", [u.id], |r| r.get(0)).unwrap()
    };
    match secret {
        Some(s) if check_code(&s, &u.username, &f.code) => {
            let conn = st.db.lock().unwrap();
            conn.execute("UPDATE users SET totp_secret = NULL WHERE id = ?1", [u.id]).unwrap();
            drop(conn);
            account_view(&st, &u, Some("MFA is turned off."), None)
        }
        _ => account_view(&st, &u, None, Some("Fel kod.")),
    }
}

#[derive(Deserialize)]
pub struct PwForm {
    current: String,
    new: String,
}

pub async fn change_password(State(st): State<AppState>, CurrentUser(u): CurrentUser, Form(f): Form<PwForm>) -> Response {
    if f.new.chars().count() < 8 {
        return account_view(&st, &u, None, Some("The new password must be at least 8 characters."));
    }
    let hash: Option<String> = {
        let conn = st.db.lock().unwrap();
        conn.query_row("SELECT password_hash FROM users WHERE id = ?1", [u.id], |r| r.get(0)).unwrap()
    };
    let cur = f.current.clone();
    let ok = match hash {
        Some(h) => tokio::task::spawn_blocking(move || verify_password(&cur, &h)).await.unwrap(),
        None => false,
    };
    if !ok {
        return account_view(&st, &u, None, Some("Current password is incorrect."));
    }
    let new = f.new.clone();
    let new_hash = tokio::task::spawn_blocking(move || hash_password(&new)).await.unwrap();
    {
        let conn = st.db.lock().unwrap();
        conn.execute("UPDATE users SET password_hash = ?2 WHERE id = ?1", params![u.id, new_hash]).unwrap();
    }
    account_view(&st, &u, Some("Password changed."), None)
}
