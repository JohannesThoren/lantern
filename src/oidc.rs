// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Johannes Thorén

//! Single sign-on through an OpenID Connect provider (Authentik, Keycloak, Entra ID,
//! Google, Okta …). Authorization-code flow with PKCE, state and nonce.
//!
//! The ID token is received directly from the provider's token endpoint over TLS,
//! so (per OIDC Core 3.1.3.7) TLS server validation authenticates the issuer and the
//! token signature does not need to be checked; iss, aud, exp and nonce are checked.

use axum::extract::{Query, State};
use axum::response::{IntoResponse, Redirect, Response};
use axum_extra::extract::cookie::{Cookie, CookieJar, SameSite};
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use rusqlite::{params, OptionalExtension};
use serde::Deserialize;
use serde_json::Value;
use sha2::{Digest, Sha256};

use crate::auth::{self, new_token};
use crate::db;
use crate::error::AppResult;
use crate::AppState;

const STATE_COOKIE: &str = "lantern_oidc";
const STATE_SECS: i64 = 600;
/// A failed re-check is retried at most this often per session.
const RETRY_SECS: i64 = 15;

pub struct OidcConfig {
    pub issuer: String,
    pub client_id: String,
    pub client_secret: Option<String>,
    pub redirect_url: String,
    pub name: String,
    pub scopes: String,
    pub groups_claim: String,
    pub admin_group: Option<String>,
    /// Create Lantern groups for provider groups that don't exist yet.
    pub create_groups: bool,
    /// Only provider groups starting with this prefix are synced (e.g. "lantern-").
    pub group_prefix: Option<String>,
    /// How often a signed-in SSO user is re-checked with the provider.
    pub recheck_secs: i64,
    /// How long a session survives while the provider can't be reached.
    pub max_offline_secs: i64,
}

impl OidcConfig {
    /// Enabled when LANTERN_OIDC_ISSUER, LANTERN_OIDC_CLIENT_ID and LANTERN_PUBLIC_URL are set.
    pub fn from_env() -> Option<Self> {
        let var = |k: &str| std::env::var(k).ok().filter(|v| !v.trim().is_empty());
        let issuer = var("LANTERN_OIDC_ISSUER")?;
        let client_id = var("LANTERN_OIDC_CLIENT_ID")?;
        // The ID token's signature isn't checked; TLS to the provider is what proves it is genuine.
        // So plain HTTP is only accepted for a provider on this machine (development).
        let loopback = ["http://127.0.0.1", "http://localhost", "http://[::1]"]
            .iter()
            .any(|p| issuer.strip_prefix(p).is_some_and(|rest| rest.is_empty() || rest.starts_with([':', '/'])));
        if !issuer.starts_with("https://") && !loopback {
            eprintln!("[lantern] LANTERN_OIDC_ISSUER must use https:// – SSO disabled.");
            return None;
        }
        let Some(public) = var("LANTERN_PUBLIC_URL") else {
            eprintln!("[lantern] LANTERN_OIDC_ISSUER is set but LANTERN_PUBLIC_URL is missing – SSO disabled.");
            return None;
        };
        Some(OidcConfig {
            issuer: issuer.trim_end_matches('/').to_string(),
            client_id,
            client_secret: var("LANTERN_OIDC_CLIENT_SECRET"),
            redirect_url: format!("{}/login/oidc/callback", public.trim_end_matches('/')),
            name: var("LANTERN_OIDC_NAME").unwrap_or_else(|| "SSO".into()),
            scopes: var("LANTERN_OIDC_SCOPES").unwrap_or_else(|| "openid profile email groups".into()),
            groups_claim: var("LANTERN_OIDC_GROUPS_CLAIM").unwrap_or_else(|| "groups".into()),
            admin_group: var("LANTERN_OIDC_ADMIN_GROUP"),
            create_groups: !matches!(
                var("LANTERN_OIDC_CREATE_GROUPS").map(|v| v.to_lowercase()).as_deref(),
                Some("false" | "0" | "no")
            ),
            group_prefix: var("LANTERN_OIDC_GROUP_PREFIX").map(|p| p.to_lowercase()),
            recheck_secs: var("LANTERN_OIDC_RECHECK_SECONDS").and_then(|v| v.parse().ok()).unwrap_or(300).max(30),
            max_offline_secs: var("LANTERN_OIDC_MAX_OFFLINE_SECONDS").and_then(|v| v.parse().ok()).unwrap_or(3600),
        })
    }
}

#[derive(Deserialize, Clone)]
struct Discovery {
    issuer: String,
    authorization_endpoint: String,
    token_endpoint: String,
    userinfo_endpoint: Option<String>,
}

pub struct Oidc {
    pub cfg: OidcConfig,
    http: reqwest::Client,
    disco: tokio::sync::OnceCell<Discovery>,
}

impl Oidc {
    pub fn new(cfg: OidcConfig) -> Result<Self, String> {
        let http = reqwest::Client::builder()
            .timeout(std::time::Duration::from_secs(10))
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .map_err(|e| format!("HTTP client: {e}"))?;
        Ok(Oidc { cfg, http, disco: tokio::sync::OnceCell::new() })
    }

    async fn discovery(&self) -> Result<Discovery, String> {
        self.disco
            .get_or_try_init(|| async {
                let url = format!("{}/.well-known/openid-configuration", self.cfg.issuer);
                let d: Discovery = self
                    .http
                    .get(&url)
                    .send()
                    .await
                    .and_then(|r| r.error_for_status())
                    .map_err(|e| format!("Could not reach the sign-in provider ({e})"))?
                    .json()
                    .await
                    .map_err(|e| format!("Invalid provider configuration ({e})"))?;
                if d.issuer.trim_end_matches('/') != self.cfg.issuer {
                    return Err("Provider issuer does not match LANTERN_OIDC_ISSUER".to_string());
                }
                Ok(d)
            })
            .await
            .cloned()
    }
}

fn enc(s: &str) -> String {
    s.bytes()
        .map(|b| match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => (b as char).to_string(),
            _ => format!("%{b:02X}"),
        })
        .collect()
}

fn fail(st: &AppState, msg: &str) -> Response {
    eprintln!("[lantern] SSO sign-in failed: {msg}");
    auth::login_view(st, Some(&format!("Single sign-on failed: {msg}"))).into_response()
}

/// GET /login/oidc – send the browser to the provider.
pub async fn start(State(st): State<AppState>, jar: CookieJar) -> AppResult {
    let Some(oidc) = st.oidc.clone() else { return Ok(Redirect::to("/login").into_response()) };
    let d = match oidc.discovery().await {
        Ok(d) => d,
        Err(e) => return Ok(fail(&st, &e)),
    };
    let state = new_token();
    let nonce = new_token();
    let verifier = format!("{}{}", new_token(), new_token());
    let challenge = URL_SAFE_NO_PAD.encode(Sha256::digest(verifier.as_bytes()));
    {
        let conn = st.conn();
        conn.execute("DELETE FROM oidc_logins WHERE expires_at < ?1", [db::now()])?;
        conn.execute(
            "INSERT INTO oidc_logins(state, verifier, nonce, expires_at) VALUES (?1, ?2, ?3, ?4)",
            params![state, verifier, nonce, db::now() + STATE_SECS],
        )?;
    }
    let c = &oidc.cfg;
    let sep = if d.authorization_endpoint.contains('?') { '&' } else { '?' };
    let url = format!(
        "{}{sep}response_type=code&client_id={}&redirect_uri={}&scope={}&state={}&nonce={}&code_challenge={}&code_challenge_method=S256",
        d.authorization_endpoint,
        enc(&c.client_id),
        enc(&c.redirect_url),
        enc(&c.scopes),
        state,
        nonce,
        challenge
    );
    // Binds the login to this browser (prevents login CSRF).
    let cookie = Cookie::build((STATE_COOKIE, state))
        .path("/login/oidc")
        .http_only(true)
        .same_site(SameSite::Lax)
        .secure(st.secure_cookies)
        .max_age(time::Duration::seconds(STATE_SECS))
        .build();
    Ok((jar.add(cookie), Redirect::to(&url)).into_response())
}

#[derive(Deserialize)]
pub struct CallbackQ {
    code: Option<String>,
    state: Option<String>,
    error: Option<String>,
    error_description: Option<String>,
}

fn decode_jwt_claims(jwt: &str) -> Option<Value> {
    let payload = jwt.split('.').nth(1)?;
    let bytes = URL_SAFE_NO_PAD.decode(payload.trim_end_matches('=')).ok()?;
    serde_json::from_slice(&bytes).ok()
}

fn str_list(v: Option<&Value>) -> Option<Vec<String>> {
    match v? {
        Value::Array(a) => Some(a.iter().filter_map(|x| x.as_str().map(String::from)).collect()),
        Value::String(s) => Some(vec![s.clone()]),
        _ => None,
    }
}

/// GET /login/oidc/callback – the provider sends the browser back here.
pub async fn callback(State(st): State<AppState>, jar: CookieJar, Query(q): Query<CallbackQ>) -> AppResult {
    let Some(oidc) = st.oidc.clone() else { return Ok(Redirect::to("/login").into_response()) };
    let browser_state = jar.get(STATE_COOKIE).map(|c| c.value().to_string());
    let jar = jar.remove(Cookie::build(STATE_COOKIE).path("/login/oidc").build());
    if let Some(e) = q.error {
        // Anyone can link to this URL, so the provider's free text is logged, not shown.
        db::tracing_log(&format!("provider error: {e}: {}", q.error_description.unwrap_or_default()));
        let code: String = e.chars().filter(|c| c.is_ascii_alphanumeric() || *c == '_').take(40).collect();
        return Ok((jar, fail(&st, &format!("the provider refused the sign-in ({code})"))).into_response());
    }
    let (Some(code), Some(state)) = (q.code, q.state) else {
        return Ok((jar, fail(&st, "missing code or state")).into_response());
    };
    if browser_state.as_deref() != Some(state.as_str()) {
        return Ok((jar, fail(&st, "the sign-in was started in another browser, please try again")).into_response());
    }
    let row: Option<(String, String)> = {
        let conn = st.conn();
        let r = conn
            .query_row(
                "SELECT verifier, nonce FROM oidc_logins WHERE state = ?1 AND expires_at > ?2",
                params![state, db::now()],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()?;
        conn.execute("DELETE FROM oidc_logins WHERE state = ?1", [&state])?;
        r
    };
    let Some((verifier, nonce)) = row else {
        return Ok((jar, fail(&st, "the sign-in attempt expired, please try again")).into_response());
    };

    match finish(&st, &oidc, &code, &verifier, &nonce).await {
        Ok((uid, tokens)) => {
            let cookie = auth::create_session(&st, uid)?;
            st.conn().execute(
                "UPDATE sessions SET oidc = 1, refresh_token = ?2, access_token = ?3, access_exp = ?4,
                 oidc_ok_at = ?5, oidc_checked_at = ?5 WHERE token = ?1",
                params![cookie.value(), tokens.refresh, tokens.access, tokens.access_exp, db::now()],
            )?;
            Ok((jar.add(cookie), Redirect::to("/")).into_response())
        }
        Err(e) => Ok((jar, fail(&st, &e)).into_response()),
    }
}

struct Tokens {
    access: Option<String>,
    refresh: Option<String>,
    access_exp: i64,
}

impl Tokens {
    fn from_response(tok: &Value, old_refresh: Option<String>) -> Self {
        Tokens {
            access: tok["access_token"].as_str().map(String::from),
            // Providers that don't rotate refresh tokens leave it out of the refresh response.
            refresh: tok["refresh_token"].as_str().map(String::from).or(old_refresh),
            access_exp: tok["expires_in"].as_i64().map(|s| db::now() + s).unwrap_or(0),
        }
    }
}

async fn finish(st: &AppState, oidc: &Oidc, code: &str, verifier: &str, nonce: &str) -> Result<(i64, Tokens), String> {
    let d = oidc.discovery().await?;
    let c = &oidc.cfg;
    let mut form = vec![
        ("grant_type", "authorization_code"),
        ("code", code),
        ("redirect_uri", c.redirect_url.as_str()),
        ("client_id", c.client_id.as_str()),
        ("code_verifier", verifier),
    ];
    if let Some(s) = &c.client_secret {
        form.push(("client_secret", s.as_str()));
    }
    let tok: Value = oidc
        .http
        .post(&d.token_endpoint)
        .form(&form)
        .send()
        .await
        .map_err(|e| format!("token request failed ({e})"))?
        .error_for_status()
        .map_err(|e| format!("provider rejected the sign-in ({e})"))?
        .json()
        .await
        .map_err(|e| format!("invalid token response ({e})"))?;

    let id_token = tok["id_token"].as_str().ok_or("no id_token in response")?;
    let claims = decode_jwt_claims(id_token).ok_or("could not read id_token")?;

    // Validate the ID token claims.
    if claims["iss"].as_str().map(|s| s.trim_end_matches('/')) != Some(d.issuer.trim_end_matches('/')) {
        return Err("wrong issuer in id_token".into());
    }
    let aud = str_list(claims.get("aud")).unwrap_or_default();
    if !aud.iter().any(|a| a == &c.client_id) {
        return Err("id_token is not meant for this app".into());
    }
    if aud.len() > 1 && claims["azp"].as_str().is_some_and(|a| a != c.client_id) {
        return Err("wrong authorized party in id_token".into());
    }
    if claims["exp"].as_i64().unwrap_or(0) < db::now() - 60 {
        return Err("id_token has expired".into());
    }
    if claims["nonce"].as_str() != Some(nonce) {
        return Err("nonce mismatch".into());
    }
    let sub = claims["sub"].as_str().ok_or("no subject in id_token")?.to_string();

    // Groups and username: ID token first, then userinfo.
    let mut groups = str_list(claims.get(&c.groups_claim));
    let mut name = claims["preferred_username"].as_str().or(claims["email"].as_str()).map(String::from);
    if (groups.is_none() || name.is_none())
        && let (Some(ui), Some(at)) = (&d.userinfo_endpoint, tok["access_token"].as_str())
            && let Ok(r) = oidc.http.get(ui).bearer_auth(at).send().await
                && let Ok(info) = r.json::<Value>().await
                    && info["sub"].as_str() == Some(&sub) {
                        if groups.is_none() {
                            groups = str_list(info.get(&c.groups_claim));
                        }
                        if name.is_none() {
                            name = info["preferred_username"].as_str().or(info["email"].as_str()).map(String::from);
                        }
                    }
    let name = name.unwrap_or_else(|| sub.clone());
    let uid = upsert_user(st, &oidc.cfg, &sub, &name, groups.as_deref()).map_err(|e| {
        db::tracing_log(&format!("could not save SSO user: {e}"));
        "could not save the user".to_string()
    })?;
    if tok["refresh_token"].is_null() {
        db::tracing_log("provider sent no refresh token; SSO sessions end when the access token expires (add offline_access to LANTERN_OIDC_SCOPES if your provider needs it)");
    }
    Ok((uid, Tokens::from_response(&tok, None)))
}

/// Finds the user by provider subject (never by username), or creates one.
/// When the provider sends groups, memberships and admin role are synced.
fn upsert_user(
    st: &AppState,
    cfg: &OidcConfig,
    sub: &str,
    name: &str,
    groups: Option<&[String]>,
) -> rusqlite::Result<i64> {
    let mut conn = st.conn();
    let tx = conn.transaction()?;
    let existing: Option<i64> = tx
        .query_row(
            "SELECT id FROM users WHERE auth_provider = 'oidc' AND external_id = ?1",
            [sub],
            |r| r.get(0),
        )
        .optional()?;
    let uid = match existing {
        Some(id) => id,
        None => {
            // Unique username; a local account with the same name is never taken over.
            let base: String = name.chars().filter(|c| !c.is_control()).take(60).collect();
            let mut uname = base.clone();
            let mut n = 1;
            while tx
                .query_row("SELECT 1 FROM users WHERE username = ?1", [&uname], |_| Ok(()))
                .optional()?
                .is_some()
            {
                n += 1;
                uname = format!("{base}-{n}");
            }
            tx.execute(
                "INSERT INTO users(username, password_hash, is_admin, auth_provider, external_id, created_at)
                 VALUES (?1, NULL, 0, 'oidc', ?2, ?3)",
                params![uname, sub, db::now()],
            )?;
            tx.last_insert_rowid()
        }
    };
    if let Some(gs) = groups {
        sync_groups(&tx, cfg, uid, gs)?;
    }
    tx.commit()?;
    Ok(uid)
}

/// Upper bound on groups taken from one sign-in, so a huge claim can't flood the groups table.
const MAX_SYNCED_GROUPS: usize = 100;

/// Normalizes a provider group name, or returns None if it shouldn't become a Lantern group.
/// Keycloak sends paths like "/ops"; the leading slash is dropped.
fn clean_group_name(g: &str, prefix: &str) -> Option<String> {
    let name = g.trim().trim_start_matches('/').trim();
    if name.is_empty() || name.chars().count() > 100 || name.chars().any(char::is_control) {
        return None;
    }
    if name.eq_ignore_ascii_case(db::ALL_GROUP) {
        return None;
    }
    if !name.to_lowercase().starts_with(prefix) {
        return None;
    }
    Some(name.to_string())
}

/// Syncs memberships in prefixed groups (creating missing ones) and the admin role from the provider's groups.
fn sync_groups(tx: &rusqlite::Transaction, cfg: &OidcConfig, uid: i64, gs: &[String]) -> rusqlite::Result<()> {
    let lower: Vec<String> = gs.iter().map(|g| g.trim().trim_start_matches('/').to_lowercase()).collect();
    // Group sync only runs with a prefix: only groups starting with it are owned by the provider.
    // Memberships in other groups are left alone, so they can still be managed by hand.
    if let Some(prefix) = cfg.group_prefix.as_deref() {
        if cfg.create_groups {
            for g in gs.iter().take(MAX_SYNCED_GROUPS) {
                let Some(name) = clean_group_name(g, prefix) else { continue };
                let exists = tx
                    .query_row("SELECT 1 FROM groups WHERE lower(name) = lower(?1)", [&name], |_| Ok(()))
                    .optional()?
                    .is_some();
                if !exists {
                    tx.execute("INSERT INTO groups(name, source) VALUES (?1, 'sso')", [&name])?;
                    db::tracing_log(&format!("created group '{name}' from {}", cfg.name));
                }
            }
        }
        for (gid, gname) in db::groups(tx)? {
            let lname = gname.to_lowercase();
            if gname == db::ALL_GROUP || !lname.starts_with(prefix) {
                continue;
            }
            if lower.contains(&lname) {
                tx.execute("INSERT OR IGNORE INTO user_groups(user_id, group_id) VALUES (?1, ?2)", params![uid, gid])?;
            } else {
                tx.execute("DELETE FROM user_groups WHERE user_id = ?1 AND group_id = ?2", params![uid, gid])?;
            }
        }
    }
    if let Some(admin) = &cfg.admin_group {
        let is_admin = lower.contains(&admin.trim().trim_start_matches('/').to_lowercase());
        tx.execute("UPDATE users SET is_admin = ?2 WHERE id = ?1", params![uid, is_admin as i64])?;
    }
    Ok(())
}

enum Recheck {
    /// The provider still accepts the user. Groups are `None` when the provider sent none.
    Valid { groups: Option<Vec<String>>, tokens: Option<Tokens> },
    /// The provider rejected the tokens: the user was disabled, logged out or their session ended.
    Revoked(String),
    /// The provider could not be reached or answered with a server error.
    Unavailable(String),
}

/// Called on every request from an SSO session. Re-checks the user with the provider at most every
/// `recheck_secs` and re-syncs groups and admin role, so a change at the provider takes effect while the
/// user is signed in. Returns false if the session must end (it is then already deleted).
pub async fn verify_session(st: &AppState, oidc: &Oidc, token: &str) -> bool {
    match verify_session_inner(st, oidc, token).await {
        Ok(keep) => keep,
        Err(e) => {
            // Fail closed: without the database the session can't be confirmed.
            db::tracing_log(&format!("SSO re-check: database error: {e}"));
            false
        }
    }
}

async fn verify_session_inner(st: &AppState, oidc: &Oidc, token: &str) -> rusqlite::Result<bool> {
    let c = &oidc.cfg;
    let now = db::now();
    type Row = (i64, Option<String>, Option<String>, Option<String>, i64, i64, i64);
    let row: Option<Row> = st
        .conn()
        .query_row(
            "SELECT s.user_id, u.external_id, s.refresh_token, s.access_token, s.access_exp, s.oidc_ok_at, s.oidc_checked_at
             FROM sessions s JOIN users u ON u.id = s.user_id WHERE s.token = ?1",
            [token],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?, r.get(5)?, r.get(6)?)),
        )
        .optional()?;
    let Some((uid, Some(sub), refresh, access, access_exp, ok_at, checked_at)) = row else { return Ok(false) };
    if now - ok_at < c.recheck_secs {
        return Ok(true);
    }
    let stale = now - ok_at > c.max_offline_secs;
    // One request per session does the check; the others carry on with what is already known.
    let claimed = now - checked_at >= RETRY_SECS
        && st.conn().execute(
            "UPDATE sessions SET oidc_checked_at = ?2 WHERE token = ?1 AND oidc_checked_at = ?3",
            params![token, now, checked_at],
        )? == 1;
    if !claimed {
        if stale {
            end_session(st, token, "the provider has not confirmed the user for too long");
        }
        return Ok(!stale);
    }

    match recheck(oidc, &sub, refresh, access, access_exp).await {
        Recheck::Valid { groups, tokens } => {
            let mut conn = st.conn();
            let tx = conn.transaction()?;
            if let Some(gs) = &groups {
                sync_groups(&tx, c, uid, gs)?;
            }
            if let Some(t) = tokens {
                tx.execute(
                    "UPDATE sessions SET refresh_token = ?2, access_token = ?3, access_exp = ?4 WHERE token = ?1",
                    params![token, t.refresh, t.access, t.access_exp],
                )?;
            }
            tx.execute("UPDATE sessions SET oidc_ok_at = ?2 WHERE token = ?1", params![token, now])?;
            tx.commit()?;
            Ok(true)
        }
        Recheck::Revoked(why) => {
            end_session(st, token, &why);
            Ok(false)
        }
        Recheck::Unavailable(why) => {
            db::tracing_log(&format!("SSO re-check failed, will retry: {why}"));
            if stale {
                end_session(st, token, "the provider has not confirmed the user for too long");
            }
            Ok(!stale)
        }
    }
}

fn end_session(st: &AppState, token: &str, why: &str) {
    db::tracing_log(&format!("SSO session ended: {why}"));
    if let Err(e) = st.conn().execute("DELETE FROM sessions WHERE token = ?1", [token]) {
        db::tracing_log(&format!("could not delete session: {e}"));
    }
}

async fn recheck(oidc: &Oidc, sub: &str, refresh: Option<String>, access: Option<String>, access_exp: i64) -> Recheck {
    let c = &oidc.cfg;
    let d = match oidc.discovery().await {
        Ok(d) => d,
        Err(e) => return Recheck::Unavailable(e),
    };
    let mut groups = None;
    let mut tokens = None;
    let access = if let Some(rt) = refresh {
        let mut form = vec![
            ("grant_type", "refresh_token"),
            ("refresh_token", rt.as_str()),
            ("client_id", c.client_id.as_str()),
        ];
        if let Some(s) = &c.client_secret {
            form.push(("client_secret", s.as_str()));
        }
        let r = match oidc.http.post(&d.token_endpoint).form(&form).send().await {
            Ok(r) => r,
            Err(e) => return Recheck::Unavailable(format!("token endpoint: {e}")),
        };
        let status = r.status();
        if status.as_u16() == 400 || status.as_u16() == 401 {
            return Recheck::Revoked(format!("provider rejected the refresh token ({status})"));
        }
        if !status.is_success() {
            return Recheck::Unavailable(format!("token endpoint answered {status}"));
        }
        let tok: Value = match r.json().await {
            Ok(v) => v,
            Err(e) => return Recheck::Unavailable(format!("invalid token response ({e})")),
        };
        if let Some(claims) = tok["id_token"].as_str().and_then(decode_jwt_claims) {
            let aud = str_list(claims.get("aud")).unwrap_or_default();
            if claims["sub"].as_str() != Some(sub)
                || claims["iss"].as_str().map(|s| s.trim_end_matches('/')) != Some(d.issuer.trim_end_matches('/'))
                || !aud.iter().any(|a| a == &c.client_id)
            {
                return Recheck::Revoked("refreshed id_token does not match the session".into());
            }
            groups = str_list(claims.get(&c.groups_claim));
        }
        let t = Tokens::from_response(&tok, Some(rt.clone()));
        let at = t.access.clone();
        tokens = Some(t);
        at
    } else if access_exp == 0 || access_exp > db::now() {
        access
    } else {
        return Recheck::Revoked("the access token expired and the provider sent no refresh token".into());
    };

    if groups.is_none() {
        if let (Some(ui), Some(at)) = (&d.userinfo_endpoint, access) {
            let r = match oidc.http.get(ui).bearer_auth(at).send().await {
                Ok(r) => r,
                Err(e) => return Recheck::Unavailable(format!("userinfo endpoint: {e}")),
            };
            let status = r.status();
            if status.as_u16() == 401 || status.as_u16() == 403 {
                return Recheck::Revoked(format!("provider rejected the access token ({status})"));
            }
            if !status.is_success() {
                return Recheck::Unavailable(format!("userinfo endpoint answered {status}"));
            }
            let info: Value = match r.json().await {
                Ok(v) => v,
                Err(e) => return Recheck::Unavailable(format!("invalid userinfo response ({e})")),
            };
            if info["sub"].as_str() != Some(sub) {
                return Recheck::Revoked("userinfo is for another user".into());
            }
            groups = str_list(info.get(&c.groups_claim));
        } else if tokens.is_none() {
            // Nothing could confirm the user: no refresh token and no userinfo endpoint.
            return Recheck::Revoked("the provider offers no way to re-check the user".into());
        }
    }
    Recheck::Valid { groups, tokens }
}
