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
use crate::AppState;

const STATE_COOKIE: &str = "lantern_oidc";
const STATE_SECS: i64 = 600;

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
}

impl OidcConfig {
    /// Enabled when LANTERN_OIDC_ISSUER, LANTERN_OIDC_CLIENT_ID and LANTERN_PUBLIC_URL are set.
    pub fn from_env() -> Option<Self> {
        let var = |k: &str| std::env::var(k).ok().filter(|v| !v.trim().is_empty());
        let issuer = var("LANTERN_OIDC_ISSUER")?;
        let client_id = var("LANTERN_OIDC_CLIENT_ID")?;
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
    pub fn new(cfg: OidcConfig) -> Self {
        let http = reqwest::Client::builder()
            .timeout(std::time::Duration::from_secs(10))
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .unwrap();
        Oidc { cfg, http, disco: tokio::sync::OnceCell::new() }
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
pub async fn start(State(st): State<AppState>, jar: CookieJar) -> Response {
    let Some(oidc) = st.oidc.clone() else { return Redirect::to("/login").into_response() };
    let d = match oidc.discovery().await {
        Ok(d) => d,
        Err(e) => return fail(&st, &e),
    };
    let state = new_token();
    let nonce = new_token();
    let verifier = format!("{}{}", new_token(), new_token());
    let challenge = URL_SAFE_NO_PAD.encode(Sha256::digest(verifier.as_bytes()));
    {
        let conn = st.db.lock().unwrap();
        conn.execute("DELETE FROM oidc_logins WHERE expires_at < ?1", [db::now()]).unwrap();
        conn.execute(
            "INSERT INTO oidc_logins(state, verifier, nonce, expires_at) VALUES (?1, ?2, ?3, ?4)",
            params![state, verifier, nonce, db::now() + STATE_SECS],
        )
        .unwrap();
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
    (jar.add(cookie), Redirect::to(&url)).into_response()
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
pub async fn callback(State(st): State<AppState>, jar: CookieJar, Query(q): Query<CallbackQ>) -> Response {
    let Some(oidc) = st.oidc.clone() else { return Redirect::to("/login").into_response() };
    let browser_state = jar.get(STATE_COOKIE).map(|c| c.value().to_string());
    let jar = jar.remove(Cookie::build(STATE_COOKIE).path("/login/oidc").build());
    if let Some(e) = q.error {
        let msg = q.error_description.unwrap_or(e);
        return (jar, fail(&st, &msg)).into_response();
    }
    let (Some(code), Some(state)) = (q.code, q.state) else {
        return (jar, fail(&st, "missing code or state")).into_response();
    };
    if browser_state.as_deref() != Some(state.as_str()) {
        return (jar, fail(&st, "the sign-in was started in another browser, please try again")).into_response();
    }
    let row: Option<(String, String)> = {
        let conn = st.db.lock().unwrap();
        let r = conn
            .query_row(
                "SELECT verifier, nonce FROM oidc_logins WHERE state = ?1 AND expires_at > ?2",
                params![state, db::now()],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()
            .unwrap();
        conn.execute("DELETE FROM oidc_logins WHERE state = ?1", [&state]).unwrap();
        r
    };
    let Some((verifier, nonce)) = row else {
        return (jar, fail(&st, "the sign-in attempt expired, please try again")).into_response();
    };

    match finish(&st, &oidc, &code, &verifier, &nonce).await {
        Ok(uid) => (jar.add(auth::create_session(&st, uid)), Redirect::to("/")).into_response(),
        Err(e) => (jar, fail(&st, &e)).into_response(),
    }
}

async fn finish(st: &AppState, oidc: &Oidc, code: &str, verifier: &str, nonce: &str) -> Result<i64, String> {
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
    if groups.is_none() || name.is_none() {
        if let (Some(ui), Some(at)) = (&d.userinfo_endpoint, tok["access_token"].as_str()) {
            if let Ok(r) = oidc.http.get(ui).bearer_auth(at).send().await {
                if let Ok(info) = r.json::<Value>().await {
                    if info["sub"].as_str() == Some(&sub) {
                        if groups.is_none() {
                            groups = str_list(info.get(&c.groups_claim));
                        }
                        if name.is_none() {
                            name = info["preferred_username"].as_str().or(info["email"].as_str()).map(String::from);
                        }
                    }
                }
            }
        }
    }
    let name = name.unwrap_or_else(|| sub.clone());
    Ok(upsert_user(st, &oidc.cfg, &sub, &name, groups.as_deref()))
}

/// Finds the user by provider subject (never by username), or creates one.
/// When the provider sends groups, memberships and admin role are synced.
fn upsert_user(st: &AppState, cfg: &OidcConfig, sub: &str, name: &str, groups: Option<&[String]>) -> i64 {
    let mut conn = st.db.lock().unwrap();
    let tx = conn.transaction().unwrap();
    let existing: Option<i64> = tx
        .query_row(
            "SELECT id FROM users WHERE auth_provider = 'oidc' AND external_id = ?1",
            [sub],
            |r| r.get(0),
        )
        .optional()
        .unwrap();
    let uid = match existing {
        Some(id) => id,
        None => {
            // Unique username; a local account with the same name is never taken over.
            let base: String = name.chars().filter(|c| !c.is_control()).take(60).collect();
            let mut uname = base.clone();
            let mut n = 1;
            while tx
                .query_row("SELECT 1 FROM users WHERE username = ?1", [&uname], |_| Ok(()))
                .optional()
                .unwrap()
                .is_some()
            {
                n += 1;
                uname = format!("{base}-{n}");
            }
            tx.execute(
                "INSERT INTO users(username, password_hash, is_admin, auth_provider, external_id, created_at)
                 VALUES (?1, NULL, 0, 'oidc', ?2, ?3)",
                params![uname, sub, db::now()],
            )
            .unwrap();
            tx.last_insert_rowid()
        }
    };
    if let Some(gs) = groups {
        let lower: Vec<String> = gs.iter().map(|g| g.to_lowercase()).collect();
        // Group sync only runs with a prefix: only groups starting with it are owned by the provider.
        // Memberships in other groups are left alone, so they can still be managed by hand.
        if let Some(prefix) = cfg.group_prefix.as_deref() {
            if cfg.create_groups {
                for g in gs.iter().take(MAX_SYNCED_GROUPS) {
                    let Some(name) = clean_group_name(g, prefix) else { continue };
                    let exists = tx
                        .query_row("SELECT 1 FROM groups WHERE lower(name) = lower(?1)", [&name], |_| Ok(()))
                        .optional()
                        .unwrap()
                        .is_some();
                    if !exists {
                        tx.execute("INSERT INTO groups(name, source) VALUES (?1, 'sso')", [&name]).unwrap();
                        db::tracing_log(&format!("created group '{name}' from {}", cfg.name));
                    }
                }
            }
            for (gid, gname) in db::groups(&tx) {
                let lname = gname.to_lowercase();
                if gname == db::ALL_GROUP || !lname.starts_with(prefix) {
                    continue;
                }
                let member = lower.iter().any(|g| g.trim().trim_start_matches('/') == lname);
                if member {
                    tx.execute(
                        "INSERT OR IGNORE INTO user_groups(user_id, group_id) VALUES (?1, ?2)",
                        params![uid, gid],
                    )
                    .unwrap();
                } else {
                    tx.execute("DELETE FROM user_groups WHERE user_id = ?1 AND group_id = ?2", params![uid, gid])
                        .unwrap();
                }
            }
        }
        if let Some(admin) = &cfg.admin_group {
            let is_admin = lower.iter().any(|g| g.trim().trim_start_matches('/') == admin.to_lowercase());
            tx.execute("UPDATE users SET is_admin = ?2 WHERE id = ?1", params![uid, is_admin as i64]).unwrap();
        }
    }
    tx.commit().unwrap();
    uid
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
