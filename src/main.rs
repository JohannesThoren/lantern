// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Johannes Thorén

#![deny(clippy::unwrap_used, clippy::expect_used)]

mod admin;
mod articles;
mod auth;
mod db;
mod error;
mod files;
mod md;
mod oidc;
mod views;

use std::path::PathBuf;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use axum::http::header;
use axum::response::IntoResponse;
use axum::routing::{get, post};
use axum::Router;

#[derive(Clone)]
pub struct AppState {
    pub db: Arc<Mutex<rusqlite::Connection>>,
    pub data_dir: PathBuf,
    pub secure_cookies: bool,
    pub require_mfa: bool,
    pub local_login: bool,
    pub oidc: Option<Arc<oidc::Oidc>>,
}

impl AppState {
    /// Locks the database. A panic elsewhere while holding the lock must not take every later
    /// request down with it, so a poisoned mutex is recovered (SQLite transactions roll back on drop).
    pub fn conn(&self) -> MutexGuard<'_, rusqlite::Connection> {
        self.db.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

/// Prints a startup error and exits.
fn die(msg: &str) -> ! {
    eprintln!("[lantern] {msg}");
    std::process::exit(1)
}

fn env_flag(name: &str) -> bool {
    matches!(std::env::var(name).as_deref(), Ok("1" | "true" | "yes"))
}

macro_rules! static_file {
    ($path:literal, $mime:literal) => {
        get(|| async {
            (
                [(header::CONTENT_TYPE, $mime), (header::CACHE_CONTROL, "public, max-age=3600")],
                include_str!(concat!("../static/", $path)),
            )
                .into_response()
        })
    };
}

/// `lantern healthcheck` – used by Docker's HEALTHCHECK, since the
/// scratch image has no shell or curl.
fn healthcheck() -> ! {
    let addr = std::env::var("LANTERN_ADDR").unwrap_or_else(|_| "0.0.0.0:8080".into());
    let port = addr.rsplit(':').next().unwrap_or("8080");
    let ok = format!("127.0.0.1:{port}")
        .parse()
        .is_ok_and(|a| std::net::TcpStream::connect_timeout(&a, std::time::Duration::from_secs(2)).is_ok());
    std::process::exit(if ok { 0 } else { 1 })
}

#[tokio::main]
async fn main() {
    if std::env::args().nth(1).as_deref() == Some("healthcheck") {
        healthcheck();
    }
    let data_dir = PathBuf::from(std::env::var("LANTERN_DATA").unwrap_or_else(|_| "./data".into()));
    if let Err(e) = std::fs::create_dir_all(data_dir.join("files")) {
        let hint = if e.kind() == std::io::ErrorKind::PermissionDenied {
            " – the folder must be writable by the user Lantern runs as (uid 10001 in Docker: sudo chown -R 10001:10001 <host folder>)"
        } else {
            ""
        };
        die(&format!("cannot create data directory {}: {e}{hint}", data_dir.display()));
    }
    let conn = db::open(&data_dir.join("lantern.db")).unwrap_or_else(|e| die(&format!("cannot open database: {e}")));

    let admin_user = std::env::var("LANTERN_ADMIN_USER").unwrap_or_else(|_| "admin".into());
    match std::env::var("LANTERN_ADMIN_PASSWORD") {
        Ok(pw) if pw.len() >= 8 => {
            if let Err(e) = db::bootstrap_admin(&conn, &admin_user, &pw) {
                die(&format!("cannot create the admin user: {e}"));
            }
        }
        _ => {
            let n: i64 = conn
                .query_row("SELECT COUNT(*) FROM users", [], |r| r.get(0))
                .unwrap_or_else(|e| die(&format!("cannot read users: {e}")));
            if n == 0 && std::env::var("LANTERN_OIDC_ISSUER").is_err() {
                eprintln!("[lantern] No users exist. Set LANTERN_ADMIN_PASSWORD (at least 8 characters) and restart.");
                std::process::exit(1);
            }
        }
    }

    let state = AppState {
        db: Arc::new(Mutex::new(conn)),
        data_dir,
        secure_cookies: env_flag("LANTERN_SECURE_COOKIES"),
        require_mfa: env_flag("LANTERN_REQUIRE_MFA"),
        local_login: !matches!(std::env::var("LANTERN_LOCAL_LOGIN").as_deref(), Ok("false" | "0" | "no")),
        oidc: oidc::OidcConfig::from_env().map(|c| {
            eprintln!("[lantern] SSO enabled via {} (redirect URI: {})", c.issuer, c.redirect_url);
            match &c.group_prefix {
                Some(p) => eprintln!("[lantern] SSO group sync on for groups starting with '{p}'"),
                None => eprintln!("[lantern] SSO group sync off – set LANTERN_OIDC_GROUP_PREFIX to turn it on"),
            }
            Arc::new(oidc::Oidc::new(c).unwrap_or_else(|e| die(&format!("cannot set up SSO: {e}"))))
        }),
    };

    let app = Router::new()
        .route("/", get(articles::home))
        .route("/search", get(articles::search_partial))
        .route("/login", get(auth::login_page).post(auth::login))
        .route("/login/mfa", get(auth::mfa_page).post(auth::mfa_verify))
        .route("/login/oidc", get(oidc::start))
        .route("/login/oidc/callback", get(oidc::callback))
        .route("/logout", post(auth::logout))
        .route("/account", get(auth::account))
        .route("/account/mfa", post(auth::mfa_start))
        .route("/account/mfa/confirm", post(auth::mfa_confirm))
        .route("/account/mfa/disable", post(auth::mfa_disable))
        .route("/account/password", post(auth::change_password))
        .route("/new", get(articles::new_form).post(articles::create))
        .route("/preview", post(articles::preview))
        .route("/a/{id}", get(articles::view))
        .route("/a/{id}/edit", get(articles::edit_form))
        .route("/a/{id}/save", post(articles::save))
        .route("/a/{id}/history", get(articles::history))
        .route("/a/{id}/v/{v}", get(articles::view_version))
        .route("/a/{id}/restore/{v}", post(articles::restore))
        .route("/files", post(files::upload).layer(files::body_limit()))
        .route("/files/{code}", get(files::serve))
        .route("/admin", get(admin::categories))
        .route("/admin/category", post(admin::create_category))
        .route("/admin/category/{id}", get(admin::category).post(admin::save_category))
        .route("/admin/groups", get(admin::groups))
        .route("/admin/group", post(admin::create_group))
        .route("/admin/group/{id}/delete", post(admin::delete_group))
        .route("/admin/users", get(admin::users).post(admin::create_user))
        .route("/admin/users/{id}", post(admin::update_user))
        .route("/admin/users/{id}/reset-mfa", post(admin::reset_mfa))
        .route("/admin/users/{id}/delete", post(admin::delete_user))
        .route("/static/htmx.min.js", static_file!("htmx.min.js", "text/javascript"))
        .route("/static/app.js", static_file!("app.js", "text/javascript"))
        .route("/static/app.css", static_file!("app.css", "text/css"))
        .layer(axum::middleware::from_fn_with_state(state.clone(), auth::same_origin))
        .with_state(state);

    let addr = std::env::var("LANTERN_ADDR").unwrap_or_else(|_| "0.0.0.0:8080".into());
    let listener = tokio::net::TcpListener::bind(&addr)
        .await
        .unwrap_or_else(|e| die(&format!("cannot listen on {addr}: {e}")));
    eprintln!("[lantern] Listening on http://{addr}");
    if let Err(e) = axum::serve(listener, app).await {
        die(&format!("server stopped: {e}"));
    }
}
