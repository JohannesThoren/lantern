// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Johannes Thorén

use axum::extract::{Path, State};
use axum::response::{IntoResponse, Redirect};
use axum_extra::extract::Form;
use rusqlite::{params, OptionalExtension};
use serde::Deserialize;

use crate::auth::{hash_password_async, AdminUser};
use crate::db::{self, ALL_GROUP};
use crate::views::{self, CatRow, UserRow};
use crate::error::AppResult;
use crate::AppState;

// ---------- Categories ----------

pub async fn categories(State(st): State<AppState>, AdminUser(u): AdminUser) -> AppResult {
    let conn = st.conn();
    let mut stmt = conn.prepare(
        "SELECT g.name, p.can_write FROM category_perms p JOIN groups g ON g.id = p.group_id
         WHERE p.category_id = ?1 ORDER BY g.name = 'everyone' DESC, g.name",
    )?;
    let mut rows: Vec<CatRow> = Vec::new();
    for (id, name) in db::categories(&conn)? {
        let perms = stmt
            .query_map([id], |r| Ok((r.get::<_, String>(0)?, r.get::<_, i64>(1)? == 1)))?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        rows.push(CatRow {
            id,
            name,
            read: perms.iter().map(|p| p.0.clone()).collect(),
            write: perms.iter().filter(|p| p.1).map(|p| p.0.clone()).collect(),
        });
    }
    Ok(views::admin_categories(&u, &rows).into_response())
}

#[derive(Deserialize)]
pub struct NameForm {
    name: String,
}

pub async fn create_category(State(st): State<AppState>, AdminUser(_u): AdminUser, Form(f): Form<NameForm>) -> AppResult {
    let name = f.name.trim();
    if !name.is_empty() {
        let conn = st.conn();
        conn.execute("INSERT OR IGNORE INTO categories(name) VALUES (?1)", [name])?;
        if let Some(id) = conn
            .query_row("SELECT id FROM categories WHERE name = ?1", [name], |r| r.get::<_, i64>(0))
            .optional()?
        {
            return Ok(Redirect::to(&format!("/admin/category/{id}")).into_response());
        }
    }
    Ok(Redirect::to("/admin").into_response())
}

pub async fn category(State(st): State<AppState>, AdminUser(u): AdminUser, Path(id): Path<i64>) -> AppResult {
    let conn = st.conn();
    let Some(name) = conn
        .query_row("SELECT name FROM categories WHERE id = ?1", [id], |r| r.get::<_, String>(0))
        .optional()?
    else {
        return Ok(Redirect::to("/admin").into_response());
    };
    let mut perms: Vec<(i64, String, bool, bool)> = Vec::new();
    for (gid, gname) in db::groups(&conn)? {
        let w: Option<i64> = conn
            .query_row(
                "SELECT can_write FROM category_perms WHERE category_id = ?1 AND group_id = ?2",
                params![id, gid],
                |r| r.get(0),
            )
            .optional()?;
        perms.push((gid, gname, w.is_some(), w == Some(1)));
    }
    Ok(views::admin_category(&u, id, &name, &perms).into_response())
}

#[derive(Deserialize)]
pub struct PermForm {
    #[serde(default)]
    read: Vec<i64>,
    #[serde(default)]
    write: Vec<i64>,
}

pub async fn save_category(
    State(st): State<AppState>,
    AdminUser(_u): AdminUser,
    Path(id): Path<i64>,
    Form(f): Form<PermForm>,
) -> AppResult {
    let mut conn = st.conn();
    let tx = conn.transaction()?;
    tx.execute("DELETE FROM category_perms WHERE category_id = ?1", [id])?;
    let mut groups: Vec<i64> = f.read.clone();
    groups.extend(f.write.iter().copied());
    groups.sort();
    groups.dedup();
    for g in groups {
        // Whoever may edit may always read.
        let w = f.write.contains(&g) as i64;
        tx.execute(
            "INSERT INTO category_perms(category_id, group_id, can_write) VALUES (?1, ?2, ?3)",
            params![id, g, w],
        )?;
    }
    tx.commit()?;
    Ok(Redirect::to("/admin").into_response())
}

// ---------- Groups ----------

pub async fn groups(State(st): State<AppState>, AdminUser(u): AdminUser) -> AppResult {
    let conn = st.conn();
    let mut rows: Vec<(i64, String, i64, bool)> = Vec::new();
    for (id, name) in db::groups(&conn)? {
        let (n, sso): (i64, bool) = conn.query_row(
            "SELECT (SELECT COUNT(*) FROM user_groups WHERE group_id = ?1), source = 'sso' FROM groups WHERE id = ?1",
            [id],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )?;
        rows.push((id, name, n, sso));
    }
    Ok(views::admin_groups(&u, &rows).into_response())
}

pub async fn create_group(State(st): State<AppState>, AdminUser(_u): AdminUser, Form(f): Form<NameForm>) -> AppResult {
    let name = f.name.trim().to_lowercase();
    let valid = !name.is_empty()
        && name.chars().count() <= 100
        && name.chars().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-' || c == '_');
    if valid {
        st.conn().execute("INSERT OR IGNORE INTO groups(name) VALUES (?1)", [name])?;
    }
    Ok(Redirect::to("/admin/groups").into_response())
}

pub async fn delete_group(State(st): State<AppState>, AdminUser(_u): AdminUser, Path(id): Path<i64>) -> AppResult {
    st.conn().execute("DELETE FROM groups WHERE id = ?1 AND name != ?2", params![id, ALL_GROUP])?;
    Ok(Redirect::to("/admin/groups").into_response())
}

// ---------- Users ----------

fn users_page(st: &AppState, u: &db::User, err: Option<&str>) -> AppResult {
    let conn = st.conn();
    let mut stmt = conn.prepare(
        "SELECT id, username, is_admin, totp_secret IS NOT NULL, auth_provider != 'local' FROM users ORDER BY username",
    )?;
    let mut users: Vec<UserRow> = stmt
        .query_map([], |r| {
            Ok(UserRow {
                id: r.get(0)?,
                username: r.get(1)?,
                is_admin: r.get::<_, i64>(2)? == 1,
                has_mfa: r.get(3)?,
                sso: r.get(4)?,
                groups: vec![],
            })
        })?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    let mut gs = conn.prepare("SELECT group_id FROM user_groups WHERE user_id = ?1")?;
    for row in &mut users {
        row.groups = gs.query_map([row.id], |r| r.get(0))?.collect::<rusqlite::Result<Vec<i64>>>()?;
    }
    Ok(views::admin_users(u, &users, &db::groups(&conn)?, err).into_response())
}

pub async fn users(State(st): State<AppState>, AdminUser(u): AdminUser) -> AppResult {
    users_page(&st, &u, None)
}

#[derive(Deserialize)]
pub struct NewUser {
    username: String,
    password: String,
    #[serde(default)]
    is_admin: Option<String>,
}

pub async fn create_user(State(st): State<AppState>, AdminUser(u): AdminUser, Form(f): Form<NewUser>) -> AppResult {
    let name = f.username.trim().to_string();
    if name.is_empty() || name.chars().count() > 60 || f.password.chars().count() < 8 {
        return users_page(&st, &u, Some("Username is required (max 60 characters) and the password must be at least 8 characters."));
    }
    let hash = hash_password_async(f.password).await?;
    let res = st.conn().execute(
        "INSERT INTO users(username, password_hash, is_admin, created_at) VALUES (?1, ?2, ?3, ?4)",
        params![name, hash, f.is_admin.is_some() as i64, db::now()],
    );
    if res.is_err() {
        return users_page(&st, &u, Some("That username already exists."));
    }
    Ok(Redirect::to("/admin/users").into_response())
}

#[derive(Deserialize)]
pub struct EditUser {
    #[serde(default)]
    group: Vec<i64>,
    #[serde(default)]
    is_admin: Option<String>,
    #[serde(default)]
    password: String,
}

pub async fn update_user(
    State(st): State<AppState>,
    AdminUser(u): AdminUser,
    Path(id): Path<i64>,
    Form(f): Form<EditUser>,
) -> AppResult {
    if !f.password.is_empty() && f.password.chars().count() < 8 {
        return users_page(&st, &u, Some("The password must be at least 8 characters."));
    }
    let hash = if f.password.is_empty() { None } else { Some(hash_password_async(f.password).await?) };
    let mut conn = st.conn();
    let tx = conn.transaction()?;
    // You can't remove your own admin role (so you can't lock yourself out).
    let admin = f.is_admin.is_some() || id == u.id;
    tx.execute("UPDATE users SET is_admin = ?2 WHERE id = ?1", params![id, admin as i64])?;
    tx.execute("DELETE FROM user_groups WHERE user_id = ?1", [id])?;
    for g in &f.group {
        tx.execute("INSERT OR IGNORE INTO user_groups(user_id, group_id) VALUES (?1, ?2)", params![id, g])?;
    }
    if let Some(h) = hash {
        tx.execute(
            "UPDATE users SET password_hash = ?2, login_fails = 0, locked_until = 0
             WHERE id = ?1 AND auth_provider = 'local'",
            params![id, h],
        )?;
        // Sign the user out everywhere (not yourself).
        if id != u.id {
            tx.execute("DELETE FROM sessions WHERE user_id = ?1", [id])?;
        }
    }
    tx.commit()?;
    Ok(Redirect::to("/admin/users").into_response())
}

pub async fn reset_mfa(State(st): State<AppState>, AdminUser(_u): AdminUser, Path(id): Path<i64>) -> AppResult {
    let conn = st.conn();
    conn.execute("UPDATE users SET totp_secret = NULL, totp_pending = NULL WHERE id = ?1", [id])?;
    conn.execute("DELETE FROM sessions WHERE user_id = ?1", [id])?;
    Ok(Redirect::to("/admin/users").into_response())
}

pub async fn delete_user(State(st): State<AppState>, AdminUser(u): AdminUser, Path(id): Path<i64>) -> AppResult {
    if id != u.id {
        st.conn().execute("DELETE FROM users WHERE id = ?1", [id])?;
    }
    Ok(Redirect::to("/admin/users").into_response())
}
