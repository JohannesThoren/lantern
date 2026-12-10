use axum::extract::{Path, State};
use axum::response::{IntoResponse, Redirect, Response};
use axum_extra::extract::Form;
use rusqlite::{params, OptionalExtension};
use serde::Deserialize;

use crate::auth::{hash_password, AdminUser};
use crate::db::{self, ALL_GROUP};
use crate::views::{self, CatRow, UserRow};
use crate::AppState;

// ---------- Kategorier ----------

pub async fn categories(State(st): State<AppState>, AdminUser(u): AdminUser) -> Response {
    let conn = st.db.lock().unwrap();
    let rows: Vec<CatRow> = db::categories(&conn)
        .into_iter()
        .map(|(id, name)| {
            let mut stmt = conn
                .prepare(
                    "SELECT g.name, p.can_write FROM category_perms p JOIN groups g ON g.id = p.group_id
                     WHERE p.category_id = ?1 ORDER BY g.name = 'everyone' DESC, g.name",
                )
                .unwrap();
            let perms: Vec<(String, bool)> = stmt
                .query_map([id], |r| Ok((r.get(0)?, r.get::<_, i64>(1)? == 1)))
                .unwrap()
                .filter_map(Result::ok)
                .collect();
            CatRow {
                id,
                name,
                read: perms.iter().map(|p| p.0.clone()).collect(),
                write: perms.iter().filter(|p| p.1).map(|p| p.0.clone()).collect(),
            }
        })
        .collect();
    views::admin_categories(&u, &rows).into_response()
}

#[derive(Deserialize)]
pub struct NameForm {
    name: String,
}

pub async fn create_category(State(st): State<AppState>, AdminUser(_u): AdminUser, Form(f): Form<NameForm>) -> Response {
    let name = f.name.trim();
    if !name.is_empty() {
        let conn = st.db.lock().unwrap();
        let _ = conn.execute("INSERT OR IGNORE INTO categories(name) VALUES (?1)", [name]);
        if let Some(id) = conn
            .query_row("SELECT id FROM categories WHERE name = ?1", [name], |r| r.get::<_, i64>(0))
            .optional()
            .unwrap()
        {
            return Redirect::to(&format!("/admin/category/{id}")).into_response();
        }
    }
    Redirect::to("/admin").into_response()
}

pub async fn category(State(st): State<AppState>, AdminUser(u): AdminUser, Path(id): Path<i64>) -> Response {
    let conn = st.db.lock().unwrap();
    let Some(name) = conn
        .query_row("SELECT name FROM categories WHERE id = ?1", [id], |r| r.get::<_, String>(0))
        .optional()
        .unwrap()
    else {
        return Redirect::to("/admin").into_response();
    };
    let perms: Vec<(i64, String, bool, bool)> = db::groups(&conn)
        .into_iter()
        .map(|(gid, gname)| {
            let w: Option<i64> = conn
                .query_row(
                    "SELECT can_write FROM category_perms WHERE category_id = ?1 AND group_id = ?2",
                    params![id, gid],
                    |r| r.get(0),
                )
                .optional()
                .unwrap();
            (gid, gname, w.is_some(), w == Some(1))
        })
        .collect();
    views::admin_category(&u, id, &name, &perms).into_response()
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
) -> Response {
    let mut conn = st.db.lock().unwrap();
    let tx = conn.transaction().unwrap();
    tx.execute("DELETE FROM category_perms WHERE category_id = ?1", [id]).unwrap();
    let mut groups: Vec<i64> = f.read.clone();
    groups.extend(f.write.iter().copied());
    groups.sort();
    groups.dedup();
    for g in groups {
        // Den som får ändra får alltid läsa.
        let w = f.write.contains(&g) as i64;
        tx.execute(
            "INSERT INTO category_perms(category_id, group_id, can_write) VALUES (?1, ?2, ?3)",
            params![id, g, w],
        )
        .unwrap();
    }
    tx.commit().unwrap();
    Redirect::to("/admin").into_response()
}

// ---------- Grupper ----------

pub async fn groups(State(st): State<AppState>, AdminUser(u): AdminUser) -> Response {
    let conn = st.db.lock().unwrap();
    let rows: Vec<(i64, String, i64, bool)> = db::groups(&conn)
        .into_iter()
        .map(|(id, name)| {
            let (n, sso): (i64, bool) = conn
                .query_row(
                    "SELECT (SELECT COUNT(*) FROM user_groups WHERE group_id = ?1), source = 'sso'
                     FROM groups WHERE id = ?1",
                    [id],
                    |r| Ok((r.get(0)?, r.get(1)?)),
                )
                .unwrap();
            (id, name, n, sso)
        })
        .collect();
    views::admin_groups(&u, &rows).into_response()
}

pub async fn create_group(State(st): State<AppState>, AdminUser(_u): AdminUser, Form(f): Form<NameForm>) -> Response {
    let name = f.name.trim().to_lowercase();
    if !name.is_empty() {
        let conn = st.db.lock().unwrap();
        let _ = conn.execute("INSERT OR IGNORE INTO groups(name) VALUES (?1)", [name]);
    }
    Redirect::to("/admin/groups").into_response()
}

pub async fn delete_group(State(st): State<AppState>, AdminUser(_u): AdminUser, Path(id): Path<i64>) -> Response {
    let conn = st.db.lock().unwrap();
    conn.execute("DELETE FROM groups WHERE id = ?1 AND name != ?2", params![id, ALL_GROUP]).unwrap();
    Redirect::to("/admin/groups").into_response()
}

// ---------- Användare ----------

fn users_page(st: &AppState, u: &db::User, err: Option<&str>) -> Response {
    let conn = st.db.lock().unwrap();
    let mut stmt = conn
        .prepare("SELECT id, username, is_admin, totp_secret IS NOT NULL, auth_provider != 'local' FROM users ORDER BY username")
        .unwrap();
    let users: Vec<UserRow> = stmt
        .query_map([], |r| {
            Ok(UserRow {
                id: r.get(0)?,
                username: r.get(1)?,
                is_admin: r.get::<_, i64>(2)? == 1,
                has_mfa: r.get(3)?,
                sso: r.get(4)?,
                groups: vec![],
            })
        })
        .unwrap()
        .filter_map(Result::ok)
        .map(|mut row| {
            let mut s = conn.prepare("SELECT group_id FROM user_groups WHERE user_id = ?1").unwrap();
            row.groups = s.query_map([row.id], |r| r.get(0)).unwrap().filter_map(Result::ok).collect();
            row
        })
        .collect();
    views::admin_users(u, &users, &db::groups(&conn), err).into_response()
}

pub async fn users(State(st): State<AppState>, AdminUser(u): AdminUser) -> Response {
    users_page(&st, &u, None)
}

#[derive(Deserialize)]
pub struct NewUser {
    username: String,
    password: String,
    #[serde(default)]
    is_admin: Option<String>,
}

pub async fn create_user(State(st): State<AppState>, AdminUser(u): AdminUser, Form(f): Form<NewUser>) -> Response {
    let name = f.username.trim().to_string();
    if name.is_empty() || f.password.chars().count() < 8 {
        return users_page(&st, &u, Some("Username is required and the password must be at least 8 characters."));
    }
    let pw = f.password.clone();
    let hash = tokio::task::spawn_blocking(move || hash_password(&pw)).await.unwrap();
    let res = {
        let conn = st.db.lock().unwrap();
        conn.execute(
            "INSERT INTO users(username, password_hash, is_admin, created_at) VALUES (?1, ?2, ?3, ?4)",
            params![name, hash, f.is_admin.is_some() as i64, db::now()],
        )
    };
    if res.is_err() {
        return users_page(&st, &u, Some("That username already exists."));
    }
    Redirect::to("/admin/users").into_response()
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
) -> Response {
    if !f.password.is_empty() && f.password.chars().count() < 8 {
        return users_page(&st, &u, Some("The password must be at least 8 characters."));
    }
    let hash = if f.password.is_empty() {
        None
    } else {
        let pw = f.password.clone();
        Some(tokio::task::spawn_blocking(move || hash_password(&pw)).await.unwrap())
    };
    {
        let mut conn = st.db.lock().unwrap();
        let tx = conn.transaction().unwrap();
        // Man kan inte ta bort sin egen admin-roll (så att man inte låser ute sig).
        let admin = f.is_admin.is_some() || id == u.id;
        tx.execute("UPDATE users SET is_admin = ?2 WHERE id = ?1", params![id, admin as i64]).unwrap();
        tx.execute("DELETE FROM user_groups WHERE user_id = ?1", [id]).unwrap();
        for g in &f.group {
            tx.execute("INSERT OR IGNORE INTO user_groups(user_id, group_id) VALUES (?1, ?2)", params![id, g])
                .unwrap();
        }
        if let Some(h) = hash {
            tx.execute(
                "UPDATE users SET password_hash = ?2 WHERE id = ?1 AND auth_provider = 'local'",
                params![id, h],
            )
            .unwrap();
            // Logga ut användarens andra sessioner.
            if id != u.id {
                tx.execute("DELETE FROM sessions WHERE user_id = ?1", [id]).unwrap();
            }
        }
        tx.commit().unwrap();
    }
    Redirect::to("/admin/users").into_response()
}

pub async fn reset_mfa(State(st): State<AppState>, AdminUser(_u): AdminUser, Path(id): Path<i64>) -> Response {
    let conn = st.db.lock().unwrap();
    conn.execute("UPDATE users SET totp_secret = NULL, totp_pending = NULL WHERE id = ?1", [id]).unwrap();
    conn.execute("DELETE FROM sessions WHERE user_id = ?1", [id]).unwrap();
    Redirect::to("/admin/users").into_response()
}

pub async fn delete_user(State(st): State<AppState>, AdminUser(u): AdminUser, Path(id): Path<i64>) -> Response {
    if id != u.id {
        let conn = st.db.lock().unwrap();
        conn.execute("DELETE FROM users WHERE id = ?1", [id]).unwrap();
    }
    Redirect::to("/admin/users").into_response()
}
