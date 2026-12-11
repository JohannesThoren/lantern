// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Johannes Thorén

use axum::extract::{Path, Query, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{Html, IntoResponse, Redirect, Response};
use axum::Form;
use rusqlite::{params, Connection, OptionalExtension};
use serde::Deserialize;

use crate::auth::CurrentUser;
use crate::db::{self, User};
use crate::views::{self, EditData, Hit, Rev};
use crate::error::AppResult;
use crate::{md, AppState};

/// Largest article accepted (bytes of Markdown). Keeps rendering and highlighting cheap.
pub const MAX_CONTENT: usize = 512 * 1024;

static KB_ID: once_cell::sync::Lazy<Option<regex::Regex>> =
    once_cell::sync::Lazy::new(|| regex::Regex::new(r"(?i)^kb-?0*(\d+)$").ok());

#[derive(Deserialize, Default)]
pub struct SearchQ {
    #[serde(default)]
    q: String,
    #[serde(default)]
    k: String,
}

fn fts_query(q: &str) -> String {
    q.split_whitespace()
        .map(|t| t.chars().filter(|c| c.is_alphanumeric() || *c == '-' || *c == '_' || *c == '.').collect::<String>())
        .filter(|t| !t.is_empty())
        .map(|t| format!("\"{}\"*", t))
        .collect::<Vec<_>>()
        .join(" ")
}

fn search(conn: &Connection, user: &User, q: &str, cat: Option<i64>) -> rusqlite::Result<Vec<Hit>> {
    let readable = db::readable_categories(conn, user)?;
    let cats: Vec<i64> = match cat {
        Some(c) => readable.into_iter().filter(|x| *x == c).collect(),
        None => readable,
    };
    if cats.is_empty() {
        return Ok(vec![]);
    }
    let cat_list = cats.iter().map(|c| c.to_string()).collect::<Vec<_>>().join(",");
    let base = "SELECT a.id, a.title, c.name, u.username, a.updated_at FROM articles a
                JOIN categories c ON c.id = a.category_id LEFT JOIN users u ON u.id = a.updated_by";
    let map = |r: &rusqlite::Row| {
        Ok(Hit { id: r.get(0)?, title: r.get(1)?, category: r.get(2)?, updated_by: r.get(3)?, updated_at: r.get(4)? })
    };
    let q = q.trim();
    // Direct hit on an ID, e.g. "KB-0042" or "kb42".
    if let Some(id) = KB_ID.as_ref().and_then(|re| re.captures(q)).and_then(|c| c[1].parse::<i64>().ok()) {
        let mut st = conn.prepare(&format!("{base} WHERE a.id = ?1 AND a.category_id IN ({cat_list})"))?;
        let rows = st.query_map([id], map)?;
        return rows.collect();
    }
    let fq = fts_query(q);
    if fq.is_empty() {
        let mut st =
            conn.prepare(&format!("{base} WHERE a.category_id IN ({cat_list}) ORDER BY a.updated_at DESC LIMIT 20"))?;
        let rows = st.query_map([], map)?;
        return rows.collect();
    }
    let mut st = conn.prepare(&format!(
        "{base} JOIN articles_fts f ON f.rowid = a.id
         WHERE articles_fts MATCH ?1 AND a.category_id IN ({cat_list})
         ORDER BY bm25(articles_fts, 5.0, 1.0) LIMIT 50"
    ))?;
    let rows = st.query_map([fq], map)?;
    rows.collect()
}

fn visible_categories(conn: &Connection, user: &User) -> rusqlite::Result<Vec<(i64, String)>> {
    let r = db::readable_categories(conn, user)?;
    Ok(db::categories(conn)?.into_iter().filter(|(id, _)| r.contains(id)).collect())
}

pub async fn home(State(st): State<AppState>, CurrentUser(u): CurrentUser, Query(q): Query<SearchQ>) -> AppResult {
    let conn = st.conn();
    let cat = q.k.parse().ok();
    let hits = search(&conn, &u, &q.q, cat)?;
    Ok(views::search_page(&u, &q.q, cat, &visible_categories(&conn, &u)?, &hits).into_response())
}

pub async fn search_partial(
    State(st): State<AppState>,
    CurrentUser(u): CurrentUser,
    headers: HeaderMap,
    Query(q): Query<SearchQ>,
) -> AppResult {
    if !headers.contains_key("hx-request") {
        let url = format!("/?q={}&k={}", urlencode(&q.q), urlencode(&q.k));
        return Ok(Redirect::to(&url).into_response());
    }
    let hits = search(&st.conn(), &u, &q.q, q.k.parse().ok())?;
    Ok(Html(views::results(&q.q, &hits).into_string()).into_response())
}

fn urlencode(s: &str) -> String {
    s.bytes()
        .map(|b| match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' => (b as char).to_string(),
            _ => format!("%{b:02X}"),
        })
        .collect()
}

fn not_found() -> Response {
    (StatusCode::NOT_FOUND, "The article does not exist or you do not have access.").into_response()
}

fn too_large() -> String {
    format!("The article is too large (max {} KB).", MAX_CONTENT / 1024)
}

// Markdown is rendered after the database lock is released: a large article must not
// stall every other request while it is highlighted.

pub async fn view(State(st): State<AppState>, CurrentUser(u): CurrentUser, Path(id): Path<i64>) -> AppResult {
    let (a, writable) = {
        let conn = st.conn();
        let Some(a) = db::get_article(&conn, id)? else { return Ok(not_found()) };
        if !db::can_read(&conn, &u, a.category_id)? {
            return Ok(not_found());
        }
        let w = db::can_write(&conn, &u, a.category_id)?;
        (a, w)
    };
    let body = md::render(&a.content);
    Ok(views::article(&u, &a, &body, writable, None).into_response())
}

pub async fn view_version(
    State(st): State<AppState>,
    CurrentUser(u): CurrentUser,
    Path((id, v)): Path<(i64, i64)>,
) -> AppResult {
    let (mut a, content, writable) = {
        let conn = st.conn();
        let Some(a) = db::get_article(&conn, id)? else { return Ok(not_found()) };
        if !db::can_read(&conn, &u, a.category_id)? {
            return Ok(not_found());
        }
        let rev: Option<(String, String, Option<String>, i64, i64)> = conn
            .query_row(
                "SELECT r.title, r.content, u.username, r.created_at, r.category_id FROM revisions r
                 LEFT JOIN users u ON u.id = r.author_id WHERE r.article_id = ?1 AND r.version = ?2",
                params![id, v],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?)),
            )
            .optional()?;
        let Some((title, content, by, at, rev_cat)) = rev else { return Ok(not_found()) };
        // An article may have been moved out of a category this user can't read:
        // its older versions stay as hidden as that category.
        if !db::can_read(&conn, &u, rev_cat)? {
            return Ok(not_found());
        }
        let w = db::can_write(&conn, &u, a.category_id)?;
        let mut a = a;
        a.title = title;
        a.updated_by = by;
        a.updated_at = at;
        (a, content, w)
    };
    let body = md::render(&content);
    a.content = content;
    Ok(views::article(&u, &a, &body, writable, Some(v)).into_response())
}

pub async fn history(State(st): State<AppState>, CurrentUser(u): CurrentUser, Path(id): Path<i64>) -> AppResult {
    let conn = st.conn();
    let Some(a) = db::get_article(&conn, id)? else { return Ok(not_found()) };
    if !db::can_read(&conn, &u, a.category_id)? {
        return Ok(not_found());
    }
    let readable = db::readable_categories(&conn, &u)?;
    let mut stmt = conn.prepare(
        "SELECT r.version, r.title, u.username, r.created_at, r.category_id FROM revisions r
         LEFT JOIN users u ON u.id = r.author_id WHERE r.article_id = ?1 ORDER BY r.version DESC",
    )?;
    let rows = stmt.query_map([id], |r| {
        Ok((Rev { version: r.get(0)?, title: r.get(1)?, author: r.get(2)?, at: r.get(3)? }, r.get::<_, i64>(4)?))
    })?;
    let mut revs = Vec::new();
    for row in rows {
        let (rev, cat) = row?;
        if readable.contains(&cat) {
            revs.push(rev);
        }
    }
    Ok(views::history(&u, &a, &revs).into_response())
}

fn writable_cats(conn: &Connection, u: &User) -> rusqlite::Result<Vec<(i64, String)>> {
    let w = db::writable_categories(conn, u)?;
    Ok(db::categories(conn)?.into_iter().filter(|(id, _)| w.contains(id)).collect())
}

fn article_files(conn: &Connection, id: i64) -> rusqlite::Result<Vec<(i64, String)>> {
    let mut stmt = conn.prepare("SELECT id, orig_name FROM files WHERE article_id = ?1 ORDER BY id")?;
    let rows = stmt.query_map([id], |r| Ok((r.get(0)?, r.get(1)?)))?;
    rows.collect()
}

pub async fn new_form(State(st): State<AppState>, CurrentUser(u): CurrentUser) -> AppResult {
    let cats = writable_cats(&st.conn(), &u)?;
    if cats.is_empty() {
        return Ok(views::message(&u, "No access", "You are not allowed to create articles in any category. Contact an admin.")
            .into_response());
    }
    let d = EditData { id: None, title: "", category_id: None, content: "", version: 0, error: None, files: vec![] };
    Ok(views::edit(&u, &d, &cats, "").into_response())
}

pub async fn edit_form(State(st): State<AppState>, CurrentUser(u): CurrentUser, Path(id): Path<i64>) -> AppResult {
    let (a, files, cats) = {
        let conn = st.conn();
        let Some(a) = db::get_article(&conn, id)? else { return Ok(not_found()) };
        if !db::can_write(&conn, &u, a.category_id)? {
            return Ok(not_found());
        }
        let files = article_files(&conn, id)?;
        let cats = writable_cats(&conn, &u)?;
        (a, files, cats)
    };
    let preview = md::render(&a.content);
    let d = EditData {
        id: Some(id),
        title: &a.title,
        category_id: Some(a.category_id),
        content: &a.content,
        version: a.version,
        error: None,
        files,
    };
    Ok(views::edit(&u, &d, &cats, &preview).into_response())
}

#[derive(Deserialize)]
pub struct SaveForm {
    title: String,
    category_id: i64,
    content: String,
    version: i64,
}

/// Links uploaded images (not yet in an article, uploaded by this user) that the article refers to.
fn link_files(conn: &Connection, u: &User, article: i64, content: &str) -> rusqlite::Result<()> {
    for fid in md::referenced_files(content) {
        conn.execute(
            "UPDATE files SET article_id = ?1 WHERE id = ?2 AND article_id IS NULL AND uploader_id = ?3",
            params![article, fid, u.id],
        )?;
    }
    Ok(())
}

fn redisplay(st: &AppState, u: &User, id: Option<i64>, f: &SaveForm, err: &str) -> AppResult {
    let (files, cats) = {
        let conn = st.conn();
        let files = match id {
            Some(i) => article_files(&conn, i)?,
            None => vec![],
        };
        (files, writable_cats(&conn, u)?)
    };
    let preview = if f.content.len() > MAX_CONTENT { String::new() } else { md::render(&f.content) };
    let d = EditData {
        id,
        title: &f.title,
        category_id: Some(f.category_id),
        content: &f.content,
        version: f.version,
        error: Some(err),
        files,
    };
    Ok(views::edit(u, &d, &cats, &preview).into_response())
}

pub async fn create(State(st): State<AppState>, CurrentUser(u): CurrentUser, Form(f): Form<SaveForm>) -> AppResult {
    if f.content.len() > MAX_CONTENT {
        return redisplay(&st, &u, None, &f, &too_large());
    }
    if f.title.trim().is_empty() {
        return redisplay(&st, &u, None, &f, "The title cannot be empty.");
    }
    let id = {
        let mut conn = st.conn();
        if !db::can_write(&conn, &u, f.category_id)? {
            drop(conn);
            return redisplay(&st, &u, None, &f, "You are not allowed to write in that category.");
        }
        let tx = conn.transaction()?;
        let now = db::now();
        tx.execute(
            "INSERT INTO articles(title, category_id, content, version, updated_by, updated_at, created_at)
             VALUES (?1, ?2, ?3, 1, ?4, ?5, ?5)",
            params![f.title.trim(), f.category_id, f.content, u.id, now],
        )?;
        let id = tx.last_insert_rowid();
        tx.execute(
            "INSERT INTO revisions(article_id, version, title, category_id, content, author_id, created_at)
             VALUES (?1, 1, ?2, ?3, ?4, ?5, ?6)",
            params![id, f.title.trim(), f.category_id, f.content, u.id, now],
        )?;
        link_files(&tx, &u, id, &f.content)?;
        tx.commit()?;
        id
    };
    Ok(Redirect::to(&format!("/a/{id}")).into_response())
}

/// Writes a new version. Ok(false) means someone else saved first (optimistic locking).
fn write_version(
    conn: &mut Connection,
    u: &User,
    id: i64,
    title: &str,
    cat: i64,
    content: &str,
    expected: i64,
) -> rusqlite::Result<bool> {
    let tx = conn.transaction()?;
    let now = db::now();
    let n = tx.execute(
        "UPDATE articles SET title = ?1, category_id = ?2, content = ?3, version = version + 1,
         updated_by = ?4, updated_at = ?5 WHERE id = ?6 AND version = ?7",
        params![title, cat, content, u.id, now, id, expected],
    )?;
    if n == 0 {
        return Ok(false);
    }
    tx.execute(
        "INSERT INTO revisions(article_id, version, title, category_id, content, author_id, created_at)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
        params![id, expected + 1, title, cat, content, u.id, now],
    )?;
    link_files(&tx, u, id, content)?;
    tx.commit()?;
    Ok(true)
}

pub async fn save(
    State(st): State<AppState>,
    CurrentUser(u): CurrentUser,
    Path(id): Path<i64>,
    Form(f): Form<SaveForm>,
) -> AppResult {
    let outcome = {
        let mut conn = st.conn();
        let Some(a) = db::get_article(&conn, id)? else { return Ok(not_found()) };
        // Must be allowed to write in both the current and the new category.
        if !db::can_write(&conn, &u, a.category_id)? {
            return Ok(not_found());
        }
        if !db::can_write(&conn, &u, f.category_id)? {
            Err("You are not allowed to write in that category.".to_string())
        } else if f.content.len() > MAX_CONTENT {
            Err(too_large())
        } else if f.title.trim().is_empty() {
            Err("The title cannot be empty.".to_string())
        } else if !write_version(&mut conn, &u, id, f.title.trim(), f.category_id, &f.content, f.version)? {
            let by = a.updated_by.unwrap_or_default();
            Err(format!(
                "{by} saved version {} while you were editing. Your text is still below. Copy it, reload the page and re-apply your changes.",
                a.version
            ))
        } else {
            Ok(())
        }
    };
    match outcome {
        Ok(()) => Ok(Redirect::to(&format!("/a/{id}")).into_response()),
        Err(msg) => redisplay(&st, &u, Some(id), &f, &msg),
    }
}

pub async fn restore(
    State(st): State<AppState>,
    CurrentUser(u): CurrentUser,
    Path((id, v)): Path<(i64, i64)>,
) -> AppResult {
    let mut conn = st.conn();
    let Some(a) = db::get_article(&conn, id)? else { return Ok(not_found()) };
    if !db::can_write(&conn, &u, a.category_id)? {
        return Ok(not_found());
    }
    let rev: Option<(String, i64, String)> = conn
        .query_row(
            "SELECT title, category_id, content FROM revisions WHERE article_id = ?1 AND version = ?2",
            params![id, v],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
        )
        .optional()?;
    let Some((title, cat, content)) = rev else { return Ok(not_found()) };
    // Same rule as viewing: a version from a category the user can't read stays hidden.
    if !db::can_read(&conn, &u, cat)? {
        return Ok(not_found());
    }
    // The old category may be gone or read-only for this user – keep the current one then.
    let cat = if db::can_write(&conn, &u, cat)? { cat } else { a.category_id };
    // A conflict here just means someone saved in between; the article is shown either way.
    write_version(&mut conn, &u, id, &title, cat, &content, a.version)?;
    Ok(Redirect::to(&format!("/a/{id}")).into_response())
}

#[derive(Deserialize)]
pub struct PreviewForm {
    #[serde(default)]
    content: String,
}

pub async fn preview(CurrentUser(_u): CurrentUser, Form(f): Form<PreviewForm>) -> Html<String> {
    if f.content.len() > MAX_CONTENT {
        return Html(format!("<p>{}</p>", too_large()));
    }
    Html(md::render(&f.content))
}
