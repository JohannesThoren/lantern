use axum::extract::{Path, Query, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{Html, IntoResponse, Redirect, Response};
use axum::Form;
use rusqlite::{params, Connection, OptionalExtension};
use serde::Deserialize;

use crate::auth::CurrentUser;
use crate::db::{self, User};
use crate::views::{self, EditData, Hit, Rev};
use crate::{md, AppState};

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

fn search(conn: &Connection, user: &User, q: &str, cat: Option<i64>) -> Vec<Hit> {
    let readable = db::readable_categories(conn, user);
    let cats: Vec<i64> = match cat {
        Some(c) => readable.into_iter().filter(|x| *x == c).collect(),
        None => readable,
    };
    if cats.is_empty() {
        return vec![];
    }
    let cat_list = cats.iter().map(|c| c.to_string()).collect::<Vec<_>>().join(",");
    let base = "SELECT a.id, a.title, c.name, u.username, a.updated_at FROM articles a
                JOIN categories c ON c.id = a.category_id LEFT JOIN users u ON u.id = a.updated_by";
    let map = |r: &rusqlite::Row| {
        Ok(Hit { id: r.get(0)?, title: r.get(1)?, category: r.get(2)?, updated_by: r.get(3)?, updated_at: r.get(4)? })
    };
    let q = q.trim();
    // Direktträff på ID, t.ex. "KB-0042" eller "kb42".
    let id_re = regex::Regex::new(r"(?i)^kb-?0*(\d+)$").unwrap();
    if let Some(c) = id_re.captures(q) {
        let id: i64 = c[1].parse().unwrap_or(0);
        let sql = format!("{base} WHERE a.id = ?1 AND a.category_id IN ({cat_list})");
        let mut st = conn.prepare(&sql).unwrap();
        return st.query_map([id], map).unwrap().filter_map(Result::ok).collect();
    }
    let fq = fts_query(q);
    if fq.is_empty() {
        let sql = format!("{base} WHERE a.category_id IN ({cat_list}) ORDER BY a.updated_at DESC LIMIT 20");
        let mut st = conn.prepare(&sql).unwrap();
        return st.query_map([], map).unwrap().filter_map(Result::ok).collect();
    }
    let sql = format!(
        "{base} JOIN articles_fts f ON f.rowid = a.id
         WHERE articles_fts MATCH ?1 AND a.category_id IN ({cat_list})
         ORDER BY bm25(articles_fts, 5.0, 1.0) LIMIT 50"
    );
    let mut st = conn.prepare(&sql).unwrap();
    st.query_map([fq], map).unwrap().filter_map(Result::ok).collect()
}

fn visible_categories(conn: &Connection, user: &User) -> Vec<(i64, String)> {
    let r = db::readable_categories(conn, user);
    db::categories(conn).into_iter().filter(|(id, _)| r.contains(id)).collect()
}

pub async fn home(State(st): State<AppState>, CurrentUser(u): CurrentUser, Query(q): Query<SearchQ>) -> Response {
    let conn = st.db.lock().unwrap();
    let cat = q.k.parse().ok();
    let hits = search(&conn, &u, &q.q, cat);
    views::search_page(&u, &q.q, cat, &visible_categories(&conn, &u), &hits).into_response()
}

pub async fn search_partial(
    State(st): State<AppState>,
    CurrentUser(u): CurrentUser,
    headers: HeaderMap,
    Query(q): Query<SearchQ>,
) -> Response {
    if !headers.contains_key("hx-request") {
        let url = format!("/?q={}&k={}", urlencode(&q.q), urlencode(&q.k));
        return Redirect::to(&url).into_response();
    }
    let conn = st.db.lock().unwrap();
    let hits = search(&conn, &u, &q.q, q.k.parse().ok());
    Html(views::results(&q.q, &hits).into_string()).into_response()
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

pub async fn view(State(st): State<AppState>, CurrentUser(u): CurrentUser, Path(id): Path<i64>) -> Response {
    let conn = st.db.lock().unwrap();
    let Some(a) = db::get_article(&conn, id) else { return not_found() };
    if !db::can_read(&conn, &u, a.category_id) {
        return not_found();
    }
    let body = md::render(&a.content);
    views::article(&u, &a, &body, db::can_write(&conn, &u, a.category_id), None).into_response()
}

pub async fn view_version(
    State(st): State<AppState>,
    CurrentUser(u): CurrentUser,
    Path((id, v)): Path<(i64, i64)>,
) -> Response {
    let conn = st.db.lock().unwrap();
    let Some(mut a) = db::get_article(&conn, id) else { return not_found() };
    if !db::can_read(&conn, &u, a.category_id) {
        return not_found();
    }
    let rev: Option<(String, String, Option<String>, i64)> = conn
        .query_row(
            "SELECT r.title, r.content, u.username, r.created_at FROM revisions r
             LEFT JOIN users u ON u.id = r.author_id WHERE r.article_id = ?1 AND r.version = ?2",
            params![id, v],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
        )
        .optional()
        .unwrap();
    let Some((title, content, by, at)) = rev else { return not_found() };
    a.title = title;
    a.updated_by = by;
    a.updated_at = at;
    let body = md::render(&content);
    views::article(&u, &a, &body, db::can_write(&conn, &u, a.category_id), Some(v)).into_response()
}

pub async fn history(State(st): State<AppState>, CurrentUser(u): CurrentUser, Path(id): Path<i64>) -> Response {
    let conn = st.db.lock().unwrap();
    let Some(a) = db::get_article(&conn, id) else { return not_found() };
    if !db::can_read(&conn, &u, a.category_id) {
        return not_found();
    }
    let mut stmt = conn
        .prepare(
            "SELECT r.version, r.title, u.username, r.created_at FROM revisions r
             LEFT JOIN users u ON u.id = r.author_id WHERE r.article_id = ?1 ORDER BY r.version DESC",
        )
        .unwrap();
    let revs: Vec<Rev> = stmt
        .query_map([id], |r| Ok(Rev { version: r.get(0)?, title: r.get(1)?, author: r.get(2)?, at: r.get(3)? }))
        .unwrap()
        .filter_map(Result::ok)
        .collect();
    views::history(&u, &a, &revs).into_response()
}

fn writable_cats(conn: &Connection, u: &User) -> Vec<(i64, String)> {
    let w = db::writable_categories(conn, u);
    db::categories(conn).into_iter().filter(|(id, _)| w.contains(id)).collect()
}

fn article_files(conn: &Connection, id: i64) -> Vec<(i64, String)> {
    let mut stmt = conn
        .prepare("SELECT id, orig_name FROM files WHERE article_id = ?1 ORDER BY id")
        .unwrap();
    stmt.query_map([id], |r| Ok((r.get(0)?, r.get(1)?))).unwrap().filter_map(Result::ok).collect()
}

pub async fn new_form(State(st): State<AppState>, CurrentUser(u): CurrentUser) -> Response {
    let conn = st.db.lock().unwrap();
    let cats = writable_cats(&conn, &u);
    if cats.is_empty() {
        return views::message(&u, "No access", "You are not allowed to create articles in any category. Contact an admin.")
            .into_response();
    }
    let d = EditData { id: None, title: "", category_id: None, content: "", version: 0, error: None, files: vec![] };
    views::edit(&u, &d, &cats, "").into_response()
}

pub async fn edit_form(State(st): State<AppState>, CurrentUser(u): CurrentUser, Path(id): Path<i64>) -> Response {
    let conn = st.db.lock().unwrap();
    let Some(a) = db::get_article(&conn, id) else { return not_found() };
    if !db::can_write(&conn, &u, a.category_id) {
        return not_found();
    }
    let d = EditData {
        id: Some(id),
        title: &a.title,
        category_id: Some(a.category_id),
        content: &a.content,
        version: a.version,
        error: None,
        files: article_files(&conn, id),
    };
    views::edit(&u, &d, &writable_cats(&conn, &u), &md::render(&a.content)).into_response()
}

#[derive(Deserialize)]
pub struct SaveForm {
    title: String,
    category_id: i64,
    content: String,
    version: i64,
}

/// Kopplar uppladdade bilder (utan artikel, egna) som artikeln refererar till.
fn link_files(conn: &Connection, u: &User, article: i64, content: &str) {
    for fid in md::referenced_files(content) {
        conn.execute(
            "UPDATE files SET article_id = ?1 WHERE id = ?2 AND article_id IS NULL AND uploader_id = ?3",
            params![article, fid, u.id],
        )
        .unwrap();
    }
}

fn redisplay(conn: &Connection, u: &User, id: Option<i64>, f: &SaveForm, err: &str) -> Response {
    let files = id.map(|i| article_files(conn, i)).unwrap_or_default();
    let d = EditData {
        id,
        title: &f.title,
        category_id: Some(f.category_id),
        content: &f.content,
        version: f.version,
        error: Some(err),
        files,
    };
    views::edit(u, &d, &writable_cats(conn, u), &md::render(&f.content)).into_response()
}

pub async fn create(State(st): State<AppState>, CurrentUser(u): CurrentUser, Form(f): Form<SaveForm>) -> Response {
    let mut conn = st.db.lock().unwrap();
    if !db::can_write(&conn, &u, f.category_id) {
        return redisplay(&conn, &u, None, &f, "You are not allowed to write in that category.");
    }
    if f.title.trim().is_empty() {
        return redisplay(&conn, &u, None, &f, "The title cannot be empty.");
    }
    let tx = conn.transaction().unwrap();
    let now = db::now();
    tx.execute(
        "INSERT INTO articles(title, category_id, content, version, updated_by, updated_at, created_at)
         VALUES (?1, ?2, ?3, 1, ?4, ?5, ?5)",
        params![f.title.trim(), f.category_id, f.content, u.id, now],
    )
    .unwrap();
    let id = tx.last_insert_rowid();
    tx.execute(
        "INSERT INTO revisions(article_id, version, title, category_id, content, author_id, created_at)
         VALUES (?1, 1, ?2, ?3, ?4, ?5, ?6)",
        params![id, f.title.trim(), f.category_id, f.content, u.id, now],
    )
    .unwrap();
    link_files(&tx, &u, id, &f.content);
    tx.commit().unwrap();
    Redirect::to(&format!("/a/{id}")).into_response()
}

fn write_version(conn: &mut Connection, u: &User, id: i64, title: &str, cat: i64, content: &str, expected: i64) -> Result<(), ()> {
    let tx = conn.transaction().unwrap();
    let now = db::now();
    let n = tx
        .execute(
            "UPDATE articles SET title = ?1, category_id = ?2, content = ?3, version = version + 1,
             updated_by = ?4, updated_at = ?5 WHERE id = ?6 AND version = ?7",
            params![title, cat, content, u.id, now, id, expected],
        )
        .unwrap();
    if n == 0 {
        return Err(());
    }
    tx.execute(
        "INSERT INTO revisions(article_id, version, title, category_id, content, author_id, created_at)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
        params![id, expected + 1, title, cat, content, u.id, now],
    )
    .unwrap();
    link_files(&tx, u, id, content);
    tx.commit().unwrap();
    Ok(())
}

pub async fn save(
    State(st): State<AppState>,
    CurrentUser(u): CurrentUser,
    Path(id): Path<i64>,
    Form(f): Form<SaveForm>,
) -> Response {
    let mut conn = st.db.lock().unwrap();
    let Some(a) = db::get_article(&conn, id) else { return not_found() };
    // Måste få skriva både i nuvarande och ny kategori.
    if !db::can_write(&conn, &u, a.category_id) || !db::can_write(&conn, &u, f.category_id) {
        return redisplay(&conn, &u, Some(id), &f, "You are not allowed to write in that category.");
    }
    if f.title.trim().is_empty() {
        return redisplay(&conn, &u, Some(id), &f, "The title cannot be empty.");
    }
    if write_version(&mut conn, &u, id, f.title.trim(), f.category_id, &f.content, f.version).is_err() {
        let by = a.updated_by.unwrap_or_default();
        let msg = format!(
            "{by} saved version {} while you were editing. Your text is still below. Copy it, reload the page and re-apply your changes.",
            a.version
        );
        return redisplay(&conn, &u, Some(id), &f, &msg);
    }
    Redirect::to(&format!("/a/{id}")).into_response()
}

pub async fn restore(
    State(st): State<AppState>,
    CurrentUser(u): CurrentUser,
    Path((id, v)): Path<(i64, i64)>,
) -> Response {
    let mut conn = st.db.lock().unwrap();
    let Some(a) = db::get_article(&conn, id) else { return not_found() };
    if !db::can_write(&conn, &u, a.category_id) {
        return not_found();
    }
    let rev: Option<(String, i64, String)> = conn
        .query_row(
            "SELECT title, category_id, content FROM revisions WHERE article_id = ?1 AND version = ?2",
            params![id, v],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
        )
        .optional()
        .unwrap();
    let Some((title, cat, content)) = rev else { return not_found() };
    // Kategorin kan ha tagits bort eller vara skrivskyddad – behåll i så fall nuvarande.
    let cat = if db::can_write(&conn, &u, cat) { cat } else { a.category_id };
    let _ = write_version(&mut conn, &u, id, &title, cat, &content, a.version);
    Redirect::to(&format!("/a/{id}")).into_response()
}

#[derive(Deserialize)]
pub struct PreviewForm {
    #[serde(default)]
    content: String,
}

pub async fn preview(CurrentUser(_u): CurrentUser, Form(f): Form<PreviewForm>) -> Html<String> {
    Html(md::render(&f.content))
}
