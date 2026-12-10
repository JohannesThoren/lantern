//! Bilder: uppladdning (klistra in / dra in) och utdelning med behörighetskontroll.

use axum::body::Body;
use axum::extract::{DefaultBodyLimit, Multipart, Path, State};
use axum::http::{header, StatusCode};
use axum::response::{IntoResponse, Response};
use rusqlite::{params, OptionalExtension};

use crate::auth::CurrentUser;
use crate::db::{self, file_code};
use crate::AppState;

pub const MAX_BYTES: usize = 10 * 1024 * 1024;

pub fn body_limit() -> DefaultBodyLimit {
    DefaultBodyLimit::max(MAX_BYTES + 64 * 1024)
}

/// Känner igen bildtyp från innehållet, inte från filnamnet.
fn sniff(b: &[u8]) -> Option<(&'static str, &'static str)> {
    if b.starts_with(&[0x89, b'P', b'N', b'G']) {
        Some(("png", "image/png"))
    } else if b.starts_with(&[0xFF, 0xD8, 0xFF]) {
        Some(("jpg", "image/jpeg"))
    } else if b.starts_with(b"GIF8") {
        Some(("gif", "image/gif"))
    } else if b.len() > 12 && &b[0..4] == b"RIFF" && &b[8..12] == b"WEBP" {
        Some(("webp", "image/webp"))
    } else {
        None
    }
}

fn json_escape(s: &str) -> String {
    s.chars()
        .flat_map(|c| match c {
            '"' => "\\\"".chars().collect::<Vec<_>>(),
            '\\' => "\\\\".chars().collect(),
            c if (c as u32) < 0x20 => format!("\\u{:04x}", c as u32).chars().collect(),
            c => vec![c],
        })
        .collect()
}

fn bad(msg: &str) -> Response {
    (StatusCode::BAD_REQUEST, msg.to_string()).into_response()
}

pub async fn upload(State(st): State<AppState>, CurrentUser(u): CurrentUser, mut mp: Multipart) -> Response {
    let mut article: Option<i64> = None;
    let mut file: Option<(String, Vec<u8>)> = None;
    while let Ok(Some(field)) = mp.next_field().await {
        match field.name() {
            Some("article") => article = field.text().await.ok().and_then(|t| t.parse().ok()),
            Some("file") => {
                let name = field.file_name().unwrap_or("bild").to_string();
                match field.bytes().await {
                    Ok(b) => file = Some((name, b.to_vec())),
                    Err(_) => return bad("The file is too large (max 10 MB)."),
                }
            }
            _ => {}
        }
    }
    let Some((name, bytes)) = file else { return bad("No file was sent.") };
    if bytes.len() > MAX_BYTES {
        return bad("The file is too large (max 10 MB).");
    }
    let Some((ext, mime)) = sniff(&bytes) else { return bad("Only png, jpg, gif and webp are supported.") };
    let name: String = name
        .chars()
        .filter(|c| !c.is_control() && !"[]()<>\\".contains(*c))
        .take(120)
        .collect();

    let id = {
        let conn = st.db.lock().unwrap();
        let allowed = match article {
            Some(a) => db::get_article(&conn, a).map(|a| db::can_write(&conn, &u, a.category_id)).unwrap_or(false),
            None => !db::writable_categories(&conn, &u).is_empty(),
        };
        if !allowed {
            return (StatusCode::FORBIDDEN, "No access").into_response();
        }
        conn.execute(
            "INSERT INTO files(article_id, uploader_id, orig_name, ext, mime, size, created_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
            params![article, u.id, name, ext, mime, bytes.len() as i64, db::now()],
        )
        .unwrap();
        conn.last_insert_rowid()
    };
    let path = st.data_dir.join("files").join(format!("{id}.{ext}"));
    if tokio::fs::write(&path, &bytes).await.is_err() {
        let conn = st.db.lock().unwrap();
        conn.execute("DELETE FROM files WHERE id = ?1", [id]).unwrap();
        return (StatusCode::INTERNAL_SERVER_ERROR, "Could not save the file").into_response();
    }
    let url = format!("/files/{}.{ext}", file_code(id));
    let body = format!(
        r#"{{"id":{id},"code":"{}","url":"{url}","name":"{}"}}"#,
        file_code(id),
        json_escape(&name)
    );
    ([(header::CONTENT_TYPE, "application/json")], body).into_response()
}

pub async fn serve(State(st): State<AppState>, CurrentUser(u): CurrentUser, Path(code): Path<String>) -> Response {
    let nf = || (StatusCode::NOT_FOUND, "Not found").into_response();
    let stem = code.split('.').next().unwrap_or("");
    let Some(id) = stem.strip_prefix("F-").and_then(|n| n.parse::<i64>().ok()) else { return nf() };
    let row: Option<(Option<i64>, Option<i64>, String, String)> = {
        let conn = st.db.lock().unwrap();
        conn.query_row(
            "SELECT article_id, uploader_id, ext, mime FROM files WHERE id = ?1",
            [id],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
        )
        .optional()
        .unwrap()
    };
    let Some((article, uploader, ext, mime)) = row else { return nf() };
    let allowed = {
        let conn = st.db.lock().unwrap();
        match article {
            // Bilden ärver artikelns behörighet.
            Some(a) => db::get_article(&conn, a).map(|a| db::can_read(&conn, &u, a.category_id)).unwrap_or(false),
            // Inte sparad i någon artikel än: bara den som laddade upp.
            None => uploader == Some(u.id) || u.is_admin,
        }
    };
    if !allowed {
        return nf();
    }
    match tokio::fs::read(st.data_dir.join("files").join(format!("{id}.{ext}"))).await {
        Ok(bytes) => (
            [
                (header::CONTENT_TYPE, mime),
                (header::CACHE_CONTROL, "private, max-age=86400".to_string()),
                (header::X_CONTENT_TYPE_OPTIONS, "nosniff".to_string()),
            ],
            Body::from(bytes),
        )
            .into_response(),
        Err(_) => nf(),
    }
}
