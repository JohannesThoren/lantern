// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Johannes Thorén

//! Bilder: uppladdning (klistra in / dra in) och utdelning med behörighetskontroll.

use axum::body::Body;
use axum::extract::{DefaultBodyLimit, Multipart, Path, State};
use axum::http::{header, StatusCode};
use axum::response::{IntoResponse, Response};
use rusqlite::{params, OptionalExtension};

use crate::auth::CurrentUser;
use crate::db::{self, file_code};
use crate::error::AppResult;
use crate::AppState;

pub const MAX_BYTES: usize = 10 * 1024 * 1024;
/// Uploaded images per user that are not yet saved in an article.
const MAX_UNLINKED: i64 = 50;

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

pub async fn upload(State(st): State<AppState>, CurrentUser(u): CurrentUser, mut mp: Multipart) -> AppResult {
    let mut article: Option<i64> = None;
    let mut file: Option<(String, Vec<u8>)> = None;
    while let Ok(Some(field)) = mp.next_field().await {
        match field.name() {
            Some("article") => article = field.text().await.ok().and_then(|t| t.parse().ok()),
            Some("file") => {
                let name = field.file_name().unwrap_or("image").to_string();
                match field.bytes().await {
                    Ok(b) => file = Some((name, b.to_vec())),
                    Err(_) => return Ok(bad("The file is too large (max 10 MB).")),
                }
            }
            _ => {}
        }
    }
    let Some((name, bytes)) = file else { return Ok(bad("No file was sent.")) };
    if bytes.len() > MAX_BYTES {
        return Ok(bad("The file is too large (max 10 MB)."));
    }
    let Some((ext, mime)) = sniff(&bytes) else { return Ok(bad("Only png, jpg, gif and webp are supported.")) };
    let name: String = name
        .chars()
        .filter(|c| !c.is_control() && !"[]()<>\\".contains(*c))
        .take(120)
        .collect();

    let id = {
        let conn = st.conn();
        let allowed = match article {
            Some(a) => match db::get_article(&conn, a)? {
                Some(a) => db::can_write(&conn, &u, a.category_id)?,
                None => false,
            },
            None => !db::writable_categories(&conn, &u)?.is_empty(),
        };
        if !allowed {
            return Ok((StatusCode::FORBIDDEN, "No access").into_response());
        }
        // Images not yet saved in any article are capped per user, so nobody can fill the disk.
        let unlinked: i64 = conn.query_row(
            "SELECT COUNT(*) FROM files WHERE uploader_id = ?1 AND article_id IS NULL",
            [u.id],
            |r| r.get(0),
        )?;
        if unlinked >= MAX_UNLINKED {
            return Ok(bad("Too many images waiting to be saved. Save the article first, then add more."));
        }
        conn.execute(
            "INSERT INTO files(article_id, uploader_id, orig_name, ext, mime, size, created_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
            params![article, u.id, name, ext, mime, bytes.len() as i64, db::now()],
        )?;
        conn.last_insert_rowid()
    };
    let path = st.data_dir.join("files").join(format!("{id}.{ext}"));
    if let Err(e) = tokio::fs::write(&path, &bytes).await {
        st.conn().execute("DELETE FROM files WHERE id = ?1", [id])?;
        return Err(e.into());
    }
    let url = format!("/files/{}.{ext}", file_code(id));
    let body = format!(
        r#"{{"id":{id},"code":"{}","url":"{url}","name":"{}"}}"#,
        file_code(id),
        json_escape(&name)
    );
    Ok(([(header::CONTENT_TYPE, "application/json")], body).into_response())
}

pub async fn serve(State(st): State<AppState>, CurrentUser(u): CurrentUser, Path(code): Path<String>) -> AppResult {
    let nf = || (StatusCode::NOT_FOUND, "Not found").into_response();
    let stem = code.split('.').next().unwrap_or("");
    let Some(id) = stem.strip_prefix("F-").and_then(|n| n.parse::<i64>().ok()) else { return Ok(nf()) };
    let (ext, mime) = {
        let conn = st.conn();
        let row: Option<(Option<i64>, Option<i64>, String, String)> = conn
            .query_row(
                "SELECT article_id, uploader_id, ext, mime FROM files WHERE id = ?1",
                [id],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
            )
            .optional()?;
        let Some((article, uploader, ext, mime)) = row else { return Ok(nf()) };
        let allowed = match article {
            // The image inherits the article's read permission.
            Some(a) => match db::get_article(&conn, a)? {
                Some(a) => db::can_read(&conn, &u, a.category_id)?,
                None => false,
            },
            // Not saved in an article yet: only the uploader (and admins).
            None => uploader == Some(u.id) || u.is_admin,
        };
        if !allowed {
            return Ok(nf());
        }
        (ext, mime)
    };
    match tokio::fs::read(st.data_dir.join("files").join(format!("{id}.{ext}"))).await {
        Ok(bytes) => Ok((
            [
                (header::CONTENT_TYPE, mime),
                (header::CACHE_CONTROL, "private, max-age=86400".to_string()),
                (header::X_CONTENT_TYPE_OPTIONS, "nosniff".to_string()),
                (header::CONTENT_DISPOSITION, "inline".to_string()),
            ],
            Body::from(bytes),
        )
            .into_response()),
        Err(_) => Ok(nf()),
    }
}
