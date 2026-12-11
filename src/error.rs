// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Johannes Thorén

//! One error type for handlers. Anything unexpected (database, disk, a panicked blocking task)
//! is logged with its cause and answered with a plain 500, so internals never reach the browser
//! and one failed request never takes the server down.

use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};

#[derive(Debug)]
pub struct AppError(pub String);

pub type AppResult<T = Response> = Result<T, AppError>;

impl IntoResponse for AppError {
    fn into_response(self) -> Response {
        crate::db::tracing_log(&format!("internal error: {}", self.0));
        (StatusCode::INTERNAL_SERVER_ERROR, "Something went wrong. Try again, or contact an admin.").into_response()
    }
}

impl From<rusqlite::Error> for AppError {
    fn from(e: rusqlite::Error) -> Self {
        AppError(format!("database: {e}"))
    }
}

impl From<std::io::Error> for AppError {
    fn from(e: std::io::Error) -> Self {
        AppError(format!("io: {e}"))
    }
}

impl From<tokio::task::JoinError> for AppError {
    fn from(e: tokio::task::JoinError) -> Self {
        AppError(format!("background task: {e}"))
    }
}
