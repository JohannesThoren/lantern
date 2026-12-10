use rusqlite::{params, Connection, OptionalExtension};

pub const ALL_GROUP: &str = "everyone";

pub fn now() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64
}

pub fn open(path: &std::path::Path) -> rusqlite::Result<Connection> {
    let conn = Connection::open(path)?;
    conn.execute_batch(
        r#"
        PRAGMA journal_mode = WAL;
        PRAGMA foreign_keys = ON;

        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY,
            username TEXT NOT NULL UNIQUE,
            password_hash TEXT,
            is_admin INTEGER NOT NULL DEFAULT 0,
            -- Förberett för OIDC: 'local' nu, t.ex. 'oidc' senare.
            auth_provider TEXT NOT NULL DEFAULT 'local',
            external_id TEXT,
            totp_secret TEXT,
            totp_pending TEXT,
            created_at INTEGER NOT NULL
        );
        CREATE TABLE IF NOT EXISTS groups (
            id INTEGER PRIMARY KEY,
            name TEXT NOT NULL UNIQUE
        );
        CREATE TABLE IF NOT EXISTS user_groups (
            user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
            group_id INTEGER NOT NULL REFERENCES groups(id) ON DELETE CASCADE,
            PRIMARY KEY (user_id, group_id)
        );
        CREATE TABLE IF NOT EXISTS categories (
            id INTEGER PRIMARY KEY,
            name TEXT NOT NULL UNIQUE
        );
        -- En rad = gruppen får läsa. can_write = 1 = får även ändra.
        CREATE TABLE IF NOT EXISTS category_perms (
            category_id INTEGER NOT NULL REFERENCES categories(id) ON DELETE CASCADE,
            group_id INTEGER NOT NULL REFERENCES groups(id) ON DELETE CASCADE,
            can_write INTEGER NOT NULL DEFAULT 0,
            PRIMARY KEY (category_id, group_id)
        );
        CREATE TABLE IF NOT EXISTS articles (
            id INTEGER PRIMARY KEY,
            title TEXT NOT NULL,
            category_id INTEGER NOT NULL REFERENCES categories(id),
            content TEXT NOT NULL,
            version INTEGER NOT NULL,
            updated_by INTEGER REFERENCES users(id) ON DELETE SET NULL,
            updated_at INTEGER NOT NULL,
            created_at INTEGER NOT NULL
        );
        CREATE TABLE IF NOT EXISTS revisions (
            id INTEGER PRIMARY KEY,
            article_id INTEGER NOT NULL REFERENCES articles(id) ON DELETE CASCADE,
            version INTEGER NOT NULL,
            title TEXT NOT NULL,
            category_id INTEGER NOT NULL,
            content TEXT NOT NULL,
            author_id INTEGER REFERENCES users(id) ON DELETE SET NULL,
            created_at INTEGER NOT NULL,
            UNIQUE (article_id, version)
        );
        CREATE VIRTUAL TABLE IF NOT EXISTS articles_fts USING fts5(
            title, content, content='articles', content_rowid='id', tokenize='unicode61'
        );
        CREATE TRIGGER IF NOT EXISTS articles_ai AFTER INSERT ON articles BEGIN
            INSERT INTO articles_fts(rowid, title, content) VALUES (new.id, new.title, new.content);
        END;
        CREATE TRIGGER IF NOT EXISTS articles_ad AFTER DELETE ON articles BEGIN
            INSERT INTO articles_fts(articles_fts, rowid, title, content) VALUES ('delete', old.id, old.title, old.content);
        END;
        CREATE TRIGGER IF NOT EXISTS articles_au AFTER UPDATE ON articles BEGIN
            INSERT INTO articles_fts(articles_fts, rowid, title, content) VALUES ('delete', old.id, old.title, old.content);
            INSERT INTO articles_fts(rowid, title, content) VALUES (new.id, new.title, new.content);
        END;
        CREATE TABLE IF NOT EXISTS sessions (
            token TEXT PRIMARY KEY,
            user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
            expires_at INTEGER NOT NULL,
            -- 0 = lösenordet är rätt men MFA-koden saknas ännu.
            mfa_ok INTEGER NOT NULL DEFAULT 1,
            mfa_fails INTEGER NOT NULL DEFAULT 0
        );
        CREATE TABLE IF NOT EXISTS oidc_logins (
            state TEXT PRIMARY KEY,
            verifier TEXT NOT NULL,
            nonce TEXT NOT NULL,
            expires_at INTEGER NOT NULL
        );
        CREATE TABLE IF NOT EXISTS files (
            id INTEGER PRIMARY KEY,
            article_id INTEGER REFERENCES articles(id) ON DELETE SET NULL,
            uploader_id INTEGER REFERENCES users(id) ON DELETE SET NULL,
            orig_name TEXT NOT NULL,
            ext TEXT NOT NULL,
            mime TEXT NOT NULL,
            size INTEGER NOT NULL,
            created_at INTEGER NOT NULL
        );
        "#,
    )?;
    // Added after the first schema; ignore the error when the column already exists.
    let _ = conn.execute("ALTER TABLE groups ADD COLUMN source TEXT NOT NULL DEFAULT 'local'", []);
    // SSO sessions keep the provider's tokens so access can be re-checked while signed in.
    for col in [
        "oidc INTEGER NOT NULL DEFAULT 0",
        "refresh_token TEXT",
        "access_token TEXT",
        "access_exp INTEGER NOT NULL DEFAULT 0",
        "oidc_ok_at INTEGER NOT NULL DEFAULT 0",
        "oidc_checked_at INTEGER NOT NULL DEFAULT 0",
    ] {
        let _ = conn.execute(&format!("ALTER TABLE sessions ADD COLUMN {col}"), []);
    }
    conn.execute("INSERT OR IGNORE INTO groups(name) VALUES (?1)", [ALL_GROUP])?;
    Ok(conn)
}

#[derive(Clone, Debug)]
pub struct User {
    pub id: i64,
    pub username: String,
    pub is_admin: bool,
}

pub fn all_group_id(conn: &Connection) -> i64 {
    conn.query_row("SELECT id FROM groups WHERE name = ?1", [ALL_GROUP], |r| r.get(0))
        .unwrap()
}

/// Gruppens id:n för användaren, inklusive den implicita gruppen "alla".
pub fn user_group_ids(conn: &Connection, uid: i64) -> Vec<i64> {
    let mut stmt = conn
        .prepare("SELECT group_id FROM user_groups WHERE user_id = ?1")
        .unwrap();
    let mut ids: Vec<i64> = stmt
        .query_map([uid], |r| r.get(0))
        .unwrap()
        .filter_map(Result::ok)
        .collect();
    ids.push(all_group_id(conn));
    ids
}

fn in_list(ids: &[i64]) -> String {
    ids.iter().map(|i| i.to_string()).collect::<Vec<_>>().join(",")
}

/// Kategorier användaren får läsa.
pub fn readable_categories(conn: &Connection, user: &User) -> Vec<i64> {
    let sql = if user.is_admin {
        "SELECT id FROM categories".to_string()
    } else {
        format!(
            "SELECT DISTINCT category_id FROM category_perms WHERE group_id IN ({})",
            in_list(&user_group_ids(conn, user.id))
        )
    };
    let mut stmt = conn.prepare(&sql).unwrap();
    stmt.query_map([], |r| r.get(0))
        .unwrap()
        .filter_map(Result::ok)
        .collect()
}

pub fn writable_categories(conn: &Connection, user: &User) -> Vec<i64> {
    let sql = if user.is_admin {
        "SELECT id FROM categories".to_string()
    } else {
        format!(
            "SELECT DISTINCT category_id FROM category_perms WHERE can_write = 1 AND group_id IN ({})",
            in_list(&user_group_ids(conn, user.id))
        )
    };
    let mut stmt = conn.prepare(&sql).unwrap();
    stmt.query_map([], |r| r.get(0))
        .unwrap()
        .filter_map(Result::ok)
        .collect()
}

pub fn can_read(conn: &Connection, user: &User, cat: i64) -> bool {
    readable_categories(conn, user).contains(&cat)
}

pub fn can_write(conn: &Connection, user: &User, cat: i64) -> bool {
    writable_categories(conn, user).contains(&cat)
}

pub fn categories(conn: &Connection) -> Vec<(i64, String)> {
    let mut stmt = conn
        .prepare("SELECT id, name FROM categories ORDER BY name")
        .unwrap();
    stmt.query_map([], |r| Ok((r.get(0)?, r.get(1)?)))
        .unwrap()
        .filter_map(Result::ok)
        .collect()
}

pub fn groups(conn: &Connection) -> Vec<(i64, String)> {
    let mut stmt = conn
        .prepare("SELECT id, name FROM groups ORDER BY name = 'everyone' DESC, name")
        .unwrap();
    stmt.query_map([], |r| Ok((r.get(0)?, r.get(1)?)))
        .unwrap()
        .filter_map(Result::ok)
        .collect()
}

pub struct Article {
    pub id: i64,
    pub title: String,
    pub category_id: i64,
    pub category: String,
    pub content: String,
    pub version: i64,
    pub updated_by: Option<String>,
    pub updated_at: i64,
}

pub fn get_article(conn: &Connection, id: i64) -> Option<Article> {
    conn.query_row(
        "SELECT a.id, a.title, a.category_id, c.name, a.content, a.version, u.username, a.updated_at
         FROM articles a JOIN categories c ON c.id = a.category_id
         LEFT JOIN users u ON u.id = a.updated_by WHERE a.id = ?1",
        [id],
        |r| {
            Ok(Article {
                id: r.get(0)?,
                title: r.get(1)?,
                category_id: r.get(2)?,
                category: r.get(3)?,
                content: r.get(4)?,
                version: r.get(5)?,
                updated_by: r.get(6)?,
                updated_at: r.get(7)?,
            })
        },
    )
    .optional()
    .unwrap()
}

/// Skapar första admin om databasen saknar användare.
pub fn bootstrap_admin(conn: &Connection, username: &str, password: &str) {
    let count: i64 = conn
        .query_row("SELECT COUNT(*) FROM users", [], |r| r.get(0))
        .unwrap();
    if count == 0 {
        let hash = crate::auth::hash_password(password);
        conn.execute(
            "INSERT INTO users(username, password_hash, is_admin, created_at) VALUES (?1, ?2, 1, ?3)",
            params![username, hash, now()],
        )
        .unwrap();
        tracing_log(&format!("Created admin user '{username}'"));
    }
}

pub fn tracing_log(msg: &str) {
    eprintln!("[lantern] {msg}");
}

pub fn article_code(id: i64) -> String {
    format!("KB-{id:04}")
}

pub fn file_code(id: i64) -> String {
    format!("F-{id:04}")
}
