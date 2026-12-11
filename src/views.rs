// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Johannes Thorén

use axum::response::Html;
use maud::{html, Markup, PreEscaped, DOCTYPE};

use crate::db::{article_code, file_code, Article, User};

pub type Page = Html<String>;

pub fn rel_time(ts: i64) -> String {
    let d = crate::db::now() - ts;
    match d {
        d if d < 60 => "just now".into(),
        d if d < 3600 => format!("{} min ago", d / 60),
        d if d < 86400 => format!("{} h ago", d / 3600),
        d if d < 86400 * 2 => "yesterday".into(),
        d if d < 86400 * 30 => format!("{} days ago", d / 86400),
        d if d < 86400 * 365 => format!("{} months ago", d / (86400 * 30)),
        d => format!("{} years ago", d / (86400 * 365)),
    }
}

fn base(title: &str, user: Option<&User>, body: Markup) -> Page {
    Html(
        html! {
            (DOCTYPE)
            html lang="en" {
                head {
                    meta charset="utf-8";
                    meta name="viewport" content="width=device-width, initial-scale=1";
                    title { (title) " · Lantern" }
                    link rel="stylesheet" href="/static/app.css";
                    script src="/static/htmx.min.js" defer {}
                    script src="/static/app.js" defer {}
                }
                body {
                    header.top {
                        a.brand href="/" { "Lantern" }
                        @if let Some(u) = user {
                            nav.top-nav {
                                @if u.is_admin { a.muted href="/admin" { "Admin" } }
                                a.muted href="/account" { (u.username) }
                                form method="post" action="/logout" { button.link type="submit" { "Sign out" } }
                                a.btn href="/new" { "New article" }
                            }
                        }
                    }
                    (body)
                }
            }
        }
        .into_string(),
    )
}

pub fn login(error: Option<&str>, sso: Option<&str>, local: bool) -> Page {
    base(
        "Sign in",
        None,
        html! {
            main.narrow {
                h1 { "Sign in" }
                @if let Some(e) = error { p.error role="alert" { (e) } }
                @if let Some(name) = sso {
                    a.btn.sso href="/login/oidc" { "Sign in with " (name) }
                    @if local { p.divider { span { "or with a local account" } } }
                }
                @if local {
                    form.stack method="post" action="/login" {
                        label for="u" { "Username" }
                        input #u name="username" autocomplete="username" required autofocus[sso.is_none()];
                        label for="p" { "Password" }
                        input #p name="password" type="password" autocomplete="current-password" required;
                        @if sso.is_some() { button.btn-ghost type="submit" { "Sign in" } }
                        @else { button.btn type="submit" { "Sign in" } }
                    }
                }
            }
        },
    )
}

pub fn account_sso(user: &User, provider: &str) -> Page {
    base(
        "Account",
        Some(user),
        html! {
            main.narrow {
                h1 { "Account" }
                section.card {
                    h2 { "Single sign-on" }
                    p { "You sign in through " strong { (provider) } "." }
                    p.muted { "Your password and two-factor authentication are managed there." }
                }
            }
        },
    )
}

pub fn mfa_login(error: Option<&str>) -> Page {
    base(
        "Two-factor authentication",
        None,
        html! {
            main.narrow {
                h1 { "Enter code" }
                p.muted { "Open your authenticator app and enter the six-digit code." }
                @if let Some(e) = error { p.error role="alert" { (e) } }
                form.stack method="post" action="/login/mfa" {
                    label for="code" { "Code" }
                    input #code.otp name="code" inputmode="numeric" autocomplete="one-time-code"
                        pattern="[0-9 ]{6,7}" maxlength="7" required autofocus;
                    button.btn type="submit" { "Verify" }
                }
                p.small { a href="/login" { "Start over" } }
            }
        },
    )
}

pub fn account(
    user: &User,
    mfa_enabled: bool,
    mfa_required: bool,
    setup: Option<(&str, &str)>,
    msg: Option<&str>,
    err: Option<&str>,
) -> Page {
    base(
        "Account",
        Some(user),
        html! {
            main.narrow {
                h1 { "Account" }
                @if let Some(m) = msg { p.ok role="status" { (m) } }
                @if let Some(e) = err { p.error role="alert" { (e) } }
                section.card {
                    h2 { "Two-factor authentication (MFA)" }
                    @if mfa_enabled {
                        p { span.tag.w { "Enabled" } }
                        @if !mfa_required {
                            form.stack method="post" action="/account/mfa/disable" {
                                label for="offcode" { "Enter a code to turn it off" }
                                input #offcode.otp name="code" inputmode="numeric" autocomplete="one-time-code" required;
                                button.btn-ghost type="submit" { "Turn off MFA" }
                            }
                        }
                    } @else if let Some((qr, secret)) = setup {
                        ol.steps {
                            li { "Scan the QR code with your authenticator app." }
                            li { "Enter the code the app shows." }
                        }
                        img.qr src={ "data:image/png;base64," (qr) } alt="QR code for MFA" width="200" height="200";
                        p.small.muted { "Can't scan? Enter the key manually: " code.secret { (secret) } }
                        form.stack method="post" action="/account/mfa/confirm" {
                            label for="code" { "Code from the app" }
                            input #code.otp name="code" inputmode="numeric" autocomplete="one-time-code" required autofocus;
                            button.btn type="submit" { "Enable" }
                        }
                    } @else {
                        @if mfa_required { p.warn { "MFA is required on this server. Enable it to continue." } }
                        @else { p.muted { "Not enabled." } }
                        form method="post" action="/account/mfa" { button.btn type="submit" { "Enable MFA" } }
                    }
                }
                section.card {
                    h2 { "Change password" }
                    form.stack method="post" action="/account/password" {
                        label for="cur" { "Current password" }
                        input #cur name="current" type="password" autocomplete="current-password" required;
                        label for="new" { "New password (at least 8 characters)" }
                        input #new name="new" type="password" autocomplete="new-password" minlength="8" required;
                        button.btn type="submit" { "Change password" }
                    }
                }
            }
        },
    )
}

pub struct Hit {
    pub id: i64,
    pub title: String,
    pub category: String,
    pub updated_by: Option<String>,
    pub updated_at: i64,
}

pub fn search_page(user: &User, q: &str, cat: Option<i64>, cats: &[(i64, String)], hits: &[Hit]) -> Page {
    base(
        "Search",
        Some(user),
        html! {
            main.search {
                form #search hx-get="/search" hx-target="#results" hx-push-url="true"
                    hx-trigger="input changed delay:200ms from:#q, change" action="/" {
                    label.muted for="q" { "Search routines, systems and installation guides" }
                    div.searchbox {
                        (icon_search())
                        input #q type="search" name="q" value=(q) autocomplete="off" autofocus
                            placeholder="Search or type an ID, e.g. KB-0042";
                        kbd { "/" }
                    }
                    div.chips role="radiogroup" aria-label="Category" {
                        label.chip { input type="radio" name="k" value="" checked[cat.is_none()]; span { "All" } }
                        @for (id, name) in cats {
                            label.chip { input type="radio" name="k" value=(id) checked[cat == Some(*id)]; span { (name) } }
                        }
                    }
                }
                div #results { (results(q, hits)) }
            }
        },
    )
}

pub fn results(q: &str, hits: &[Hit]) -> Markup {
    html! {
        p.count {
            @if q.trim().is_empty() { "Recently changed" }
            @else { (hits.len()) @if hits.len() == 1 { " result" } @else { " results" } " for \"" (q) "\"" }
        }
        @if hits.is_empty() && !q.trim().is_empty() { p.muted { "No results." } }
        ul.hits {
            @for h in hits {
                li { a href={ "/a/" (h.id) } {
                    span.row1 { span.code { (article_code(h.id)) } span.title { (h.title) } }
                    span.meta {
                        (h.category) " · changed"
                        @if let Some(by) = &h.updated_by { " by " (by) }
                        " " (rel_time(h.updated_at))
                    }
                } }
            }
        }
    }
}

pub fn article(user: &User, a: &Article, html_body: &str, can_edit: bool, old_version: Option<i64>) -> Page {
    base(
        &a.title,
        Some(user),
        html! {
            main.article {
                div.ameta { span.code { (article_code(a.id)) } " · " (a.category) }
                h1 { (a.title) }
                div.byline {
                    @if let Some(v) = old_version {
                        span.warn { "You are viewing version " (v) "." }
                        a href={ "/a/" (a.id) } { "View latest" }
                        @if can_edit {
                            form method="post" action={ "/a/" (a.id) "/restore/" (v) } {
                                button.link type="submit" { "Restore this version" }
                            }
                        }
                    } @else {
                        span {
                            "Changed"
                            @if let Some(by) = &a.updated_by { " by " (by) }
                            " " (rel_time(a.updated_at)) " · version " (a.version)
                        }
                        a href={ "/a/" (a.id) "/history" } { "History" }
                        @if can_edit { a href={ "/a/" (a.id) "/edit" } { "Edit" } }
                    }
                }
                div.prose { (PreEscaped(html_body)) }
            }
        },
    )
}

pub struct EditData<'a> {
    pub id: Option<i64>,
    pub title: &'a str,
    pub category_id: Option<i64>,
    pub content: &'a str,
    pub version: i64,
    pub error: Option<&'a str>,
    pub files: Vec<(i64, String)>,
}

pub fn edit(user: &User, d: &EditData, cats: &[(i64, String)], preview: &str) -> Page {
    let action = match d.id {
        Some(id) => format!("/a/{id}/save"),
        None => "/new".to_string(),
    };
    let cancel = match d.id {
        Some(id) => format!("/a/{id}"),
        None => "/".to_string(),
    };
    base(
        "Edit",
        Some(user),
        html! {
            form.editor method="post" action=(action) {
                div.edit-bar {
                    span.muted {
                        @if let Some(id) = d.id { span.code { (article_code(id)) } " · saves as version " (d.version + 1) }
                        @else { "New article" }
                    }
                    div.actions {
                        a.btn-ghost href=(cancel) { "Cancel" }
                        button.btn type="submit" { "Save" }
                    }
                }
                @if let Some(e) = d.error { p.error.pad role="alert" { (e) } }
                input type="hidden" name="version" value=(d.version);
                div.edit-meta {
                    div.field.grow {
                        label for="title" { "Title" }
                        input #title.title-input name="title" value=(d.title) required;
                    }
                    div.field {
                        label for="cat" { "Category" }
                        select #cat name="category_id" required {
                            @for (id, name) in cats {
                                option value=(id) selected[d.category_id == Some(*id)] { (name) }
                            }
                        }
                    }
                }
                div.panes {
                    div.pane {
                        div.pane-head { "Markdown" span.muted.small { " · paste or drop images" } }
                        div.hl-wrap {
                            pre.hl #hl aria-hidden="true" {}
                            textarea #md name="content" spellcheck="false" aria-label="Markdown"
                                hx-post="/preview" hx-trigger="input delay:400ms, load"
                                hx-target="#preview" { (d.content) }
                        }
                        div.files {
                            div.pane-head { "Images in this article" }
                            ul #filelist {
                                @for (id, name) in &d.files { (file_row(*id, name)) }
                            }
                        }
                    }
                    div.pane {
                        div.pane-head { "Preview" }
                        div #preview.prose { (PreEscaped(preview)) }
                    }
                }
            }
        },
    )
}

pub fn file_row(id: i64, name: &str) -> Markup {
    let url = format!("/files/{}", file_code(id));
    html! {
        li data-url=(url) data-name=(name) {
            img src=(url) alt="" loading="lazy";
            span.fname { (name) }
            span.code { (file_code(id)) }
            button.link.insert type="button" { "Insert" }
        }
    }
}

pub struct Rev {
    pub version: i64,
    pub title: String,
    pub author: Option<String>,
    pub at: i64,
}

pub fn history(user: &User, a: &Article, revs: &[Rev]) -> Page {
    base(
        "History",
        Some(user),
        html! {
            main.article {
                div.ameta { a href={ "/a/" (a.id) } { span.code { (article_code(a.id)) } } " · History" }
                h1 { (a.title) }
                table.t {
                    thead { tr { th scope="col" { "Version" } th scope="col" { "Title" } th scope="col" { "By" } th scope="col" { "When" } } }
                    tbody {
                        @for r in revs {
                            tr {
                                td { a href={ "/a/" (a.id) "/v/" (r.version) } { "v" (r.version) } }
                                td { (r.title) }
                                td { (r.author.as_deref().unwrap_or("–")) }
                                td { (rel_time(r.at)) }
                            }
                        }
                    }
                }
            }
        },
    )
}

pub fn message(user: &User, title: &str, msg: &str) -> Page {
    base(title, Some(user), html! { main.narrow { h1 { (title) } p { (msg) } p { a href="/" { "Back to start" } } } })
}

fn icon_search() -> Markup {
    html! {
        svg aria-hidden="true" width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" {
            circle cx="11" cy="11" r="7" {}
            path d="M20 20l-3.5-3.5" {}
        }
    }
}

// ---------- Admin ----------

pub fn admin_nav(active: &str) -> Markup {
    html! {
        nav.tabs aria-label="Admin" {
            @for (href, label) in [("/admin/users", "Users"), ("/admin/groups", "Groups"), ("/admin", "Categories")] {
                @if label == active { a href=(href) aria-current="page" { (label) } }
                @else { a href=(href) { (label) } }
            }
        }
    }
}

pub struct CatRow {
    pub id: i64,
    pub name: String,
    pub read: Vec<String>,
    pub write: Vec<String>,
}

pub fn admin_categories(user: &User, rows: &[CatRow]) -> Page {
    base(
        "Admin",
        Some(user),
        html! {
            main.admin {
                (admin_nav("Categories"))
                p.muted { "Groups control who can see and who can edit articles in each category. Anyone who can edit can always read." }
                table.t {
                    thead { tr {
                        th scope="col" style="width:28%" { "Category" }
                        th scope="col" style="width:32%" { "Can read" }
                        th scope="col" style="width:32%" { "Can edit" }
                        th scope="col" style="width:8%" {}
                    } }
                    tbody {
                        @for r in rows {
                            tr {
                                th scope="row" { (r.name) }
                                td { div.tags { @for g in &r.read { span.tag { (g) } } } }
                                td { div.tags { @for g in &r.write { span.tag.w { (g) } } } }
                                td { a href={ "/admin/category/" (r.id) } { "Edit" } }
                            }
                        }
                    }
                }
                form.inline method="post" action="/admin/category" {
                    label for="nc" { "New category" }
                    input #nc name="name" required;
                    button.btn type="submit" { "Create" }
                }
                p.muted.small { "The group " code { "everyone" } " automatically includes every signed-in user." }
            }
        },
    )
}

pub fn admin_category(user: &User, id: i64, name: &str, perms: &[(i64, String, bool, bool)]) -> Page {
    base(
        "Category",
        Some(user),
        html! {
            main.admin {
                (admin_nav("Categories"))
                h1 { (name) }
                form method="post" action={ "/admin/category/" (id) } {
                    table.t {
                        thead { tr { th scope="col" { "Group" } th scope="col" { "Can read" } th scope="col" { "Can edit" } } }
                        tbody {
                            @for (gid, gname, r, w) in perms {
                                tr {
                                    th scope="row" { (gname) }
                                    td { input type="checkbox" name="read" value=(gid) checked[*r] aria-label={ (gname) " can read" }; }
                                    td { input type="checkbox" name="write" value=(gid) checked[*w] aria-label={ (gname) " can edit" }; }
                                }
                            }
                        }
                    }
                    div.actions { a.btn-ghost href="/admin" { "Cancel" } button.btn type="submit" { "Save" } }
                }
            }
        },
    )
}

pub fn admin_groups(user: &User, groups: &[(i64, String, i64, bool)]) -> Page {
    base(
        "Groups",
        Some(user),
        html! {
            main.admin {
                (admin_nav("Groups"))
                table.t {
                    thead { tr { th scope="col" { "Group" } th scope="col" { "Members" } th scope="col" {} } }
                    tbody {
                        @for (id, name, n, sso) in groups {
                            tr {
                                th scope="row" {
                                    (name)
                                    @if *sso { " " span.tag title="Created from the sign-in provider" { "SSO" } }
                                }
                                td { @if name == crate::db::ALL_GROUP { "all signed-in users" } @else { (n) } }
                                td { @if name != crate::db::ALL_GROUP {
                                    form method="post" action={ "/admin/group/" (id) "/delete" } {
                                        button.link.danger type="submit" { "Delete" }
                                    }
                                } }
                            }
                        }
                    }
                }
                form.inline method="post" action="/admin/group" {
                    label for="ng" { "New group" }
                    input #ng name="name" required pattern="[a-z0-9_\\-]+" title="Lowercase letters, digits, - and _";
                    button.btn type="submit" { "Create" }
                }
            }
        },
    )
}

pub struct UserRow {
    pub id: i64,
    pub username: String,
    pub is_admin: bool,
    pub has_mfa: bool,
    pub sso: bool,
    pub groups: Vec<i64>,
}

pub fn admin_users(user: &User, users: &[UserRow], groups: &[(i64, String)], error: Option<&str>) -> Page {
    base(
        "Users",
        Some(user),
        html! {
            main.admin {
                (admin_nav("Users"))
                @if let Some(e) = error { p.error role="alert" { (e) } }
                @for u in users {
                    details.user {
                        summary {
                            span.uname { (u.username) }
                            @if u.is_admin { span.tag.w { "admin" } }
                            @if u.has_mfa { span.tag { "MFA" } }
                            @if u.sso { span.tag { "SSO" } }
                            @for (gid, gname) in groups { @if u.groups.contains(gid) { span.tag { (gname) } } }
                        }
                        form.stack method="post" action={ "/admin/users/" (u.id) } {
                            fieldset {
                                legend { "Groups" }
                                @for (gid, gname) in groups {
                                    @if gname != crate::db::ALL_GROUP {
                                        label.check { input type="checkbox" name="group" value=(gid) checked[u.groups.contains(gid)]; (gname) }
                                    }
                                }
                                label.check { input type="checkbox" name="is_admin" value="1" checked[u.is_admin]; "Admin" }
                            }
                            @if u.sso {
                                p.muted.small { "Signs in with SSO. Group changes here are overwritten at next sign-in if the provider sends groups." }
                            } @else {
                                label for={ "pw" (u.id) } { "New password (leave empty to keep)" }
                                input id={ "pw" (u.id) } name="password" type="password" autocomplete="new-password" minlength="8";
                            }
                            div.actions { button.btn type="submit" { "Save" } }
                        }
                        @if u.has_mfa {
                            form method="post" action={ "/admin/users/" (u.id) "/reset-mfa" } {
                                button.link type="submit" { "Reset MFA (e.g. lost phone)" }
                            }
                        }
                        @if u.id != user.id {
                            form method="post" action={ "/admin/users/" (u.id) "/delete" } {
                                button.link.danger type="submit" { "Delete user" }
                            }
                        }
                    }
                }
                h2 { "New user" }
                form.stack method="post" action="/admin/users" {
                    label for="nu" { "Username" }
                    input #nu name="username" required autocomplete="off";
                    label for="np" { "Password (at least 8 characters)" }
                    input #np name="password" type="password" required minlength="8" autocomplete="new-password";
                    label.check { input type="checkbox" name="is_admin" value="1"; "Admin" }
                    div.actions { button.btn type="submit" { "Create user" } }
                }
            }
        },
    )
}
