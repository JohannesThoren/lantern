// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Johannes Thorén

//! Markdown → säker HTML. Kodblock färgas på servern med syntect.

use once_cell::sync::Lazy;
use pulldown_cmark::{CodeBlockKind, Event, Options, Parser, Tag, TagEnd};
use rand::RngCore;
use regex::Regex;
use syntect::highlighting::{Theme, ThemeSet};
use syntect::html::highlighted_html_for_string;
use syntect::parsing::SyntaxSet;

static SYNTAX: Lazy<SyntaxSet> = Lazy::new(SyntaxSet::load_defaults_newlines);
static THEME: Lazy<Theme> = Lazy::new(|| {
    let mut ts = ThemeSet::load_defaults();
    ts.themes.remove("base16-ocean.dark").unwrap_or_default()
});
// The patterns are constants; `.ok()` keeps the no-unwrap rule, and a None only disables the feature.
static WIKILINK: Lazy<Option<Regex>> = Lazy::new(|| Regex::new(r"\[\[KB-0*(\d+)\]\]").ok());
static FILE_REF: Lazy<Option<Regex>> = Lazy::new(|| Regex::new(r"/files/F-0*(\d+)").ok());

fn escape(s: &str) -> String {
    s.replace('&', "&amp;").replace('<', "&lt;").replace('>', "&gt;").replace('"', "&quot;")
}

fn highlight(code: &str, lang: &str) -> String {
    let lang = lang.split_whitespace().next().unwrap_or("");
    let syntax = match lang {
        "" => None,
        "sh" | "shell" | "zsh" => SYNTAX.find_syntax_by_token("bash"),
        "yml" => SYNTAX.find_syntax_by_token("yaml"),
        l => SYNTAX.find_syntax_by_token(l),
    }
    .unwrap_or_else(|| SYNTAX.find_syntax_plain_text());
    let body = highlighted_html_for_string(code, &SYNTAX, syntax, &THEME)
        .unwrap_or_else(|_| format!("<pre>{}</pre>", escape(code)));
    let label = if lang.is_empty() { "text".to_string() } else { escape(lang) };
    format!(
        r#"<div class="codeblock"><div class="code-bar"><span>{label}</span><button type="button" class="copy">Copy</button></div>{body}</div>"#
    )
}

pub fn render(src: &str) -> String {
    // [[KB-0031]] → länk till artikeln.
    let src = match WIKILINK.as_ref() {
        Some(re) => re
            .replace_all(src, |c: &regex::Captures| {
                let id: i64 = c[1].parse().unwrap_or(0);
                format!("[KB-{id:04}](/a/{id})")
            })
            .into_owned(),
        None => src.to_string(),
    };

    let mut nonce = [0u8; 8];
    rand::thread_rng().fill_bytes(&mut nonce);
    let nonce: String = nonce.iter().map(|b| format!("{b:02x}")).collect();

    let mut blocks: Vec<String> = Vec::new();
    let mut events = Vec::new();
    let mut in_code: Option<(String, String)> = None;
    let opts = Options::ENABLE_TABLES | Options::ENABLE_STRIKETHROUGH | Options::ENABLE_TASKLISTS;
    for ev in Parser::new_ext(&src, opts) {
        match ev {
            Event::Start(Tag::CodeBlock(kind)) => {
                let lang = match kind {
                    CodeBlockKind::Fenced(l) => l.to_string(),
                    CodeBlockKind::Indented => String::new(),
                };
                in_code = Some((lang, String::new()));
            }
            Event::Text(t) if in_code.is_some() => {
                if let Some((_, code)) = in_code.as_mut() {
                    code.push_str(&t);
                }
            }
            Event::End(TagEnd::CodeBlock) => {
                if let Some((lang, code)) = in_code.take() {
                    blocks.push(highlight(&code, &lang));
                    events.push(Event::Html(format!("<p>KBCODE{nonce}N{}X</p>\n", blocks.len() - 1).into()));
                }
            }
            e => events.push(e),
        }
    }
    let mut raw = String::new();
    pulldown_cmark::html::push_html(&mut raw, events.into_iter());
    let mut clean = ammonia::Builder::default()
        .link_rel(Some("noopener noreferrer"))
        .clean(&raw)
        .to_string();
    for (i, b) in blocks.iter().enumerate() {
        clean = clean.replace(&format!("<p>KBCODE{nonce}N{i}X</p>"), b);
    }
    clean
}

/// Id:n för bilder (F-0012) som artikeln refererar till.
pub fn referenced_files(src: &str) -> Vec<i64> {
    match FILE_REF.as_ref() {
        Some(re) => re.captures_iter(src).filter_map(|c| c[1].parse().ok()).collect(),
        None => vec![],
    }
}
