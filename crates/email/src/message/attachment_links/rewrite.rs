/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only
 */

//! Takes attachments out of a raw message and lists links to them at the start
//! of its text and HTML bodies. Everything else is kept byte for byte.

use encodify::{base64, qp};
use mail_parser::{HeaderName, Message, MessagePart, PartKind};
use std::{borrow::Cow, fmt::Write, ops::Range};

const TEXT_PLAIN: &str = "text/plain";
const TEXT_HTML: &str = "text/html";

pub struct Link {
    pub part_id: u32,
    pub name: String,
    pub size: usize,
    pub url: String,
}

pub struct Labels<'x> {
    pub title: &'x str,
    pub decimal_comma: bool,
}

struct Edit {
    range: Range<usize>,
    content: Vec<u8>,
}

/// The attachments whose decoded size is over `threshold`. Empty for messages
/// that must not be changed: signed, encrypted, reports and resent ones.
pub fn large_attachments<'x>(message: &'x Message<'_>, threshold: usize) -> Vec<MessagePart<'x>> {
    if threshold == 0 || message.raw().len() <= threshold {
        return Vec::new();
    }
    let headers = message.headers();
    if headers.contains(HeaderName::ResentFrom) || message.parts().any(|part| is_protected(&part)) {
        return Vec::new();
    }
    let html = message
        .html_body()
        .filter(|part| matches!(part.kind(), PartKind::Html))
        .filter_map(|part| part.text())
        .collect::<Vec<_>>();
    message
        .attachments()
        .filter(|part| {
            // Cheap check first, encoded content is never shorter than decoded.
            part.raw_body().len() > threshold
                && !part.is_multipart()
                && !part.is_content_type("text", "calendar")
                && !part.is_content_type("application", "ms-tnef")
                && !is_embedded(part, &html)
                && part.decoded_len() > threshold
        })
        .collect()
}

fn is_protected(part: &MessagePart<'_>) -> bool {
    [
        ("multipart", "signed"),
        ("multipart", "encrypted"),
        ("multipart", "report"),
        ("application", "pkcs7-mime"),
        ("application", "x-pkcs7-mime"),
        ("application", "pgp-encrypted"),
    ]
    .iter()
    .any(|(type_, subtype)| part.is_content_type(type_, subtype))
}

fn is_embedded(part: &MessagePart<'_>, html: &[Cow<'_, str>]) -> bool {
    if part
        .content_id()
        .is_some_and(|id| html.iter().any(|html| html.contains(&format!("cid:{id}"))))
    {
        return true;
    }
    part.parent()
        .is_some_and(|parent| parent.is_content_type("multipart", "related"))
        && !part
            .content_disposition()
            .is_some_and(|disposition| disposition.is_attachment())
}

/// `None` when the structure of the message does not allow a safe change.
pub fn rewrite(message: &Message<'_>, links: &[Link], labels: &Labels<'_>) -> Option<Vec<u8>> {
    let raw = message.raw();
    let root = message.root_part();
    let text = labels.text(links);
    let mut edits = Vec::with_capacity(links.len() + 2);

    if !root.is_multipart() {
        let content = body_part(raw, &root, TEXT_PLAIN, &text, true);
        return apply(
            raw,
            vec![Edit {
                range: span(&root),
                content,
            }],
        );
    }

    let is_linked = |part: &MessagePart<'_>| links.iter().any(|link| link.part_id == part.id());
    for link in links {
        let part = message.part(link.part_id)?;
        if part.has_problems() {
            return None;
        }
        edits.push(Edit {
            range: delimited_span(raw, &part)?,
            content: Vec::new(),
        });
    }

    let plain = message.text_body().find(|part| {
        matches!(part.kind(), PartKind::Text)
            && !is_linked(part)
            && (part.content_type().is_none() || part.is_content_type("text", "plain"))
    });
    let html = message
        .html_body()
        .find(|part| matches!(part.kind(), PartKind::Html) && !is_linked(part));
    if let Some(part) = &plain {
        let body = part.text()?;
        edits.push(Edit {
            range: span(part),
            content: body_part(raw, part, TEXT_PLAIN, &format!("{text}\r\n{body}"), false),
        });
    }
    if let Some(part) = &html {
        let body = part.html_utf8()?;
        let at = html_insert_position(&body);
        let (head, tail) = body.split_at_checked(at)?;
        let body = format!("{head}{}{tail}", labels.html(links));
        edits.push(Edit {
            range: span(part),
            content: body_part(raw, part, TEXT_HTML, &body, false),
        });
    }
    if plain.is_none() && html.is_none() {
        let first = root.children().next()?;
        let start = delimited_span(raw, &first)?.start;
        let mut content = Vec::with_capacity(text.len() * 2);
        content.extend_from_slice(b"--");
        content.extend_from_slice(root.boundary()?.as_bytes());
        content.extend_from_slice(b"\r\n");
        write_body(&mut content, TEXT_PLAIN, "", &text);
        content.extend_from_slice(b"\r\n");
        edits.push(Edit {
            range: start..start,
            content,
        });
    } else if message.parts().any(|part| {
        // A multipart that loses all its parts would be malformed.
        part.is_multipart() && part.children().len() > 0 && part.children().all(|c| is_linked(&c))
    }) {
        return None;
    }
    apply(raw, edits)
}

fn apply(raw: &[u8], mut edits: Vec<Edit>) -> Option<Vec<u8>> {
    edits.sort_by_key(|edit| (edit.range.start, edit.range.end));
    let mut out = Vec::with_capacity(
        raw.len()
            .saturating_sub(edits.iter().map(|edit| edit.range.len()).sum())
            + edits.iter().map(|edit| edit.content.len()).sum::<usize>(),
    );
    let mut position = 0;
    for edit in edits {
        out.extend_from_slice(raw.get(position..edit.range.start)?);
        out.extend_from_slice(&edit.content);
        position = edit.range.end;
    }
    out.extend_from_slice(raw.get(position..)?);
    Some(out)
}

fn span(part: &MessagePart<'_>) -> Range<usize> {
    part.offset_header() as usize..part.offset_end() as usize
}

/// The part with the delimiter line before it, up to the next delimiter line.
fn delimited_span(raw: &[u8], part: &MessagePart<'_>) -> Option<Range<usize>> {
    let span = span(part);
    let line_end = raw.get(..span.start)?.strip_suffix(b"\n")?;
    let start = line_end
        .iter()
        .rposition(|byte| *byte == b'\n')
        .map_or(0, |position| position + 1);
    let rest = raw.get(span.end..)?;
    let line_break = if rest.starts_with(b"\r\n") {
        2
    } else {
        usize::from(rest.starts_with(b"\n"))
    };
    let end = span.end + line_break;
    let is_delimiter = |at: usize| {
        raw.get(at..)
            .and_then(|line| line.strip_prefix(b"--"))
            .zip(part.delimiter())
            .is_some_and(|(line, boundary)| line.starts_with(boundary.as_bytes()))
    };
    (is_delimiter(start) && is_delimiter(end)).then_some(start..end)
}

/// The part with new content, keeping its header fields other than those that
/// describe the content. A replaced attachment loses all `Content-*` fields.
fn body_part(
    raw: &[u8],
    part: &MessagePart<'_>,
    media_type: &str,
    body: &str,
    replaced: bool,
) -> Vec<u8> {
    let mut out = Vec::with_capacity(body.len() * 2);
    for header in part.headers().iter() {
        let name = header.raw_name();
        let is_stale = if replaced {
            name.get(..8)
                .is_some_and(|prefix| prefix.eq_ignore_ascii_case("content-"))
        } else {
            [
                "Content-Type",
                "Content-Transfer-Encoding",
                "Content-MD5",
                "Content-Length",
            ]
            .iter()
            .any(|stale| name.eq_ignore_ascii_case(stale))
        };
        if !is_stale
            && let Some(field) =
                raw.get(header.offset_field() as usize..header.offset_end() as usize)
        {
            out.extend_from_slice(field);
            if !field.ends_with(b"\n") {
                out.extend_from_slice(b"\r\n");
            }
        }
    }
    let mut parameters = String::new();
    if !replaced && let Some(content_type) = part.content_type() {
        for name in ["format", "delsp"] {
            if let Some(value) = content_type
                .attribute(name)
                .filter(|value| value.bytes().all(|byte| byte.is_ascii_alphanumeric()))
            {
                let _ = write!(parameters, "; {name}={value}");
            }
        }
    }
    write_body(&mut out, media_type, &parameters, body);
    out
}

fn write_body(out: &mut Vec<u8>, media_type: &str, parameters: &str, body: &str) {
    let non_ascii = body.bytes().filter(|byte| !byte.is_ascii()).count();
    let as_base64 = non_ascii * 4 > body.len();
    out.extend_from_slice(b"Content-Type: ");
    out.extend_from_slice(media_type.as_bytes());
    out.extend_from_slice(b"; charset=utf-8");
    out.extend_from_slice(parameters.as_bytes());
    out.extend_from_slice(b"\r\nContent-Transfer-Encoding: ");
    if as_base64 {
        out.extend_from_slice(b"base64\r\n\r\n");
        base64::MIME.encode_append(body.as_bytes(), out);
        if out.ends_with(b"\r\n") {
            out.truncate(out.len() - 2);
        }
    } else {
        out.extend_from_slice(b"quoted-printable\r\n\r\n");
        qp::BODY.encode_append(body.as_bytes(), out);
    }
}

/// After the opening body tag, or where the body would start without one.
fn html_insert_position(html: &str) -> usize {
    after_tag(html, "body")
        .or_else(|| after_tag(html, "/head"))
        .or_else(|| after_tag(html, "html"))
        .or_else(|| after_tag(html, "!doctype"))
        .unwrap_or_default()
}

fn after_tag(html: &str, name: &str) -> Option<usize> {
    let bytes = html.as_bytes();
    let mut position = 0;
    while let Some(open) = memchr::memchr(b'<', bytes.get(position..)?) {
        let start = position + open + 1;
        let rest = bytes.get(start..)?;
        if rest.starts_with(b"!--") {
            position = start + memchr::memmem::find(rest, b"-->")? + 3;
            continue;
        }
        let is_tag = rest
            .get(..name.len())
            .is_some_and(|tag| tag.eq_ignore_ascii_case(name.as_bytes()))
            && rest
                .get(name.len())
                .is_some_and(|next| *next == b'>' || next.is_ascii_whitespace());
        if !is_tag {
            position = start;
            continue;
        }
        let mut quote = None;
        for (offset, byte) in rest.iter().enumerate() {
            match (quote, byte) {
                (None, b'>') => return Some(start + offset + 1),
                (None, b'"' | b'\'') => quote = Some(*byte),
                (Some(open), byte) if open == *byte => quote = None,
                _ => {}
            }
        }
        return None;
    }
    None
}

impl Labels<'_> {
    fn text(&self, links: &[Link]) -> String {
        let mut out = format!("{}:\r\n", self.title);
        for link in links {
            let _ = write!(
                out,
                "\r\n* {} ({})\r\n{}\r\n",
                link.name,
                self.size(link.size),
                link.url
            );
        }
        out.push_str("\r\n----------------------------------------\r\n");
        out
    }

    fn html(&self, links: &[Link]) -> String {
        let mut out = String::from(concat!(
            "<div style=\"margin:0 0 16px 0;padding:10px 14px;border:1px solid #c8c8c8;",
            "border-radius:6px;font-family:Arial,Helvetica,sans-serif;font-size:14px;",
            "line-height:1.5\"><b>"
        ));
        escape_html(self.title, &mut out);
        out.push_str("</b>");
        for link in links {
            out.push_str("<br><a href=\"");
            escape_html(&link.url, &mut out);
            out.push_str("\">");
            escape_html(&link.name, &mut out);
            let _ = write!(out, "</a> ({})", self.size(link.size));
        }
        out.push_str("</div>");
        out
    }

    fn size(&self, bytes: usize) -> String {
        let tenths = (bytes as u64 * 10).div_ceil(1024 * 1024);
        let separator = if self.decimal_comma { ',' } else { '.' };
        format!("{}{separator}{} MB", tenths / 10, tenths % 10)
    }
}

fn escape_html(text: &str, out: &mut String) {
    for ch in text.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            ch => out.push(ch),
        }
    }
}

#[cfg(test)]
mod attachment_link_tests {
    use super::*;
    use mail_parser::MessageParser;

    const LIMIT: usize = 100;
    const LABELS: Labels<'static> = Labels {
        title: "Anhänge",
        decimal_comma: true,
    };

    fn relink(raw: &str) -> Option<String> {
        let message = MessageParser::new().parse(raw.as_bytes()).unwrap();
        let links = large_attachments(&message, LIMIT)
            .iter()
            .map(|part| Link {
                part_id: part.id(),
                name: part.attachment_name().unwrap_or("x").to_string(),
                size: 12_900_000,
                url: format!("https://m.example/attachment/T{}/f?a&b", part.id()),
            })
            .collect::<Vec<_>>();
        if links.is_empty() {
            return None;
        }
        rewrite(&message, &links, &LABELS).map(|raw| String::from_utf8(raw).unwrap())
    }

    fn big() -> String {
        "QUJD".repeat(50)
    }

    fn file(name: &str) -> String {
        format!(
            "Content-Type: application/pdf; name=\"{name}\"\r\nContent-Disposition: attachment; filename=\"{name}\"\r\nContent-Transfer-Encoding: base64\r\n\r\n{}\r\n",
            big()
        )
    }

    #[test]
    fn mixed_alternative() {
        let small = "Content-Type: text/csv\r\nContent-Disposition: attachment; filename=s.csv\r\n\r\na;b\r\n";
        let raw = format!(
            "From: a@x\r\nSubject: s\r\nContent-Type: multipart/mixed; boundary=o\r\n\r\n--o\r\nContent-Type: multipart/alternative; boundary=i\r\n\r\n--i\r\nContent-Type: text/plain; charset=iso-8859-1; format=flowed\r\nContent-Transfer-Encoding: quoted-printable\r\n\r\nGr=FC=DFe\r\n--i\r\nContent-Type: text/html\r\n\r\n<html><!-- <body> --><body class=\"a>b\"><p>Hallo</p></body></html>\r\n--i--\r\n--o\r\n{}--o\r\n{small}--o\r\n{}--o--\r\n",
            file("a & b.pdf"),
            file("c.pdf")
        );
        let out = relink(&raw).unwrap();
        assert!(out.starts_with("From: a@x\r\nSubject: s\r\n"));
        assert!(out.contains(small) && !out.contains("QUJD"));
        let message = MessageParser::new().parse(out.as_bytes()).unwrap();
        assert_eq!(message.attachments().count(), 1);
        assert!(message.parts().all(|part| !part.has_problems()));
        let text = message.text_body().next().unwrap();
        assert_eq!(
            text.content_type().unwrap().attribute("format"),
            Some("flowed")
        );
        let text = text.text().unwrap();
        assert!(text.starts_with("Anhänge:\r\n\r\n* a & b.pdf (12,4 MB)\r\nhttps://m.example/"));
        assert!(text.ends_with("Grüße"), "{text}");
        let html = message.html_body().next().unwrap().text().unwrap();
        assert!(html.contains("<body class=\"a>b\"><div style="));
        assert!(html.contains("a &amp; b.pdf</a>") && html.contains("f?a&amp;b"));
        assert!(html.ends_with("</div><p>Hallo</p></body></html>"));
    }

    #[test]
    fn without_text() {
        let out = relink(&format!(
            "From: a@x\r\nContent-Type: multipart/mixed; boundary=o\r\n\r\n--o\r\n{}--o--\r\n",
            file("a.pdf")
        ))
        .unwrap();
        let message = MessageParser::new().parse(out.as_bytes()).unwrap();
        assert!(message.parts().all(|part| !part.has_problems()));
        assert_eq!(message.parts().len(), 2);
        assert!(
            message
                .text_body()
                .next()
                .unwrap()
                .text()
                .unwrap()
                .contains("a.pdf")
        );
    }

    #[test]
    fn single_part() {
        let out = relink(&format!(
            "From: a@x\r\nMIME-Version: 1.0\r\n{}",
            file("a.pdf")
        ))
        .unwrap();
        let message = MessageParser::new().parse(out.as_bytes()).unwrap();
        assert!(message.headers().contains(HeaderName::MimeVersion));
        assert_eq!(message.attachments().count(), 0);
        assert!(message.root_part().text().unwrap().contains("a.pdf"));
    }

    #[test]
    fn untouched() {
        let mixed = |type_: &str, parts: &str| {
            format!(
                "From: a@x\r\nContent-Type: multipart/{type_}; boundary=o\r\n\r\n--o\r\nContent-Type: text/html\r\n\r\n<img src=\"cid:i1\">\r\n--o\r\n{parts}--o--\r\n"
            )
        };
        assert_eq!(relink(&mixed("signed", &file("a.pdf"))), None);
        assert_eq!(
            relink(&mixed(
                "mixed",
                &file("a.pdf").replacen("application/pdf", "application/pkcs7-mime", 1)
            )),
            None
        );
        assert_eq!(
            relink(&mixed(
                "mixed",
                &format!("Content-ID: <i1>\r\n{}", file("i.png"))
            )),
            None
        );
        assert_eq!(
            relink(&mixed(
                "related",
                &file("i.png").replace("attachment;", "inline;")
            )),
            None
        );
        assert_eq!(
            relink(&format!("From: a@x\r\n\r\n{}", "text ".repeat(100))),
            None
        );
        assert_eq!(
            relink(&format!(
                "Resent-From: b@x\r\n{}",
                mixed("mixed", &file("a.pdf"))
            )),
            None
        );
        // Truncated: the last part has no delimiter after it.
        let cut = mixed("mixed", &file("a.pdf"));
        assert_eq!(relink(cut.trim_end_matches("--o--\r\n")), None);
        assert!(relink(&cut).is_some());
    }

    #[test]
    fn insert_positions() {
        for (html, expected) in [
            ("<p>x</p>", ""),
            ("<!DOCTYPE html><p>", "<!DOCTYPE html>"),
            ("<html><head></head><p>", "<html><head></head>"),
            ("<HTML><BODY\n bgcolor=x><p>", "<HTML><BODY\n bgcolor=x>"),
        ] {
            assert_eq!(&html[..html_insert_position(html)], expected);
        }
    }
}
