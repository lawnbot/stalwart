/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only
 */

use common::Server;
use email::message::attachment_links::open_link;
use http_proto::{HttpRequest, HttpResponse, range::ByteRange};
use hyper::{Method, StatusCode, header};
use percent_encoding::{AsciiSet, NON_ALPHANUMERIC, utf8_percent_encode};
use trc::AddContext;

const NOT_FOUND: &str =
    "Diese Datei ist nicht mehr verfügbar.\nThis file is no longer available.\n";
const EXTENDED_VALUE_CHARS: &AsciiSet = &NON_ALPHANUMERIC
    .remove(b'-')
    .remove(b'.')
    .remove(b'_')
    .remove(b'~');

/// Serves the file behind a link that replaced a large attachment.
pub(crate) async fn download_attachment(
    server: &Server,
    request: &HttpRequest,
    token: &str,
) -> trc::Result<HttpResponse> {
    let Some(file) = open_link(server, token).await? else {
        return Ok(not_found());
    };
    let total = u64::from(file.size);
    let response = HttpResponse::new(StatusCode::OK)
        // Always saved, never rendered: the file comes from a third party.
        .with_content_type(file.media_type)
        .with_content_disposition(content_disposition(&file.name))
        .with_sandbox_policy()
        .with_header(header::REFERRER_POLICY, "no-referrer")
        .with_header("X-Robots-Tag", "noindex, nofollow")
        .with_cache_control("private, no-cache")
        .with_accept_ranges();
    if request.method() == Method::HEAD {
        return Ok(response.with_content_length(file.size as usize));
    }

    let range = request
        .headers()
        .get(header::RANGE)
        .and_then(|value| value.to_str().ok())
        .and_then(ByteRange::parse);
    let range = match range {
        Some(range) => match range.resolve(total) {
            Some(range) => Some(range),
            None => {
                return Ok(HttpResponse::new(StatusCode::RANGE_NOT_SATISFIABLE)
                    .with_content_range(format!("bytes */{total}")));
            }
        },
        None => None,
    };
    let Some(contents) = server
        .fetch_blob(
            &file.blob_hash,
            range.as_ref().map_or(0..usize::MAX, |range| {
                range.start as usize..range.end as usize
            }),
            Some(total),
        )
        .await
        .caused_by(trc::location!())?
    else {
        return Ok(not_found());
    };
    Ok(match range {
        Some(range) => response
            .with_status_code(StatusCode::PARTIAL_CONTENT)
            .with_content_range(format!("bytes {}-{}/{total}", range.start, range.end - 1)),
        None => response,
    }
    .with_binary_body(contents))
}

fn not_found() -> HttpResponse {
    HttpResponse::new(StatusCode::NOT_FOUND)
        .with_content_type("text/plain; charset=utf-8")
        .with_no_store()
        .with_text_body(NOT_FOUND)
}

fn content_disposition(name: &str) -> String {
    let ascii = name
        .chars()
        .map(|ch| match ch {
            '"' | '\\' => '_',
            ch if ch.is_ascii() && !ch.is_ascii_control() => ch,
            _ => '_',
        })
        .collect::<String>();
    format!(
        "attachment; filename=\"{ascii}\"; filename*=UTF-8''{}",
        utf8_percent_encode(name, EXTENDED_VALUE_CHARS)
    )
}

#[cfg(test)]
mod attachment_link_tests {
    use super::*;

    #[test]
    fn disposition() {
        assert_eq!(
            content_disposition("Größe 1.pdf"),
            "attachment; filename=\"Gr__e 1.pdf\"; filename*=UTF-8''Gr%C3%B6%C3%9Fe%201.pdf"
        );
    }
}
