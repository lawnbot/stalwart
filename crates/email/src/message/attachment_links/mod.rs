/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only
 */

//! Replaces large attachments of outgoing messages by download links.
//!
//! The attachments are stored as files of the sender. The links depend only on
//! the stored file, so that rewriting the sender's own copy of a message later
//! gives the links that the recipients got. See `resources/attachment-links.md`.

mod record;
mod rewrite;

pub use record::purge_expired_attachments;

use super::{
    ingest::{EmailIngest, IngestEmail, IngestSource, IngestedEmail},
    messagedata::KEYWORD_BITS,
    metadata::MetadataRow,
};
use crate::cache::{MessageCacheFetch, email::MessageCacheAccess};
use common::{
    Server,
    auth::BuildAccessToken,
    storage::{
        dav::{FORBIDDEN_FILE_NAME_CHARS, canonical_path_segment},
        index::ObjectIndexBuilder,
    },
};
use encodify::base64::URL_SAFE_NO_PAD;
use groupware::{
    cache::GroupwareCache,
    file::{FileNode, FileNodeContent, FileProperties},
};
use mail_parser::{Message, MessageParser};
use percent_encoding::{AsciiSet, NON_ALPHANUMERIC, utf8_percent_encode};
use record::{LinkRecord, NONCE_LEN, is_in_trash};
use registry::{schema::enums::StorageQuota, types::EnumImpl};
use rewrite::{Labels, Link, large_attachments, rewrite};
use std::sync::OnceLock;
use store::{
    ValueKey,
    write::{Archive, ArchiveBytes, BatchBuilder, now},
};
use trc::AddContext;
use types::{
    blob_hash::BlobHash,
    collection::{Collection, SyncCollection},
    field::EmailField,
    keyword::Keyword,
};

pub const LINK_PATH: &str = "attachment";

const SIZE_ENV: &str = "STALWART_ATTACHMENT_LINKS_SIZE";
const TITLE_ENV: &str = "STALWART_ATTACHMENT_LINKS_TITLE";
const DEFAULT_SIZE: usize = 8 * 1024 * 1024;
const KEY_CONTEXT: &str = "stalwart attachment download link v2";
const MAC_LEN: usize = 32;
const TOKEN_LEN: usize = 2 * size_of::<u32>() + NONCE_LEN + MAC_LEN;
const MAX_NAME_LEN: usize = 180;
const MAX_ATTEMPTS: usize = 3;
const BLOB_HOLD_SECS: u64 = 60;
const SENT_COPY_MAX_AGE_SECS: i64 = 86_400;
const DEFAULT_NAME: &str = "attachment";
const DEFAULT_MEDIA_TYPE: &str = "application/octet-stream";

const URL_SAFE_CHARS: &AsciiSet = &NON_ALPHANUMERIC
    .remove(b'-')
    .remove(b'.')
    .remove(b'_')
    .remove(b'~');

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Storage {
    Create,
    /// Only use files that are already there, from sending the message.
    Existing,
}

pub struct LinkedFile {
    pub name: String,
    pub media_type: String,
    pub blob_hash: BlobHash,
    pub size: u32,
}

/// The message to send instead of `raw`, or `None` to send it as it is. Never
/// fails: a message whose attachments cannot be stored is sent unchanged.
pub async fn link_attachments(
    server: &Server,
    account_id: u32,
    raw: &[u8],
    session_id: u64,
) -> Option<Vec<u8>> {
    if raw.len() <= threshold() {
        return None;
    }
    let message = MessageParser::new().parse(raw)?;
    match process(server, account_id, &message, Storage::Create).await {
        Ok(linked) => linked,
        Err(err) => {
            trc::error!(
                err.span_id(session_id)
                    .account_id(account_id)
                    .details("Large attachments not stored, sending them in the message.")
            );
            None
        }
    }
}

/// The copy of a sent message that a client files itself, with the links its
/// recipients got. `None` if the message was not sent with links.
pub async fn link_sent_copy(server: &Server, account_id: u32, raw: &[u8]) -> Option<Vec<u8>> {
    if raw.len() <= threshold() {
        return None;
    }
    let message = MessageParser::new().parse(raw)?;
    // Old messages, such as those of a mailbox migration, are left alone.
    let age = (now() as i64).saturating_sub(message.headers().date()?.to_timestamp());
    if age > SENT_COPY_MAX_AGE_SECS {
        return None;
    }
    process(server, account_id, &message, Storage::Existing)
        .await
        .unwrap_or_else(|err| {
            trc::error!(err.account_id(account_id).caused_by(trc::location!()));
            None
        })
}

/// Files a stored message that was just sent again with its links, in the same
/// mailboxes and with the same keywords. The caller removes the old message.
pub async fn link_stored_message(
    server: &Server,
    account_id: u32,
    document_id: u32,
) -> trc::Result<Option<IngestedEmail>> {
    let cache = server
        .get_cached_messages(account_id)
        .await
        .caused_by(trc::location!())?;
    let Some(data) = cache
        .message_data(document_id)
        .filter(|data| data.size as usize > threshold())
    else {
        return Ok(None);
    };
    let Some(row) = server
        .store()
        .get_value::<MetadataRow>(ValueKey::immutable(
            account_id,
            Collection::Email,
            document_id,
            EmailField::Metadata,
        ))
        .await
        .caused_by(trc::location!())?
    else {
        return Ok(None);
    };
    let metadata = row.unarchive().caused_by(trc::location!())?;
    let Some(raw) = server
        .fetch_blob(
            &metadata.blob_hash(),
            0..usize::MAX,
            Some(metadata.size() as u64),
        )
        .await
        .caused_by(trc::location!())?
    else {
        return Ok(None);
    };
    let Some(message) = MessageParser::new().parse(&raw[..]) else {
        return Ok(None);
    };
    let Some(linked) = process(server, account_id, &message, Storage::Existing).await? else {
        return Ok(None);
    };
    let access_token = server.access_token(account_id).await?.build();
    let keywords = (0..u32::BITS)
        .filter(|bit| data.keywords & KEYWORD_BITS & (1 << bit) != 0)
        .filter_map(|bit| Keyword::try_from_id(bit as usize).ok())
        .chain(data.keywords_extra.iter().cloned().map(Keyword::Other))
        .collect();
    server
        .email_ingest(IngestEmail {
            raw_message: &linked,
            blob_hash: None,
            message: MessageParser::new().parse(&linked).as_ref(),
            access_token: &access_token,
            mailbox_ids: data
                .mailboxes
                .iter()
                .map(|mailbox| mailbox.mailbox_id)
                .collect(),
            keywords,
            received_at: Some(data.received_at),
            source: IngestSource::Jmap {
                train_classifier: false,
            },
            metadata: None,
            session_id: 0,
        })
        .await
        .map(Some)
}

/// The file behind the token of a link. `None` does not tell why: the link may
/// be forged, or the file expired, deleted or changed.
pub async fn open_link(server: &Server, token: &str) -> trc::Result<Option<LinkedFile>> {
    // Only links that this server issued get as far as the store.
    let Some(token) = LinkToken::parse(token, &server.core.oauth.oauth_key) else {
        return Ok(None);
    };
    let (account_id, document_id) = (token.account_id, token.document_id);
    if server.try_account(account_id).await?.is_none() {
        return Ok(None);
    }
    let Some(record) = LinkRecord::get(server, account_id, document_id)
        .await?
        .filter(|record| record.nonce == token.nonce && !record.is_expired(now()))
    else {
        return Ok(None);
    };
    let Some(node) = file_node(server, account_id, document_id).await? else {
        return Ok(None);
    };
    if is_in_trash(server, account_id, &node).await? {
        return Ok(None);
    }
    let FileNodeContent::File(file) = node.content else {
        return Ok(None);
    };
    if file.blob_hash != record.hash {
        return Ok(None);
    }
    Ok(Some(LinkedFile {
        // Not the current name, which the sender may have changed since.
        name: record.name,
        media_type: file
            .media_type
            .unwrap_or_else(|| DEFAULT_MEDIA_TYPE.to_string()),
        blob_hash: file.blob_hash,
        size: file.size,
    }))
}

async fn process(
    server: &Server,
    account_id: u32,
    message: &Message<'_>,
    storage: Storage,
) -> trc::Result<Option<Vec<u8>>> {
    let parts = large_attachments(message, threshold());
    if parts.is_empty() || server.core.network.http.url_https.is_empty() {
        return Ok(None);
    }
    let account = server
        .account_info(account_id)
        .await
        .caused_by(trc::location!())?;
    let is_german = account.locale().as_str().starts_with("de");
    let title = title().unwrap_or(if is_german { "Anhänge" } else { "Attachments" });
    let folder = file_name(title);

    let mut links = Vec::with_capacity(parts.len());
    for part in parts {
        let name = file_name(part.attachment_name().unwrap_or_default());
        let media_type = part.content_type().map_or_else(
            || DEFAULT_MEDIA_TYPE.to_string(),
            |ctype| {
                format!(
                    "{}/{}",
                    ctype.ctype(),
                    ctype.subtype().unwrap_or("octet-stream")
                )
                .to_ascii_lowercase()
            },
        );
        let data = part.decoded();
        let hash = BlobHash::generate(data.as_ref());
        let Some((document_id, record)) = store_file(
            server, account_id, &folder, &name, media_type, &data, &hash, storage,
        )
        .await?
        else {
            return Ok(None);
        };
        links.push(Link {
            part_id: part.id(),
            size: data.len(),
            url: link_url(
                &server.core.network.http.url_https,
                &LinkToken {
                    account_id,
                    document_id,
                    nonce: record.nonce,
                }
                .encode(&server.core.oauth.oauth_key),
                &name,
            ),
            name,
        });
    }
    Ok(rewrite(
        message,
        &links,
        &Labels {
            title,
            decimal_comma: is_german,
        },
    ))
}

#[allow(clippy::too_many_arguments)]
async fn store_file(
    server: &Server,
    account_id: u32,
    folder: &str,
    name: &str,
    media_type: String,
    data: &[u8],
    hash: &BlobHash,
    storage: Storage,
) -> trc::Result<Option<(u32, LinkRecord)>> {
    // Files with the same name and other content get part of the hash as suffix.
    let names = [name.to_string(), name_with_hash(name, hash)];
    let folder_path = canonical_path_segment(folder);
    let mut attempt = 0;
    'attempt: loop {
        attempt += 1;
        let resources = server
            .fetch_groupware_resources(account_id, account_id, SyncCollection::FileNode)
            .await
            .caused_by(trc::location!())?;
        let folder_id = match resources.by_path(&folder_path) {
            Some(existing) if existing.is_container() => Some(existing.document_id()),
            Some(_) => {
                return Err(trc::StoreEvent::UnexpectedError
                    .into_err()
                    .details("The folder for attachments exists as a file."));
            }
            None => None,
        };
        let mut free_name = None;
        for name in &names {
            let existing = folder_id.and_then(|_| {
                resources.by_path(&format!("{folder_path}/{}", canonical_path_segment(name)))
            });
            match existing {
                Some(existing) => {
                    let document_id = existing.document_id();
                    // Files without a record were stored by the user.
                    if let Some(record) = LinkRecord::get(server, account_id, document_id)
                        .await?
                        .filter(|record| record.hash == *hash)
                        && file_node(server, account_id, document_id)
                            .await?
                            .is_some_and(|node| {
                                node.file().is_some_and(|file| file.blob_hash == *hash)
                            })
                    {
                        if storage == Storage::Existing {
                            return Ok(Some((document_id, record)));
                        }
                        match record.renew(server, account_id, document_id).await {
                            Ok(record) => return Ok(Some((document_id, record))),
                            Err(err) if err.is_assertion_failure() && attempt < MAX_ATTEMPTS => {
                                continue 'attempt;
                            }
                            Err(err) => return Err(err.caused_by(trc::location!())),
                        }
                    }
                }
                None if free_name.is_none() => free_name = Some(name),
                None => {}
            }
        }
        if storage == Storage::Existing {
            return Ok(None);
        }
        let Some(name) = free_name else {
            return Err(trc::StoreEvent::UnexpectedError
                .into_err()
                .details("No free name for the attachment."));
        };
        let record = LinkRecord::new(hash.clone(), name);
        let result = async {
            let folder_id = match folder_id {
                Some(folder_id) => folder_id,
                None => {
                    server.assert_object_quota(
                        &*server.account(account_id).await?,
                        StorageQuota::MaxFolders,
                        1,
                        || resources.resources.count(true),
                    )?;
                    insert_node(server, account_id, 0, folder, None).await?
                }
            };
            server.assert_object_quota(
                &*server.account(account_id).await?,
                StorageQuota::MaxFiles,
                1,
                || resources.resources.count(false),
            )?;
            insert_node(
                server,
                account_id,
                folder_id + 1,
                name,
                Some((media_type.clone(), data, &record)),
            )
            .await
        }
        .await;
        match result {
            Ok(document_id) => return Ok(Some((document_id, record))),
            // Another message created the folder or the file at the same time.
            Err(err) if err.is_assertion_failure() && attempt < MAX_ATTEMPTS => {}
            Err(err) => return Err(err.caused_by(trc::location!())),
        }
    }
}

async fn insert_node(
    server: &Server,
    account_id: u32,
    parent_id: u32,
    name: &str,
    file: Option<(String, &[u8], &LinkRecord)>,
) -> trc::Result<u32> {
    let account = server.account(account_id).await?;
    let changed_by = server.account_info(account_id).await?.changed_by();
    let now = now() as i64;
    let mut node = FileNode {
        parent_id,
        name: name.to_string(),
        created: now,
        modified: now,
        accessed: now,
        changed: now,
        ..Default::default()
    };
    let mut batch = BatchBuilder::new();
    let slot = batch.reserve_document_id(account_id, Collection::FileNode);
    batch.with_account_id(account_id);
    let mut blob_hold = None;
    if let Some((media_type, data, record)) = &file {
        // SPDX-SnippetBegin
        // SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
        // SPDX-License-Identifier: LicenseRef-SEL
        #[cfg(feature = "enterprise")]
        server
            .has_available_tenant_quota(&account, data.len() as u64)
            .await?;
        // SPDX-SnippetEnd
        let (blob_hash, hold) = server
            .hold_blob(
                account_id,
                record.hash.clone(),
                data,
                BLOB_HOLD_SECS,
                &server.core.blob.file,
            )
            .await
            .caused_by(trc::location!())?;
        blob_hold = Some(hold);
        node.content = FileNodeContent::File(FileProperties {
            blob_hash,
            size: data.len() as u32,
            media_type: Some(media_type.clone()),
            executable: false,
        });
        server.limit_disk_quota(&mut batch, &account);
    }
    batch
        .with_collection(Collection::FileNode)
        .create_document(slot);
    let batch_ref = match blob_hold {
        Some(hold) => hold.release(&mut batch),
        None => &mut batch,
    };
    batch_ref
        .custom(
            ObjectIndexBuilder::<(), _>::new()
                .with_changes(node)
                .with_changed_by(changed_by),
        )
        .caused_by(trc::location!())?;
    if let Some((_, _, record)) = file {
        batch.set(LinkRecord::class(), record.serialize());
    }
    server
        .commit_batch(batch)
        .await
        .map(|assigned_ids| assigned_ids.slot(slot))
}

async fn file_node(
    server: &Server,
    account_id: u32,
    document_id: u32,
) -> trc::Result<Option<FileNode>> {
    server
        .store()
        .get_value::<Archive<ArchiveBytes>>(ValueKey::archive(
            account_id,
            Collection::FileNode,
            document_id,
        ))
        .await
        .caused_by(trc::location!())?
        .map(|node| node.deserialize::<FileNode>().caused_by(trc::location!()))
        .transpose()
}

fn link_url(base: &str, token: &str, name: &str) -> String {
    format!(
        "{}/{LINK_PATH}/{token}/{}",
        base.trim_end_matches('/'),
        utf8_percent_encode(name, URL_SAFE_CHARS)
    )
}

struct LinkToken {
    account_id: u32,
    document_id: u32,
    nonce: [u8; NONCE_LEN],
}

impl LinkToken {
    fn payload(&self) -> Vec<u8> {
        let mut payload = Vec::with_capacity(TOKEN_LEN);
        payload.extend_from_slice(&self.account_id.to_be_bytes());
        payload.extend_from_slice(&self.document_id.to_be_bytes());
        payload.extend_from_slice(&self.nonce);
        payload
    }

    fn encode(&self, secret: &str) -> String {
        let mut token = self.payload();
        let mac = Self::mac(secret, &token);
        token.extend_from_slice(mac.as_bytes());
        URL_SAFE_NO_PAD.encode(&token)
    }

    fn parse(token: &str, secret: &str) -> Option<Self> {
        if token.len() > TOKEN_LEN * 2 {
            return None;
        }
        let token = URL_SAFE_NO_PAD.decode(token.as_bytes()).ok()?;
        let (payload, mac) = token.split_last_chunk::<MAC_LEN>()?;
        // Compares in constant time.
        if Self::mac(secret, payload) != blake3::Hash::from_bytes(*mac) {
            return None;
        }
        let (account_id, rest) = payload.split_first_chunk::<4>()?;
        let (document_id, nonce) = rest.split_first_chunk::<4>()?;
        Some(LinkToken {
            account_id: u32::from_be_bytes(*account_id),
            document_id: u32::from_be_bytes(*document_id),
            nonce: nonce.try_into().ok()?,
        })
    }

    fn mac(secret: &str, payload: &[u8]) -> blake3::Hash {
        blake3::keyed_hash(&blake3::derive_key(KEY_CONTEXT, secret.as_bytes()), payload)
    }
}

fn file_name(name: &str) -> String {
    let mut clean = String::with_capacity(name.len());
    for ch in name.trim().chars() {
        if clean.len() + ch.len_utf8() > MAX_NAME_LEN {
            break;
        }
        // Direction marks can make "exe.pdf" out of "fdp.exe".
        if matches!(ch, '\u{200e}' | '\u{200f}' | '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}')
        {
            continue;
        }
        clean.push(
            if ch.is_control() || FORBIDDEN_FILE_NAME_CHARS.contains(ch) {
                '_'
            } else {
                ch
            },
        );
    }
    let clean = clean.trim_matches(|ch: char| ch == '.' || ch.is_whitespace());
    if clean.is_empty() {
        DEFAULT_NAME.to_string()
    } else {
        clean.to_string()
    }
}

fn name_with_hash(name: &str, hash: &BlobHash) -> String {
    let suffix = hash
        .as_slice()
        .iter()
        .take(6)
        .map(|byte| format!("{byte:02x}"))
        .collect::<String>();
    match name.rsplit_once('.') {
        Some((stem, extension)) if !stem.is_empty() => format!("{stem} ({suffix}).{extension}"),
        _ => format!("{name} ({suffix})"),
    }
}

fn threshold() -> usize {
    static THRESHOLD: OnceLock<usize> = OnceLock::new();
    *THRESHOLD.get_or_init(|| match std::env::var(SIZE_ENV) {
        Ok(value) => parse_threshold(&value).unwrap_or_else(|| {
            trc::event!(
                Registry(trc::RegistryEvent::BuildWarning),
                Details = "Invalid STALWART_ATTACHMENT_LINKS_SIZE, using 8MB.",
                Value = value,
            );
            DEFAULT_SIZE
        }),
        Err(_) => DEFAULT_SIZE,
    })
}

/// `usize::MAX` turns links off.
fn parse_threshold(value: &str) -> Option<usize> {
    let value = value.trim().to_ascii_lowercase();
    if matches!(value.as_str(), "off" | "0") {
        return Some(usize::MAX);
    }
    let digits = value
        .find(|ch: char| !ch.is_ascii_digit())
        .unwrap_or(value.len());
    let (number, unit) = value.split_at(digits);
    let factor = match unit.trim() {
        "" | "b" => 1,
        "kb" | "k" => 1024,
        "mb" | "m" => 1024 * 1024,
        _ => return None,
    };
    number
        .parse::<usize>()
        .ok()?
        .checked_mul(factor)
        .filter(|size| *size > 0)
}

fn title() -> Option<&'static str> {
    static TITLE: OnceLock<Option<String>> = OnceLock::new();
    TITLE
        .get_or_init(|| {
            std::env::var(TITLE_ENV)
                .ok()
                .map(|title| title.trim().to_string())
                .filter(|title| !title.is_empty())
        })
        .as_deref()
}

#[cfg(test)]
mod attachment_link_tests {
    use super::*;

    #[test]
    fn tokens_cannot_be_forged() {
        let link = LinkToken {
            account_id: 7,
            document_id: 9,
            nonce: [3; NONCE_LEN],
        };
        let token = link.encode("secret");
        let parsed = LinkToken::parse(&token, "secret").unwrap();
        assert_eq!(parsed.payload(), link.payload());
        assert!(LinkToken::parse(&token, "other").is_none());
        let bytes = URL_SAFE_NO_PAD.decode(token.as_bytes()).unwrap();
        for position in 0..bytes.len() {
            let mut bytes = bytes.clone();
            bytes[position] ^= 1;
            assert!(LinkToken::parse(&URL_SAFE_NO_PAD.encode(&bytes), "secret").is_none());
        }
        for cut in 0..token.len() {
            assert!(LinkToken::parse(&token[..cut], "secret").is_none());
        }
        assert!(LinkToken::parse(&format!("{token}AAAA"), "secret").is_none());
    }

    #[test]
    fn names_are_safe() {
        for (name, expected) in [
            ("", "attachment"),
            ("..", "attachment"),
            ("../../etc/passwd", "_.._etc_passwd"),
            ("Größe \"1\".pdf", "Größe _1_.pdf"),
            ("a\r\nb.pdf", "a__b.pdf"),
            ("x\u{202e}fdp.exe", "xfdp.exe"),
        ] {
            assert_eq!(file_name(name), expected);
        }
        assert!(file_name(&"ä".repeat(300)).len() <= MAX_NAME_LEN);
        let hash = BlobHash::generate(b"a".as_slice());
        assert!(name_with_hash("a.b.pdf", &hash).starts_with("a.b ("));
        assert!(name_with_hash("a.b.pdf", &hash).ends_with(").pdf"));
        assert_eq!(
            link_url("https://m.x/", "T", "ä b.pdf"),
            "https://m.x/attachment/T/%C3%A4%20b.pdf"
        );
    }

    #[test]
    fn thresholds() {
        assert_eq!(parse_threshold("8MB"), Some(DEFAULT_SIZE));
        assert_eq!(parse_threshold(" 500 kb "), Some(512_000));
        assert_eq!(parse_threshold("1000"), Some(1000));
        assert_eq!(parse_threshold("off"), Some(usize::MAX));
        assert_eq!(parse_threshold("8 apples"), None);
        assert_eq!(parse_threshold("MB"), None);
    }
}
