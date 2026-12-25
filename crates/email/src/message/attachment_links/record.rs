/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only
 */

//! What the server remembers about a file it stored for a link. Only files with
//! a record have links, and only they are deleted when the retention ends, never
//! files that users stored themselves.

use super::file_node;
use common::{
    Server,
    storage::{dav::MAX_FILE_NODE_DEPTH, metadata::ContainerCleanup},
};
use groupware::{
    DestroyArchive, Disposal,
    cache::GroupwareCache,
    file::{FileNode, FileNodeRole},
};
use std::sync::OnceLock;
use store::{
    Deserialize, IterateParams, U32_LEN, U64_LEN, ValueKey,
    rand::{self, RngExt},
    write::{Archive, ArchiveBytes, BatchBuilder, ValueClass, key::DeserializeBigEndian, now},
};
use trc::AddContext;
use types::{
    blob_hash::{BLOB_HASH_LEN, BlobHash},
    collection::{Collection, SyncCollection},
};

const RETENTION_ENV: &str = "STALWART_ATTACHMENT_LINKS_RETENTION_MONTHS";
const DEFAULT_RETENTION_MONTHS: u64 = 120;
const MAX_RETENTION_MONTHS: u64 = 1200;
// The average month of the Gregorian calendar.
const SECONDS_PER_MONTH: u64 = 2_629_746;

pub const NONCE_LEN: usize = 16;
const VERSION: u8 = 1;
const FIXED_LEN: usize = 1 + BLOB_HASH_LEN + NONCE_LEN + U64_LEN;
// Far from the fields of `FileNodeField`, which are numbered from 1.
const LINK_FIELD: u8 = 200;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LinkRecord {
    pub hash: BlobHash,
    /// Part of the link. Random, so that no other file ever gets the same link.
    pub nonce: [u8; NONCE_LEN],
    /// The name the file was sent with.
    pub name: String,
    pub last_sent: u64,
}

impl LinkRecord {
    pub fn new(hash: BlobHash, name: &str) -> Self {
        LinkRecord {
            hash,
            nonce: rand::rng().random(),
            name: name.to_string(),
            last_sent: now(),
        }
    }

    pub fn class() -> ValueClass {
        ValueClass::Property(LINK_FIELD)
    }

    fn key(account_id: u32, document_id: u32) -> ValueKey<ValueClass> {
        ValueKey {
            account_id,
            collection: Collection::FileNode.into(),
            document_id,
            class: Self::class(),
        }
    }

    pub async fn get(
        server: &Server,
        account_id: u32,
        document_id: u32,
    ) -> trc::Result<Option<Self>> {
        server
            .store()
            .get_value::<Self>(Self::key(account_id, document_id))
            .await
            .caused_by(trc::location!())
    }

    /// Restarts the retention of a file that is sent again.
    pub async fn renew(
        mut self,
        server: &Server,
        account_id: u32,
        document_id: u32,
    ) -> trc::Result<Self> {
        let previous = self.last_sent;
        let now = now();
        if self.is_expired(now) {
            // Links that expired stay invalid.
            self.nonce = rand::rng().random();
        }
        self.last_sent = now;
        let mut batch = BatchBuilder::new();
        batch
            .with_account_id(account_id)
            .with_collection(Collection::FileNode)
            .with_document(document_id)
            // Fails if the file is being deleted at the same time.
            .assert_value(Self::class(), previous)
            .set(Self::class(), self.serialize());
        server.commit_batch(batch).await?;
        Ok(self)
    }

    pub fn is_expired(&self, now: u64) -> bool {
        retention().is_some_and(|retention| self.last_sent.saturating_add(retention) <= now)
    }

    // The time comes last, where the store compares the value of an assertion.
    pub fn serialize(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(FIXED_LEN + self.name.len());
        out.push(VERSION);
        out.extend_from_slice(self.hash.as_slice());
        out.extend_from_slice(&self.nonce);
        out.extend_from_slice(self.name.as_bytes());
        out.extend_from_slice(&self.last_sent.to_be_bytes());
        out
    }

    fn parse(bytes: &[u8]) -> Option<Self> {
        let bytes = bytes.strip_prefix(&[VERSION])?;
        let (hash, bytes) = bytes.split_first_chunk::<BLOB_HASH_LEN>()?;
        let (nonce, bytes) = bytes.split_first_chunk::<NONCE_LEN>()?;
        let (name, last_sent) = bytes.split_last_chunk::<U64_LEN>()?;
        Some(LinkRecord {
            hash: BlobHash(*hash),
            nonce: *nonce,
            name: String::from_utf8(name.to_vec()).ok()?,
            last_sent: u64::from_be_bytes(*last_sent),
        })
    }
}

impl Deserialize for LinkRecord {
    fn deserialize(bytes: &[u8]) -> trc::Result<Self> {
        Self::parse(bytes).ok_or_else(|| {
            trc::StoreEvent::DataCorruption
                .into_err()
                .caused_by(trc::location!())
        })
    }
}

/// Whether the file is in a trash folder, which is how some clients delete.
pub async fn is_in_trash(server: &Server, account_id: u32, node: &FileNode) -> trc::Result<bool> {
    let mut parent_id = node.parent_id;
    for _ in 0..=MAX_FILE_NODE_DEPTH {
        let Some(folder_id) = parent_id.checked_sub(1) else {
            return Ok(false);
        };
        match file_node(server, account_id, folder_id).await? {
            Some(folder) if folder.role() != Some(FileNodeRole::Trash) => {
                parent_id = folder.parent_id;
            }
            _ => return Ok(true),
        }
    }
    Ok(true)
}

/// Deletes the files of an account whose retention ended, and the records of
/// files that were deleted or changed by the user.
pub async fn purge_expired_attachments(server: &Server, account_id: u32) -> trc::Result<()> {
    if super::threshold() == usize::MAX {
        return Ok(());
    }
    let mut records = Vec::new();
    server
        .store()
        .iterate(
            IterateParams::new(
                LinkRecord::key(account_id, 0),
                LinkRecord::key(account_id, u32::MAX),
            )
            .ascending(),
            |key, value| {
                records.push((
                    key.deserialize_be_u32(key.len() - U32_LEN)?,
                    LinkRecord::deserialize(value)?,
                ));
                Ok(true)
            },
        )
        .await
        .caused_by(trc::location!())?;
    if records.is_empty() {
        return Ok(());
    }

    let resources = server
        .fetch_groupware_resources(account_id, account_id, SyncCollection::FileNode)
        .await
        .caused_by(trc::location!())?;
    let changed_by = server.account_info(account_id).await?.changed_by();
    let now = now();
    let mut deleted = 0;
    for (document_id, record) in records {
        let archive = server
            .store()
            .get_value::<Archive<ArchiveBytes>>(ValueKey::archive(
                account_id,
                Collection::FileNode,
                document_id,
            ))
            .await
            .caused_by(trc::location!())?;
        let node = archive
            .as_ref()
            .map(|archive| archive.to_unarchived::<FileNode>())
            .transpose()
            .caused_by(trc::location!())?
            .filter(|node| {
                node.inner
                    .file()
                    .is_some_and(|file| file.blob_hash.0.as_slice() == record.hash.as_slice())
            });
        if node.is_some() && !record.is_expired(now) {
            continue;
        }

        let mut batch = BatchBuilder::new();
        batch
            .with_account_id(account_id)
            .with_collection(Collection::FileNode)
            .with_document(document_id)
            // Fails if the file is being sent again at the same time.
            .assert_value(LinkRecord::class(), record.last_sent)
            .clear(LinkRecord::class());
        let is_file = node.is_some();
        if let Some(node) = node {
            let path = resources
                .format_resource_paths_by_id(document_id)
                .next()
                .unwrap_or_default();
            // Not kept in the archive of deleted items.
            DestroyArchive(node)
                .delete_with_cleanup(
                    server,
                    changed_by,
                    account_id,
                    document_id,
                    &mut batch,
                    path,
                    &ContainerCleanup::empty(Collection::FileNode),
                    Disposal::Discard,
                )
                .await
                .caused_by(trc::location!())?;
        }
        match server.commit_batch(batch).await {
            Ok(_) => deleted += usize::from(is_file),
            Err(err) if err.is_assertion_failure() => {}
            Err(err) => return Err(err.caused_by(trc::location!())),
        }
    }
    if deleted > 0 {
        trc::event!(
            Store(trc::StoreEvent::AutoExpunge),
            Collection = Collection::FileNode.as_str(),
            AccountId = account_id,
            Total = deleted,
        );
    }
    Ok(())
}

/// Seconds, or `None` to keep the files.
fn retention() -> Option<u64> {
    static RETENTION: OnceLock<Option<u64>> = OnceLock::new();
    *RETENTION.get_or_init(|| {
        let months = match std::env::var(RETENTION_ENV) {
            Ok(value) => parse_months(&value).unwrap_or_else(|| {
                trc::event!(
                    Registry(trc::RegistryEvent::BuildWarning),
                    Details = "Invalid STALWART_ATTACHMENT_LINKS_RETENTION_MONTHS, using 120.",
                    Value = value,
                );
                DEFAULT_RETENTION_MONTHS
            }),
            Err(_) => DEFAULT_RETENTION_MONTHS,
        };
        (months > 0).then_some(months * SECONDS_PER_MONTH)
    })
}

/// 0 keeps the files.
fn parse_months(value: &str) -> Option<u64> {
    let value = value.trim();
    if value.eq_ignore_ascii_case("off") {
        return Some(0);
    }
    value
        .parse::<u64>()
        .ok()
        .filter(|months| *months <= MAX_RETENTION_MONTHS)
}

#[cfg(test)]
mod attachment_link_tests {
    use super::*;

    #[test]
    fn records() {
        let record = LinkRecord::new(BlobHash::generate(b"a".as_slice()), "Prüfbericht.pdf");
        let bytes = record.serialize();
        assert_eq!(LinkRecord::parse(&bytes), Some(record.clone()));
        assert!(bytes.ends_with(&record.last_sent.to_be_bytes()));
        assert_eq!(LinkRecord::parse(&bytes[..FIXED_LEN - 1]), None);
        assert_eq!(LinkRecord::parse(&[]), None);
        assert_ne!(
            record.nonce,
            LinkRecord::new(record.hash.clone(), "x").nonce
        );
    }

    #[test]
    fn retention_of_ten_years() {
        let mut record = LinkRecord::new(BlobHash::default(), "x");
        let years = |years: u64| record.last_sent + years * 31_556_952;
        assert!(!record.is_expired(years(10) - 1));
        assert!(record.is_expired(years(10)));
        record.last_sent = u64::MAX;
        assert!(!record.is_expired(now()));
    }

    #[test]
    fn months() {
        assert_eq!(parse_months(" 132 "), Some(132));
        assert_eq!(parse_months("0"), Some(0));
        assert_eq!(parse_months("off"), Some(0));
        for value in ["", "-1", "10y", "1.5", "1201"] {
            assert_eq!(parse_months(value), None);
        }
    }
}
