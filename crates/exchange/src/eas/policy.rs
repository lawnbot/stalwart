/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only
 */

//! Exchange ActiveSync mobile device mailbox policies.
//!
//! Policies are read from the JSON file named by `STALWART_EAS_POLICY_FILE` and
//! use the parameter names of Exchange's `New-MobileDeviceMailboxPolicy`. Without
//! that variable nothing here has any effect. See `resources/exchange/eas-policy.md`.

use super::{context::EasContext, device::DeviceGate, response::EasResponse};
use crate::store::{
    account::{ExchangeAccount, ExchangeAccountStore},
    eas::EasStore,
};
use ahash::AHashMap;
use common::Server;
use exchange_proto::eas::{
    commands::{
        appdata::{List, OrEmpty},
        provision::{POLICY_TYPE_WBXML, PolicyDoc, PolicyRequest, PolicyResponse},
    },
    http::Command,
    status::{CommonStatus, HttpOutcome, ItemOperationsStatus, PolicyStatus},
    tokens::{ProtocolVersion, tag::provision as pv},
    types::Class,
    wbxml::Encoder,
};
use serde_json::{Map, Value};
use sha1::{Digest, Sha1};
use std::{
    borrow::Cow,
    path::{Path, PathBuf},
    sync::{Arc, Mutex, OnceLock, PoisonError},
    time::{Duration, Instant, SystemTime},
};
use store::{
    rand::{self, RngExt},
    write::now,
};
use trc::AddContext;

const POLICY_FILE_ENV: &str = "STALWART_EAS_POLICY_FILE";
const RELOAD_INTERVAL: Duration = Duration::from_secs(15);
const RETRY_AFTER_SECS: u32 = 300;

const SECONDS_PER_MINUTE: u64 = 60;
const SECONDS_PER_HOUR: u64 = 3600;
const SECONDS_PER_DAY: u64 = 86400;
const BYTES_PER_KB: u64 = 1024;
const MAX_ATTACHMENT_SIZE: u64 = 2_147_482_624;

// Device keys carry the policy they were issued for, so that a changed policy is
// noticed without storing anything besides the key itself.
const FINGERPRINT_BITS: u32 = 23;
const PERMANENT_FLAG: u32 = 1 << 31;
const PERMANENT_RANDOM_BITS: u32 = 31 - FINGERPRINT_BITS;
const TEMPORARY_BASE: u32 = 100_000_000;
const TEMPORARY_RANDOM: u32 = 64;
// Stored for a device that sent no policy key and was asked to provision once.
const CHALLENGED_KEY: u32 = 1;

const ACK_SUCCESS: u8 = 1;
const ACK_PARTIAL: u8 = 2;
const ACK_NOT_APPLIED: u8 = 3;
const ACK_EXTERNALLY_MANAGED: u8 = 4;

/// Exchange parameters that ActiveSync has no counterpart for.
const WITHOUT_EFFECT: [&str; 8] = [
    "AllowApplePushNotifications",
    "AllowGooglePushNotifications",
    "AllowMicrosoftPushNotifications",
    "AllowMobileOTAUpdate",
    "MobileOTAUpdateMode",
    "IrmEnabled",
    "UNCAccessEnabled",
    "WSSAccessEnabled",
];

#[derive(Debug, Clone, Default)]
pub enum PolicyLookup {
    /// No policy file is configured.
    #[default]
    Off,
    /// A policy file is configured, but no valid version of it was ever read.
    Unavailable,
    Active(Arc<DevicePolicy>),
}

#[derive(Debug, Clone, PartialEq)]
pub struct DevicePolicy {
    name: String,
    is_default: bool,
    doc: PolicyDoc<'static>,
    hash: u64,
    refresh_interval: Option<u64>,
    allow_non_provisionable: bool,
    allow_external_management: bool,
    attachments_enabled: bool,
    max_attachment_size: Option<u32>,
    email_age_days: Option<u64>,
    calendar_age_days: Option<u64>,
}

#[derive(Debug)]
struct PolicySet {
    default: Arc<DevicePolicy>,
    assignments: AHashMap<String, Arc<DevicePolicy>>,
    without_effect: Vec<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Verdict {
    Allow,
    /// Refuse once, then let the device in without a policy.
    Challenge,
    Refuse(CommonStatus),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Acknowledgement {
    Accept,
    WrongKey,
    Refuse(CommonStatus),
}

impl PolicyLookup {
    pub async fn resolve(server: &Server, account_id: u32) -> trc::Result<Self> {
        let Some(path) = policy_file() else {
            return Ok(PolicyLookup::Off);
        };
        let Some(set) = current_set(path) else {
            return Ok(PolicyLookup::Unavailable);
        };
        if set.assignments.is_empty() {
            return Ok(PolicyLookup::Active(set.default.clone()));
        }
        // The addresses of the account come before those of its groups.
        let info = server.account_info(account_id).await?;
        Ok(PolicyLookup::Active(set.select(&info.addresses)))
    }

    pub fn active(&self) -> Option<&Arc<DevicePolicy>> {
        match self {
            PolicyLookup::Active(policy) => Some(policy),
            PolicyLookup::Off | PolicyLookup::Unavailable => None,
        }
    }

    pub fn email_cutoff(&self, requested: Option<u64>) -> Option<u64> {
        self.cutoff(requested, |policy| policy.email_age_days)
    }

    pub fn calendar_cutoff(&self, requested: Option<u64>) -> Option<u64> {
        self.cutoff(requested, |policy| policy.calendar_age_days)
    }

    pub fn class_cutoff(&self, class: Class, requested: Option<u64>) -> Option<u64> {
        match class {
            Class::Email => self.email_cutoff(requested),
            Class::Calendar => self.calendar_cutoff(requested),
            _ => requested,
        }
    }

    fn cutoff(
        &self,
        requested: Option<u64>,
        days: impl Fn(&DevicePolicy) -> Option<u64>,
    ) -> Option<u64> {
        let enforced = self
            .active()
            .and_then(|policy| days(policy))
            .map(|days| now().saturating_sub(days * SECONDS_PER_DAY));
        requested.max(enforced)
    }

    pub fn allows_attachments(&self) -> bool {
        self.active()
            .is_none_or(|policy| policy.attachments_enabled)
    }

    pub fn check_attachment(&self, size: usize) -> Result<(), ItemOperationsStatus> {
        match self.active().and_then(|policy| policy.max_attachment_size) {
            Some(max) if size > max as usize => Err(ItemOperationsStatus::TOO_LARGE),
            _ => Ok(()),
        }
    }

    pub async fn gate(
        &self,
        server: &Server,
        ctx: &EasContext<'_>,
        command: Command,
        sent: Option<u32>,
    ) -> trc::Result<DeviceGate> {
        let policy = match self {
            PolicyLookup::Off => return Ok(DeviceGate::Allow),
            PolicyLookup::Unavailable => {
                return Ok(DeviceGate::Refuse(EasResponse::Http(
                    HttpOutcome::ServiceUnavailable {
                        retry_after: Some(RETRY_AFTER_SECS),
                    },
                )));
            }
            PolicyLookup::Active(policy) => policy,
        };
        if matches!(command, Command::Provision | Command::Ping) {
            return Ok(DeviceGate::Allow);
        }
        let now = now();
        let mut stored = ctx.device.policy_key;
        let mut verdict = policy.judge(sent, stored, now);
        if verdict != Verdict::Allow {
            // The cached device may be older than the key that was just issued.
            stored = stored_policy_key(server, ctx).await?.unwrap_or(stored);
            verdict = policy.judge(sent, stored, now);
        }
        let status = match verdict {
            Verdict::Allow => return Ok(DeviceGate::Allow),
            Verdict::Challenge => {
                store_policy_key(server, ctx, CHALLENGED_KEY).await?;
                CommonStatus::DEVICE_NOT_PROVISIONED
            }
            Verdict::Refuse(status) => status,
        };
        Ok(DeviceGate::Refuse(if command == Command::GetAttachment {
            EasResponse::Http(HttpOutcome::Forbidden)
        } else {
            EasResponse::status(command, status.into())
        }))
    }
}

impl DevicePolicy {
    pub async fn provision(
        &self,
        server: &Server,
        ctx: &EasContext<'_>,
        request: &PolicyRequest<'_>,
    ) -> trc::Result<Result<PolicyResponse<'static>, CommonStatus>> {
        let respond = |status, policy_key, document| {
            Ok(Ok(PolicyResponse {
                policy_type: POLICY_TYPE_WBXML,
                status,
                policy_key,
                document,
            }))
        };
        if request.policy_type != POLICY_TYPE_WBXML {
            return Ok(Ok(PolicyResponse {
                policy_type: "",
                status: PolicyStatus::UNKNOWN_POLICY_TYPE,
                policy_key: None,
                document: None,
            }));
        }
        let now = now();
        let Some(status) = request.status else {
            return respond(
                PolicyStatus::SUCCESS,
                Some(self.temporary_key(now)),
                Some(self.doc.clone()),
            );
        };
        match self.acknowledge(status, request.policy_key, now) {
            Acknowledgement::Accept => {
                let key = self.permanent_key(now);
                store_policy_key(server, ctx, key).await?;
                respond(PolicyStatus::SUCCESS, Some(key), None)
            }
            Acknowledgement::WrongKey => respond(PolicyStatus::WRONG_POLICY_KEY, None, None),
            Acknowledgement::Refuse(status) => {
                trc::event!(
                    Http(trc::HttpEvent::Error),
                    SpanId = ctx.session.session_id,
                    AccountId = ctx.device_account,
                    Details = "ActiveSync device does not enforce the mobile device policy.",
                    Id = self.name.clone(),
                    Code = status.code(),
                );
                Ok(Err(status))
            }
        }
    }

    fn judge(&self, sent: Option<u32>, stored: u32, now: u64) -> Verdict {
        match sent {
            None if self.allow_non_provisionable && stored == CHALLENGED_KEY => Verdict::Allow,
            None if self.allow_non_provisionable && stored == 0 => Verdict::Challenge,
            None | Some(0) => Verdict::Refuse(CommonStatus::DEVICE_NOT_PROVISIONED),
            Some(key) if key != stored || key == CHALLENGED_KEY => {
                Verdict::Refuse(CommonStatus::INVALID_POLICY_KEY)
            }
            Some(key) if self.issued_permanent(key, now) => Verdict::Allow,
            Some(_) => Verdict::Refuse(CommonStatus::POLICY_REFRESH),
        }
    }

    fn acknowledge(&self, status: u8, key: Option<u32>, now: u64) -> Acknowledgement {
        if !key.is_some_and(|key| self.issued_temporary(key, now)) {
            return Acknowledgement::WrongKey;
        }
        match status {
            ACK_SUCCESS => Acknowledgement::Accept,
            ACK_EXTERNALLY_MANAGED if self.allow_external_management => Acknowledgement::Accept,
            ACK_EXTERNALLY_MANAGED => {
                Acknowledgement::Refuse(CommonStatus::EXTERNALLY_MANAGED_DEVICES_NOT_ALLOWED)
            }
            ACK_PARTIAL | ACK_NOT_APPLIED if self.allow_non_provisionable => {
                Acknowledgement::Accept
            }
            _ => Acknowledgement::Refuse(CommonStatus::DEVICE_NOT_FULLY_PROVISIONABLE),
        }
    }

    fn fingerprint(&self, now: u64) -> u32 {
        let epoch = self.refresh_interval.map_or(0, |interval| now / interval);
        let mixed = self.hash ^ epoch.wrapping_mul(0x9E37_79B9_7F4A_7C15);
        (mixed >> (u64::BITS - FINGERPRINT_BITS)) as u32
    }

    fn temporary_key(&self, now: u64) -> u32 {
        TEMPORARY_BASE
            + self.fingerprint(now) * TEMPORARY_RANDOM
            + rand::rng().random_range(0..TEMPORARY_RANDOM)
    }

    fn issued_temporary(&self, key: u32, now: u64) -> bool {
        key.checked_sub(TEMPORARY_BASE)
            .is_some_and(|key| key / TEMPORARY_RANDOM == self.fingerprint(now))
    }

    fn permanent_key(&self, now: u64) -> u32 {
        PERMANENT_FLAG
            | (self.fingerprint(now) << PERMANENT_RANDOM_BITS)
            | rand::rng().random_range(0..1 << PERMANENT_RANDOM_BITS)
    }

    fn issued_permanent(&self, key: u32, now: u64) -> bool {
        key & PERMANENT_FLAG != 0
            && (key & !PERMANENT_FLAG) >> PERMANENT_RANDOM_BITS == self.fingerprint(now)
    }
}

async fn stored_policy_key(server: &Server, ctx: &EasContext<'_>) -> trc::Result<Option<u32>> {
    let Some(archive) = server.exchange_account(ctx.device_account).await? else {
        return Ok(None);
    };
    let account = archive
        .deserialize::<ExchangeAccount>()
        .caused_by(trc::location!())?;
    Ok(account
        .devices
        .iter()
        .find(|device| device.slot == ctx.device.slot)
        .map(|device| device.policy_key))
}

async fn store_policy_key(server: &Server, ctx: &EasContext<'_>, key: u32) -> trc::Result<()> {
    server
        .update_eas_device(ctx.device_account, ctx.device.slot, |device| {
            device.policy_key = key;
        })
        .await
        .map(|_| ())
}

// Policy file

#[derive(Default)]
struct LoadedFile {
    checked: Option<Instant>,
    seen: Option<Result<(SystemTime, u64), String>>,
    set: Option<Arc<PolicySet>>,
}

fn policy_file() -> Option<&'static Path> {
    static PATH: OnceLock<Option<PathBuf>> = OnceLock::new();
    PATH.get_or_init(|| {
        std::env::var_os(POLICY_FILE_ENV)
            .filter(|path| !path.is_empty())
            .map(PathBuf::from)
    })
    .as_deref()
}

fn current_set(path: &Path) -> Option<Arc<PolicySet>> {
    static LOADED: Mutex<Option<LoadedFile>> = Mutex::new(None);
    LOADED
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .get_or_insert_default()
        .refresh(path)
}

impl LoadedFile {
    fn refresh(&mut self, path: &Path) -> Option<Arc<PolicySet>> {
        if self
            .checked
            .is_none_or(|checked| checked.elapsed() >= RELOAD_INTERVAL)
        {
            self.checked = Some(Instant::now());
            let seen = std::fs::metadata(path)
                .and_then(|meta| Ok((meta.modified()?, meta.len())))
                .map_err(|err| err.to_string());
            if self.seen.as_ref() != Some(&seen) {
                self.load(path, seen.as_ref().err());
                self.seen = Some(seen);
            }
        }
        self.set.clone()
    }

    // A file that turns invalid keeps the policies that were last in force.
    fn load(&mut self, path: &Path, unreadable: Option<&String>) {
        let result = match unreadable {
            Some(err) => Err(err.clone()),
            None => std::fs::read_to_string(path)
                .map_err(|err| err.to_string())
                .and_then(|text| PolicySet::parse(&text)),
        };
        match result {
            Ok(set) => {
                if !set.without_effect.is_empty() {
                    trc::event!(
                        Registry(trc::RegistryEvent::BuildWarning),
                        Details = "Mobile device policy settings without effect over ActiveSync.",
                        Path = path.display().to_string(),
                        Reason = set.without_effect.join(", "),
                    );
                }
                self.set = Some(Arc::new(set));
            }
            Err(reason) => {
                trc::event!(
                    Registry(trc::RegistryEvent::LocalParseError),
                    Details = if self.set.is_some() {
                        "Invalid ActiveSync policy file, keeping the previous policies."
                    } else {
                        "Invalid ActiveSync policy file, refusing ActiveSync requests."
                    },
                    Path = path.display().to_string(),
                    Reason = reason,
                );
            }
        }
    }
}

impl PolicySet {
    fn select(&self, addresses: &[String]) -> Arc<DevicePolicy> {
        addresses
            .iter()
            .find_map(|address| self.assignments.get(&address.to_lowercase()))
            .unwrap_or(&self.default)
            .clone()
    }

    fn parse(text: &str) -> Result<Self, String> {
        let root = serde_json::from_str::<Value>(text).map_err(|err| err.to_string())?;
        let root = root.as_object().ok_or("expected a JSON object")?;
        if let Some(key) = root
            .keys()
            .find(|key| !matches!(key.as_str(), "Policies" | "Assignments"))
        {
            return Err(format!("unknown key {key:?}"));
        }

        let mut without_effect = Vec::new();
        let mut policies: Vec<Arc<DevicePolicy>> = Vec::new();
        for value in root
            .get("Policies")
            .and_then(Value::as_array)
            .ok_or("\"Policies\" must be a list")?
        {
            let value = value.as_object().ok_or("a policy must be a JSON object")?;
            let policy = DevicePolicy::parse(value, &mut without_effect)?;
            if policies.iter().any(|other| other.name == policy.name) {
                return Err(format!("policy {:?} is defined twice", policy.name));
            }
            policies.push(Arc::new(policy));
        }
        let mut defaults = policies.iter().filter(|policy| policy.is_default);
        let default = match (defaults.next(), defaults.next(), policies.as_slice()) {
            (Some(policy), None, _) | (None, _, [policy]) => policy.clone(),
            _ => return Err("exactly one policy must have \"IsDefault\": true".to_string()),
        };

        let mut assignments = AHashMap::new();
        if let Some(value) = root.get("Assignments") {
            for (address, name) in value
                .as_object()
                .ok_or("\"Assignments\" must be a JSON object")?
            {
                let policy = policies
                    .iter()
                    .find(|policy| name.as_str() == Some(policy.name.as_str()))
                    .ok_or_else(|| format!("{address:?} is assigned the unknown policy {name}"))?;
                assignments.insert(address.trim().to_lowercase(), policy.clone());
            }
        }
        without_effect.sort_unstable();
        without_effect.dedup();
        Ok(PolicySet {
            default,
            assignments,
            without_effect,
        })
    }
}

impl DevicePolicy {
    /// The defaults of `New-MobileDeviceMailboxPolicy`.
    fn exchange_default() -> Self {
        DevicePolicy {
            name: String::new(),
            is_default: false,
            doc: PolicyDoc {
                device_password_enabled: Some(false),
                alphanumeric_device_password_required: Some(false),
                password_recovery_enabled: Some(false),
                require_storage_card_encryption: Some(false),
                attachments_enabled: Some(true),
                min_device_password_length: Some(OrEmpty(None)),
                max_inactivity_time_device_lock: Some(OrEmpty(None)),
                max_device_password_failed_attempts: Some(OrEmpty(None)),
                max_attachment_size: Some(OrEmpty(None)),
                allow_simple_device_password: Some(true),
                device_password_expiration: Some(OrEmpty(None)),
                device_password_history: Some(0),
                allow_storage_card: Some(true),
                allow_camera: Some(true),
                require_device_encryption: Some(false),
                allow_unsigned_applications: Some(true),
                allow_unsigned_installation_packages: Some(true),
                min_device_password_complex_characters: Some(1),
                allow_wi_fi: Some(true),
                allow_text_messaging: Some(true),
                allow_popimap_email: Some(true),
                allow_bluetooth: Some(2),
                allow_ir_da: Some(true),
                require_manual_sync_when_roaming: Some(false),
                allow_desktop_sync: Some(true),
                max_calendar_age_filter: Some(0),
                allow_html_email: Some(true),
                max_email_age_filter: Some(0),
                max_email_body_truncation_size: Some(-1),
                max_email_html_body_truncation_size: Some(-1),
                require_signed_smime_messages: Some(false),
                require_encrypted_smime_messages: Some(false),
                require_signed_smime_algorithm: Some(0),
                require_encryption_smime_algorithm: Some(0),
                allow_smime_encryption_algorithm_negotiation: Some(2),
                allow_smime_soft_certs: Some(true),
                allow_browser: Some(true),
                allow_consumer_email: Some(true),
                allow_remote_desktop: Some(true),
                allow_internet_sharing: Some(true),
                unapproved_in_rom_application_list: Some(List(Vec::new())),
                approved_application_list: Some(List(Vec::new())),
            },
            hash: 0,
            refresh_interval: None,
            allow_non_provisionable: true,
            allow_external_management: false,
            attachments_enabled: true,
            max_attachment_size: None,
            email_age_days: None,
            calendar_age_days: None,
        }
    }

    fn parse(
        settings: &Map<String, Value>,
        without_effect: &mut Vec<String>,
    ) -> Result<Self, String> {
        let mut policy = Self::exchange_default();
        policy.name = settings
            .get("Name")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|name| !name.is_empty())
            .ok_or("a policy needs a \"Name\"")?
            .to_string();
        let mut encrypt_storage = false;
        let mut encrypt_device = false;
        for (key, value) in settings {
            if WITHOUT_EFFECT.contains(&key.as_str()) {
                without_effect.push(key.clone());
                continue;
            }
            policy
                .set(key, value, &mut encrypt_storage, &mut encrypt_device)
                .map_err(|reason| format!("policy {:?}: {key}: {reason}", policy.name))?;
        }
        policy.doc.require_storage_card_encryption = Some(encrypt_storage);
        policy.doc.require_device_encryption = Some(encrypt_device || encrypt_storage);

        let mut encoder = Encoder::new(ProtocolVersion::V141);
        encoder.start(pv::EAS_PROVISION_DOC);
        policy.doc.encode_fields(&mut encoder);
        encoder.end();
        let digest = Sha1::digest(encoder.finish().into_vec());
        policy.hash = digest
            .iter()
            .take(size_of::<u64>())
            .fold(0, |hash, byte| (hash << 8) | u64::from(*byte));
        Ok(policy)
    }

    fn set(
        &mut self,
        key: &str,
        value: &Value,
        encrypt_storage: &mut bool,
        encrypt_device: &mut bool,
    ) -> Result<(), String> {
        let doc = &mut self.doc;
        match key {
            "Name" => {}
            "IsDefault" => self.is_default = flag(value)?,

            "AllowNonProvisionableDevices" => self.allow_non_provisionable = flag(value)?,
            "AllowExternalDeviceManagement" => self.allow_external_management = flag(value)?,
            "DevicePolicyRefreshInterval" => {
                self.refresh_interval = timespan(value, SECONDS_PER_HOUR, u64::from(u32::MAX))?
            }

            "PasswordEnabled" => doc.device_password_enabled = Some(flag(value)?),
            "AlphanumericPasswordRequired" => {
                doc.alphanumeric_device_password_required = Some(flag(value)?)
            }
            "AllowSimplePassword" => doc.allow_simple_device_password = Some(flag(value)?),
            "PasswordRecoveryEnabled" => doc.password_recovery_enabled = Some(flag(value)?),
            "MinPasswordLength" => {
                doc.min_device_password_length = Some(OrEmpty(match value {
                    Value::Null => None,
                    value => Some(number(value, 1, 16)?),
                }))
            }
            "MinPasswordComplexCharacters" => {
                doc.min_device_password_complex_characters = Some(number(value, 1, 4)?)
            }
            "MaxPasswordFailedAttempts" => {
                doc.max_device_password_failed_attempts = Some(OrEmpty(if unlimited(value) {
                    None
                } else {
                    Some(number(value, 4, 16)?)
                }))
            }
            "MaxInactivityTimeLock" => {
                doc.max_inactivity_time_device_lock = Some(OrEmpty(
                    timespan(value, SECONDS_PER_MINUTE, SECONDS_PER_HOUR)?
                        .and_then(|seconds| u32::try_from(seconds).ok()),
                ))
            }
            "PasswordExpiration" => {
                doc.device_password_expiration = Some(OrEmpty(
                    timespan(value, SECONDS_PER_DAY, 730 * SECONDS_PER_DAY)?
                        .and_then(|seconds| u32::try_from(seconds / SECONDS_PER_DAY).ok()),
                ))
            }
            "PasswordHistory" => doc.device_password_history = Some(number(value, 0, 50)?),

            "RequireStorageCardEncryption" => *encrypt_storage = flag(value)?,
            "RequireDeviceEncryption" | "DeviceEncryptionEnabled" => {
                *encrypt_device |= flag(value)?
            }

            "AllowStorageCard" => doc.allow_storage_card = Some(flag(value)?),
            "AllowCamera" => doc.allow_camera = Some(flag(value)?),
            "AllowUnsignedApplications" => doc.allow_unsigned_applications = Some(flag(value)?),
            "AllowUnsignedInstallationPackages" => {
                doc.allow_unsigned_installation_packages = Some(flag(value)?)
            }
            "AllowWiFi" => doc.allow_wi_fi = Some(flag(value)?),
            "AllowTextMessaging" => doc.allow_text_messaging = Some(flag(value)?),
            "AllowPOPIMAPEmail" => doc.allow_popimap_email = Some(flag(value)?),
            "AllowBluetooth" => {
                doc.allow_bluetooth = Some(choice(
                    value,
                    &[("Disable", 0), ("HandsfreeOnly", 1), ("Allow", 2)],
                )?)
            }
            "AllowIrDA" => doc.allow_ir_da = Some(flag(value)?),
            "RequireManualSyncWhenRoaming" => {
                doc.require_manual_sync_when_roaming = Some(flag(value)?)
            }
            "AllowDesktopSync" => doc.allow_desktop_sync = Some(flag(value)?),
            "AllowBrowser" => doc.allow_browser = Some(flag(value)?),
            "AllowConsumerEmail" => doc.allow_consumer_email = Some(flag(value)?),
            "AllowRemoteDesktop" => doc.allow_remote_desktop = Some(flag(value)?),
            "AllowInternetSharing" => doc.allow_internet_sharing = Some(flag(value)?),
            "UnapprovedInROMApplicationList" => {
                doc.unapproved_in_rom_application_list = Some(List(names(value)?))
            }
            "ApprovedApplicationList" => doc.approved_application_list = Some(List(names(value)?)),

            "AttachmentsEnabled" => {
                self.attachments_enabled = flag(value)?;
                doc.attachments_enabled = Some(self.attachments_enabled);
            }
            "MaxAttachmentSize" => {
                self.max_attachment_size =
                    bytes(value, MAX_ATTACHMENT_SIZE)?.and_then(|size| u32::try_from(size).ok());
                doc.max_attachment_size = Some(OrEmpty(self.max_attachment_size));
            }
            "AllowHTMLEmail" => doc.allow_html_email = Some(flag(value)?),
            "MaxEmailAgeFilter" => {
                let (filter, days) = choice(
                    value,
                    &[
                        ("All", (0, None)),
                        ("OneDay", (1, Some(1))),
                        ("ThreeDays", (2, Some(3))),
                        ("OneWeek", (3, Some(7))),
                        ("TwoWeeks", (4, Some(14))),
                        ("OneMonth", (5, Some(30))),
                    ],
                )?;
                doc.max_email_age_filter = Some(filter);
                self.email_age_days = days;
            }
            "MaxCalendarAgeFilter" => {
                let (filter, days) = choice(
                    value,
                    &[
                        ("All", (0, None)),
                        ("TwoWeeks", (4, Some(14))),
                        ("OneMonth", (5, Some(30))),
                        ("ThreeMonths", (6, Some(90))),
                        ("SixMonths", (7, Some(180))),
                    ],
                )?;
                doc.max_calendar_age_filter = Some(filter);
                self.calendar_age_days = days;
            }
            "MaxEmailBodyTruncationSize" => {
                doc.max_email_body_truncation_size = Some(kilobytes(value)?)
            }
            "MaxEmailHTMLBodyTruncationSize" => {
                doc.max_email_html_body_truncation_size = Some(kilobytes(value)?)
            }

            "RequireSignedSMIMEMessages" => doc.require_signed_smime_messages = Some(flag(value)?),
            "RequireEncryptedSMIMEMessages" => {
                doc.require_encrypted_smime_messages = Some(flag(value)?)
            }
            "RequireSignedSMIMEAlgorithm" => {
                doc.require_signed_smime_algorithm =
                    Some(choice(value, &[("SHA1", 0), ("MD5", 1)])?)
            }
            "RequireEncryptionSMIMEAlgorithm" => {
                doc.require_encryption_smime_algorithm = Some(choice(
                    value,
                    &[
                        ("TripleDES", 0),
                        ("DES", 1),
                        ("RC2128bit", 2),
                        ("RC264bit", 3),
                        ("RC240bit", 4),
                    ],
                )?)
            }
            "AllowSMIMEEncryptionAlgorithmNegotiation" => {
                doc.allow_smime_encryption_algorithm_negotiation = Some(choice(
                    value,
                    &[
                        ("BlockNegotiation", 0),
                        ("OnlyStrongAlgorithmNegotiation", 1),
                        ("AllowAnyAlgorithmNegotiation", 2),
                    ],
                )?)
            }
            "AllowSMIMESoftCerts" => doc.allow_smime_soft_certs = Some(flag(value)?),
            _ => return Err("unknown setting".to_string()),
        }
        Ok(())
    }
}

fn flag(value: &Value) -> Result<bool, String> {
    value
        .as_bool()
        .ok_or_else(|| "expected true or false".to_string())
}

fn number<T: TryFrom<u64>>(value: &Value, min: u64, max: u64) -> Result<T, String> {
    value
        .as_u64()
        .filter(|number| (min..=max).contains(number))
        .and_then(|number| T::try_from(number).ok())
        .ok_or_else(|| format!("expected a number from {min} to {max}"))
}

fn unlimited(value: &Value) -> bool {
    value
        .as_str()
        .is_some_and(|value| value.eq_ignore_ascii_case("Unlimited"))
}

fn choice<T: Copy>(value: &Value, choices: &[(&str, T)]) -> Result<T, String> {
    let text = value.as_str().unwrap_or_default();
    choices
        .iter()
        .find(|(name, _)| name.eq_ignore_ascii_case(text))
        .map(|(_, choice)| *choice)
        .ok_or_else(|| {
            let names = choices.iter().map(|(name, _)| *name).collect::<Vec<_>>();
            format!("expected one of {}", names.join(", "))
        })
}

fn names(value: &Value) -> Result<Vec<Cow<'static, str>>, String> {
    value
        .as_array()
        .and_then(|values| {
            values
                .iter()
                .map(|value| value.as_str().map(|value| Cow::Owned(value.to_string())))
                .collect()
        })
        .ok_or_else(|| "expected a list of strings".to_string())
}

/// Seconds of an Exchange time span, `[days.]hours:minutes:seconds`.
fn timespan(value: &Value, min: u64, max: u64) -> Result<Option<u64>, String> {
    if unlimited(value) {
        return Ok(None);
    }
    value
        .as_str()
        .and_then(parse_timespan)
        .filter(|seconds| (min..=max).contains(seconds))
        .map(Some)
        .ok_or_else(|| {
            format!(
                "expected \"Unlimited\" or [days.]hh:mm:ss from {min} to {max} seconds in total"
            )
        })
}

fn parse_timespan(text: &str) -> Option<u64> {
    let (days, time) = match text.trim().split_once('.') {
        Some((days, time)) => (days.parse::<u64>().ok()?, time),
        None => (0, text.trim()),
    };
    let mut parts = time.split(':').map(|part| part.parse::<u64>().ok());
    let (hours, minutes, seconds) = (parts.next()??, parts.next()??, parts.next()??);
    if parts.next().is_some() || hours > 23 || minutes > 59 || seconds > 59 {
        return None;
    }
    days.checked_mul(SECONDS_PER_DAY)?
        .checked_add(hours * SECONDS_PER_HOUR + minutes * SECONDS_PER_MINUTE + seconds)
}

/// Bytes of an Exchange size, a plain number or one with a KB, MB or GB suffix.
fn bytes(value: &Value, max: u64) -> Result<Option<u64>, String> {
    if unlimited(value) {
        return Ok(None);
    }
    value
        .as_u64()
        .or_else(|| value.as_str().and_then(parse_bytes))
        .filter(|size| *size <= max)
        .map(Some)
        .ok_or_else(|| {
            format!("expected \"Unlimited\" or a size such as \"10MB\", at most {max} bytes")
        })
}

fn parse_bytes(text: &str) -> Option<u64> {
    let text = text.trim();
    let digits = text
        .find(|ch: char| !ch.is_ascii_digit())
        .unwrap_or(text.len());
    let (number, unit) = text.split_at(digits);
    let factor = match unit.trim().to_ascii_uppercase().as_str() {
        "" | "B" => 1,
        "KB" => BYTES_PER_KB,
        "MB" => BYTES_PER_KB * BYTES_PER_KB,
        "GB" => BYTES_PER_KB * BYTES_PER_KB * BYTES_PER_KB,
        _ => return None,
    };
    number.parse::<u64>().ok()?.checked_mul(factor)
}

/// The protocol counts truncation sizes in KB and writes "unlimited" as -1.
fn kilobytes(value: &Value) -> Result<i32, String> {
    Ok(bytes(value, u64::from(u32::MAX >> 1))?
        .and_then(|size| i32::try_from(size.div_ceil(BYTES_PER_KB)).ok())
        .unwrap_or(-1))
}

#[cfg(test)]
mod policy_tests {
    use super::*;

    const NOW: u64 = 1_800_000_000;

    fn set(text: &str) -> PolicySet {
        PolicySet::parse(text).unwrap()
    }

    fn policy(settings: &str) -> Arc<DevicePolicy> {
        set(&format!(r#"{{"Policies":[{{"Name":"P"{settings}}}]}}"#)).default
    }

    #[test]
    fn example_file_is_valid() {
        let set = set(include_str!(
            "../../../../resources/exchange/eas-policy.example.json"
        ));
        assert_eq!(set.default.name, "Default");
        let strict = set.select(&["Chef@example.com".to_string()]);
        assert_eq!(strict.name, "Strict");
        assert_eq!(
            strict.doc.max_inactivity_time_device_lock,
            Some(OrEmpty(Some(300)))
        );
        assert_eq!(set.select(&["x@example.com".to_string()]).name, "Default");
    }

    #[test]
    fn own_address_wins_over_group() {
        let set = set(
            r#"{"Policies":[{"Name":"A","IsDefault":true},{"Name":"B"},{"Name":"C"}],
                "Assignments":{"group@x.org":"B","user@x.org":"C"}}"#,
        );
        let addresses = ["user@x.org".to_string(), "group@x.org".to_string()];
        assert_eq!(set.select(&addresses).name, "C");
        assert_eq!(set.select(&addresses[1..]).name, "B");
    }

    #[test]
    fn invalid_files_are_refused() {
        for text in [
            "",
            "{}",
            r#"{"Policies":[]}"#,
            r#"{"Policies":[{}]}"#,
            r#"{"Policies":[{"Name":"A"},{"Name":"B"}]}"#,
            r#"{"Policies":[{"Name":"A","IsDefault":true},{"Name":"B","IsDefault":true}]}"#,
            r#"{"Policies":[{"Name":"A","IsDefault":true},{"Name":"A"}]}"#,
            r#"{"Policies":[{"Name":"A","PasswordEnable":true}]}"#,
            r#"{"Policies":[{"Name":"A","PasswordEnabled":"yes"}]}"#,
            r#"{"Policies":[{"Name":"A","MinPasswordLength":17}]}"#,
            r#"{"Policies":[{"Name":"A","MaxInactivityTimeLock":"02:00:00"}]}"#,
            r#"{"Policies":[{"Name":"A","MaxEmailAgeFilter":"SixMonths"}]}"#,
            r#"{"Policies":[{"Name":"A","MaxAttachmentSize":"10XB"}]}"#,
            r#"{"Policies":[{"Name":"A"}],"Assignments":{"a@x.org":"B"}}"#,
            r#"{"Policies":[{"Name":"A"}],"Assignment":{}}"#,
        ] {
            assert!(PolicySet::parse(text).is_err(), "{text}");
        }
    }

    #[test]
    fn units_are_converted() {
        let policy = policy(
            r#","PasswordExpiration":"90.00:00:00","MaxAttachmentSize":"10MB",
               "MaxEmailBodyTruncationSize":"5KB","MaxEmailHTMLBodyTruncationSize":1025,
               "MaxPasswordFailedAttempts":"Unlimited","MaxInactivityTimeLock":"00:15:00""#,
        );
        assert_eq!(
            policy.doc.device_password_expiration,
            Some(OrEmpty(Some(90)))
        );
        assert_eq!(policy.max_attachment_size, Some(10 * 1024 * 1024));
        assert_eq!(policy.doc.max_email_body_truncation_size, Some(5));
        assert_eq!(policy.doc.max_email_html_body_truncation_size, Some(2));
        assert_eq!(
            policy.doc.max_device_password_failed_attempts,
            Some(OrEmpty(None))
        );
        assert_eq!(
            policy.doc.max_inactivity_time_device_lock,
            Some(OrEmpty(Some(900)))
        );
    }

    #[test]
    fn keys_follow_the_policy() {
        let old = policy("");
        let new = policy(r#","PasswordEnabled":true"#);
        let temporary = old.temporary_key(NOW);
        assert_eq!(
            old.acknowledge(ACK_SUCCESS, Some(temporary), NOW),
            Acknowledgement::Accept
        );
        assert_eq!(
            new.acknowledge(ACK_SUCCESS, Some(temporary), NOW),
            Acknowledgement::WrongKey
        );
        let key = old.permanent_key(NOW);
        assert_eq!(old.judge(Some(key), key, NOW), Verdict::Allow);
        assert_eq!(
            new.judge(Some(key), key, NOW),
            Verdict::Refuse(CommonStatus::POLICY_REFRESH)
        );
        assert_eq!(
            old.judge(Some(key), key ^ 1, NOW),
            Verdict::Refuse(CommonStatus::INVALID_POLICY_KEY)
        );
        assert_eq!(
            old.judge(Some(temporary), key, NOW),
            Verdict::Refuse(CommonStatus::INVALID_POLICY_KEY)
        );
    }

    #[test]
    fn refresh_interval_expires_keys() {
        let policy = policy(r#","DevicePolicyRefreshInterval":"1.00:00:00""#);
        let start = NOW / SECONDS_PER_DAY * SECONDS_PER_DAY;
        let key = policy.permanent_key(start);
        assert_eq!(
            policy.judge(Some(key), key, start + SECONDS_PER_DAY - 1),
            Verdict::Allow
        );
        assert_eq!(
            policy.judge(Some(key), key, start + SECONDS_PER_DAY),
            Verdict::Refuse(CommonStatus::POLICY_REFRESH)
        );
    }

    #[test]
    fn non_provisionable_devices() {
        let lenient = policy("");
        let strict = policy(r#","AllowNonProvisionableDevices":false"#);
        let refuse = Verdict::Refuse(CommonStatus::DEVICE_NOT_PROVISIONED);
        assert_eq!(lenient.judge(None, 0, NOW), Verdict::Challenge);
        assert_eq!(lenient.judge(None, CHALLENGED_KEY, NOW), Verdict::Allow);
        assert_eq!(lenient.judge(Some(0), CHALLENGED_KEY, NOW), refuse);
        assert_eq!(strict.judge(None, 0, NOW), refuse);
        assert_eq!(strict.judge(None, CHALLENGED_KEY, NOW), refuse);
        assert_ne!(strict.judge(Some(1), CHALLENGED_KEY, NOW), Verdict::Allow);

        let key = Some(strict.temporary_key(NOW));
        for status in [ACK_PARTIAL, ACK_NOT_APPLIED] {
            assert_eq!(
                lenient.acknowledge(status, key, NOW),
                Acknowledgement::Accept
            );
            assert_eq!(
                strict.acknowledge(status, key, NOW),
                Acknowledgement::Refuse(CommonStatus::DEVICE_NOT_FULLY_PROVISIONABLE)
            );
        }
        assert_eq!(
            lenient.acknowledge(ACK_EXTERNALLY_MANAGED, key, NOW),
            Acknowledgement::Refuse(CommonStatus::EXTERNALLY_MANAGED_DEVICES_NOT_ALLOWED)
        );
    }

    #[test]
    fn age_filters_apply_per_class() {
        let lookup = PolicyLookup::Active(policy(
            r#","MaxEmailAgeFilter":"OneWeek","MaxCalendarAgeFilter":"SixMonths""#,
        ));
        let age = |cutoff: Option<u64>| (now() - cutoff.unwrap()).div_ceil(SECONDS_PER_DAY);
        assert!(age(lookup.class_cutoff(Class::Email, None)) <= 8);
        assert!(age(lookup.class_cutoff(Class::Calendar, None)) >= 180);
        assert_eq!(lookup.class_cutoff(Class::Contacts, None), None);
        let recent = Some(now() - SECONDS_PER_DAY);
        assert_eq!(lookup.class_cutoff(Class::Email, recent), recent);
        assert_eq!(PolicyLookup::Off.class_cutoff(Class::Email, None), None);
    }

    #[test]
    fn a_broken_file_keeps_the_last_policies() {
        let path = std::env::temp_dir().join(format!("eas-policy-{}.json", std::process::id()));
        let mut file = LoadedFile::default();
        assert!(file.refresh(&path).is_none());
        std::fs::write(&path, r#"{"Policies":[{"Name":"A"}]}"#).unwrap();
        file.checked = None;
        assert_eq!(file.refresh(&path).unwrap().default.name, "A");
        std::fs::write(&path, "{").unwrap();
        file.checked = None;
        assert_eq!(file.refresh(&path).unwrap().default.name, "A");
        std::fs::remove_file(&path).unwrap();
    }
}
