//! Secondary-device QR linking workflow.
//!
//! Port of Kotlin `LinkingManager.kt`:
//! - Opens provisioning WebSockets and rotates expiring QR codes (up to 20 codes / ~30 min)
//! - Decrypts `ProvisionEnvelope` -> `ProvisionMessage`
//! - Generates credentials, ACI/PNI registration IDs, Curve25519 signed prekeys, and
//!   post-quantum ML-KEM-1024 last-resort prekeys
//! - Registers via `PUT /v1/devices/link` and commits the full account state in one atomic
//!   SQLite transaction (clearing stale per-device protocol tables while keeping messages).

use std::time::{SystemTime, UNIX_EPOCH};

use base64::Engine as _;
use base64::engine::general_purpose::{STANDARD as BASE64, STANDARD_NO_PAD as BASE64_NO_PAD};
use http::StatusCode;
use libsignal_account_keys::AccountEntropyPool;
use libsignal_core::{Aci, DeviceId, Pni, ServiceId};
use libsignal_net::chat::ChatConnection;
use libsignal_net::chat::server_requests::ProvisioningEvent;
use libsignal_protocol::{
    GenericSignedPreKey as _, IdentityKey, IdentityKeyPair, KeyPair, KyberPreKeyId,
    KyberPreKeyRecord, PrivateKey, SignedPreKeyId, SignedPreKeyRecord, Timestamp, kem,
};
use prost::Message as _;
use rand::{Rng as _, RngCore as _};
use still_signal::SignalError;
use still_signal::cipher::{parse_aci, parse_pni};
use still_signal::proto::signalservice::{ProvisionEnvelope, ProvisionMessage};
use still_signal::provisioning::{
    DeviceAttributes, DeviceCapabilities, KyberPreKeyEntity, RegisterSecondaryRequest,
    SignedPreKeyEntity, build_link_uri, decrypt_device_name, decrypt_provision_envelope,
    encrypt_device_name, encrypt_provision_envelope, fetch_linked_devices, fetch_provisioning_code,
    parse_link_uri, register_secondary_device, remove_linked_device, send_provisioning_message,
    wait_for_linked_device,
};
use still_signal::transport::SignalTransport;
use still_store::account::{AccountDao, keys};
use still_store::{AccountKind, PreKeyDao, StillStore};
use zeroize::Zeroizing;

use crate::Result;
use crate::platform::LinkState;

/// Matches Signal `Medium.MAX_VALUE` (`0xFFFFFF`).
pub const PREKEY_MAXIMUM_ID: u32 = 0x00FF_FFFF;
const MAX_CODES: usize = 20;

fn now_millis() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

/// Cryptographic materials prepared from a decrypted [`ProvisionMessage`] prior to
/// `PUT /v1/devices/link` and local DB commit.
pub struct PreparedSecondaryLink {
    pub aci: Aci,
    pub pni: Option<Pni>,
    pub number: Option<String>,
    pub aci_identity: IdentityKeyPair,
    pub pni_identity: Option<IdentityKeyPair>,
    pub profile_key: Zeroizing<Vec<u8>>,
    pub password: Zeroizing<String>,
    pub encrypted_device_name: String,
    pub account_entropy_pool: Option<Zeroizing<String>>,
    pub media_root_backup_key: Option<Zeroizing<Vec<u8>>>,
    pub auth_credential_salt: Option<Zeroizing<Vec<u8>>>,
    pub ephemeral_backup_key: Option<Zeroizing<Vec<u8>>>,
    pub read_receipts: Option<bool>,
    pub aci_registration_id: u32,
    pub pni_registration_id: u32,
    pub aci_signed_id: u32,
    pub aci_kyber_id: u32,
    pub aci_signed: SignedPreKeyRecord,
    pub aci_kyber: KyberPreKeyRecord,
    pub pni_signed_id: u32,
    pub pni_kyber_id: u32,
    pub pni_signed: Option<SignedPreKeyRecord>,
    pub pni_kyber: Option<KyberPreKeyRecord>,
    pub request: RegisterSecondaryRequest,
}

/// Runs the full secondary-device linking flow, reporting [`LinkState`] updates via `on_state`.
pub async fn link_secondary_device<F>(
    transport: &SignalTransport,
    store: &StillStore,
    device_name: &str,
    mut on_state: F,
) where
    F: FnMut(LinkState),
{
    on_state(LinkState::Connecting);

    for _ in 0..MAX_CODES {
        let secondary_identity = {
            let mut rng = rand::rng();
            IdentityKeyPair::generate(&mut rng)
        };

        let (conn, mut events) = match transport.connect_provisioning().await {
            Ok(pair) => pair,
            Err(e) => {
                log::warn!("Provisioning connect failed: {e}");
                on_state(LinkState::Failed(format!("Could not reach Signal: {e}")));
                return;
            }
        };

        let mut code_shown = false;
        let mut approval: Option<ProvisionMessage> = None;
        let mut fatal_failure: Option<String> = None;

        while let Some(evt) = events.recv().await {
            match evt {
                ProvisioningEvent::ReceivedAddress { address, send_ack } => {
                    let _ = send_ack(StatusCode::OK);
                    let url = build_link_uri(&address, secondary_identity.public_key(), true);
                    log::info!("Provisioning QR code issued");
                    code_shown = true;
                    on_state(LinkState::ShowCode(url));
                }
                ProvisioningEvent::ReceivedEnvelope { envelope, send_ack } => {
                    let _ = send_ack(StatusCode::OK);
                    log::info!("Provisioning approval received");
                    match ProvisionEnvelope::decode(envelope)
                        .map_err(SignalError::from)
                        .and_then(|env| decrypt_provision_envelope(&secondary_identity, &env))
                    {
                        Ok(msg) => approval = Some(msg),
                        Err(_) => {
                            fatal_failure = Some("Could not read the linking message".to_owned());
                        }
                    }
                    break;
                }
                ProvisioningEvent::Stopped(cause) => {
                    log::warn!("Provisioning socket ended: {cause:?}");
                    if !code_shown {
                        fatal_failure = Some(format!("Provisioning interrupted: {cause:?}"));
                    }
                    break;
                }
                ProvisioningEvent::ServerTimestamp(_) => {}
            }
        }

        conn.disconnect().await;

        if let Some(reason) = fatal_failure {
            on_state(LinkState::Failed(reason));
            return;
        }

        if let Some(msg) = approval {
            on_state(LinkState::Registering);
            match register_and_commit(transport, store, &msg, device_name).await {
                Ok(device_id) => {
                    log::info!("Linked as device {device_id}");
                    on_state(LinkState::Linked);
                }
                Err(e) => {
                    log::warn!("Secondary device registration failed: {e}");
                    on_state(LinkState::Failed(e.to_string()));
                }
            }
            return;
        }
        // Otherwise code expired after ~90s; rotate to a fresh code.
    }

    on_state(LinkState::Failed(
        "No approval arrived from Signal.".to_owned(),
    ));
}

async fn register_and_commit(
    transport: &SignalTransport,
    store: &StillStore,
    msg: &ProvisionMessage,
    device_name: &str,
) -> Result<u32> {
    let prepared = prepare_secondary_link(msg, device_name)?;
    let device_id = register_secondary_device(
        transport,
        prepared.aci,
        &prepared.password,
        &prepared.request,
    )
    .await?;
    commit_secondary_link(store, &prepared, device_id)?;
    Ok(device_id)
}

/// Validates a decrypted [`ProvisionMessage`] and generates all local keys and the
/// `PUT /v1/devices/link` request payload.
pub fn prepare_secondary_link(
    msg: &ProvisionMessage,
    device_name: &str,
) -> Result<PreparedSecondaryLink> {
    let aci = parse_aci(msg.aci.as_deref(), msg.aci_binary.as_deref())
        .ok_or(SignalError::InvalidEnvelope("linking message missing ACI"))?;
    let number = msg.number.clone().filter(|s| !s.is_empty());
    let pni = if number.is_some() {
        Some(
            parse_pni(msg.pni.as_deref(), msg.pni_binary.as_deref())
                .ok_or(SignalError::InvalidEnvelope("linking message missing PNI"))?,
        )
    } else {
        parse_pni(msg.pni.as_deref(), msg.pni_binary.as_deref())
    };

    let aci_identity = parse_identity(
        msg.aci_identity_key_public.as_deref(),
        msg.aci_identity_key_private.as_deref(),
    )?
    .ok_or(SignalError::InvalidEnvelope(
        "linking message missing ACI identity key",
    ))?;

    let pni_identity = if pni.is_some() {
        parse_identity(
            msg.pni_identity_key_public.as_deref(),
            msg.pni_identity_key_private.as_deref(),
        )?
    } else {
        None
    };

    let verification_code = msg
        .provisioning_code
        .clone()
        .filter(|s| !s.is_empty())
        .ok_or(SignalError::InvalidEnvelope(
            "linking message missing provisioning code",
        ))?;

    let mut rng = rand::rng();
    let profile_key = match msg.profile_key.as_deref() {
        Some(b) if b.len() == 32 => Zeroizing::new(b.to_vec()),
        _ => {
            let mut pk = vec![0u8; 32];
            rand::RngCore::fill_bytes(&mut rng, &mut pk);
            Zeroizing::new(pk)
        }
    };

    let mut raw_pw = Zeroizing::new([0u8; 18]);
    rand::RngCore::fill_bytes(&mut rng, &mut *raw_pw);
    let password = Zeroizing::new(BASE64.encode(*raw_pw));

    let encrypted_device_name =
        BASE64_NO_PAD.encode(encrypt_device_name(device_name.as_bytes(), &aci_identity)?);

    let aci_registration_id = rng.random_range(1u32..=16_380);
    let pni_registration_id = rng.random_range(1u32..=16_380);
    let aci_signed_id = rng.random_range(1u32..PREKEY_MAXIMUM_ID);
    let aci_kyber_id = rng.random_range(1u32..PREKEY_MAXIMUM_ID);
    let pni_signed_id = rng.random_range(1u32..PREKEY_MAXIMUM_ID);
    let pni_kyber_id = rng.random_range(1u32..PREKEY_MAXIMUM_ID);

    let aci_signed = generate_signed_prekey(aci_signed_id, aci_identity.private_key())?;
    let aci_kyber = generate_kyber_prekey(aci_kyber_id, aci_identity.private_key())?;

    let (pni_signed, pni_kyber) = match pni_identity.as_ref() {
        Some(id) => (
            Some(generate_signed_prekey(pni_signed_id, id.private_key())?),
            Some(generate_kyber_prekey(pni_kyber_id, id.private_key())?),
        ),
        None => (None, None),
    };

    let request = RegisterSecondaryRequest {
        verification_code,
        account_attributes: DeviceAttributes {
            fetches_messages: true,
            registration_id: aci_registration_id,
            pni_registration_id: pni_identity.as_ref().map(|_| pni_registration_id),
            name: encrypted_device_name.clone(),
            capabilities: DeviceCapabilities::default(),
        },
        aci_signed_pre_key: SignedPreKeyEntity::from_record(&aci_signed)?,
        pni_signed_pre_key: pni_signed
            .as_ref()
            .map(SignedPreKeyEntity::from_record)
            .transpose()?,
        aci_pq_last_resort_pre_key: KyberPreKeyEntity::from_record(&aci_kyber)?,
        pni_pq_last_resort_pre_key: pni_kyber
            .as_ref()
            .map(KyberPreKeyEntity::from_record)
            .transpose()?,
    };

    Ok(PreparedSecondaryLink {
        aci,
        pni,
        number,
        aci_identity,
        pni_identity,
        profile_key,
        password,
        encrypted_device_name,
        account_entropy_pool: msg
            .account_entropy_pool
            .clone()
            .filter(|s| !s.is_empty())
            .map(Zeroizing::new),
        media_root_backup_key: msg
            .media_root_backup_key
            .clone()
            .filter(|b| !b.is_empty())
            .map(Zeroizing::new),
        auth_credential_salt: msg
            .auth_credential_salt
            .clone()
            .filter(|b| !b.is_empty())
            .map(Zeroizing::new),
        ephemeral_backup_key: msg
            .ephemeral_backup_key
            .clone()
            .filter(|b| !b.is_empty())
            .map(Zeroizing::new),
        read_receipts: msg.read_receipts,
        aci_registration_id,
        pni_registration_id,
        aci_signed_id,
        aci_kyber_id,
        aci_signed,
        aci_kyber,
        pni_signed_id,
        pni_kyber_id,
        pni_signed,
        pni_kyber,
        request,
    })
}

/// Atomically persists a newly linked secondary device into the encrypted SQLite store,
/// clearing any stale sessions/prekeys from an earlier link while preserving chat history.
pub fn commit_secondary_link(
    store: &StillStore,
    prepared: &PreparedSecondaryLink,
    device_id: u32,
) -> Result<()> {
    let next_id = |id: u32| {
        let next = (id + 1) % PREKEY_MAXIMUM_ID;
        if next == 0 { 1 } else { next }
    };

    store.transaction(|conn| {
        let acct = AccountDao::new(conn);
        let prekeys = PreKeyDao::new(conn);
        acct.clear_device_protocol_tables()?;
        acct.remove(keys::STORAGE_VERSION)?;
        acct.remove(keys::CONTACTS_REQUESTED_AT)?;

        acct.put_str(keys::ACI, &prepared.aci.service_id_string())?;
        if let Some(pni) = prepared.pni {
            acct.put_str(keys::PNI, &pni.service_id_string())?;
        } else {
            acct.remove(keys::PNI)?;
        }
        if let Some(num) = prepared.number.as_deref() {
            acct.put_str(keys::NUMBER, num)?;
        } else {
            acct.remove(keys::NUMBER)?;
        }
        acct.put_str(keys::PASSWORD, &prepared.password)?;
        acct.put_str(keys::DEVICE_NAME, &prepared.encrypted_device_name)?;
        acct.put_bytes(keys::PROFILE_KEY, &prepared.profile_key)?;

        if let Some(pool) = prepared.account_entropy_pool.as_ref() {
            acct.put_str(keys::ACCOUNT_ENTROPY_POOL, pool)?;
        } else {
            acct.remove(keys::ACCOUNT_ENTROPY_POOL)?;
        }
        if let Some(mrbk) = prepared.media_root_backup_key.as_ref() {
            acct.put_bytes(keys::MEDIA_ROOT_BACKUP_KEY, mrbk)?;
        } else {
            acct.remove(keys::MEDIA_ROOT_BACKUP_KEY)?;
        }
        if let Some(salt) = prepared.auth_credential_salt.as_ref() {
            acct.put_bytes(keys::AUTH_CREDENTIAL_SALT, salt)?;
        } else {
            acct.remove(keys::AUTH_CREDENTIAL_SALT)?;
        }
        if let Some(rr) = prepared.read_receipts {
            acct.put_str(keys::READ_RECEIPTS, if rr { "true" } else { "false" })?;
        } else {
            acct.remove(keys::READ_RECEIPTS)?;
        }
        if let Some(ebk) = prepared.ephemeral_backup_key.as_ref() {
            acct.put_bytes(keys::HISTORY_EPHEMERAL_KEY, ebk)?;
        } else {
            acct.remove(keys::HISTORY_EPHEMERAL_KEY)?;
        }

        acct.set_identity_key_pair(AccountKind::Aci, &prepared.aci_identity)?;
        if let Some(pni_id) = prepared.pni_identity.as_ref() {
            acct.set_identity_key_pair(AccountKind::Pni, pni_id)?;
        } else {
            acct.remove(keys::PNI_IDENTITY_PUBLIC)?;
            acct.remove(keys::PNI_IDENTITY_PRIVATE)?;
        }

        acct.set_registration_id(AccountKind::Aci, prepared.aci_registration_id)?;
        acct.set_registration_id(AccountKind::Pni, prepared.pni_registration_id)?;

        acct.put_u32(keys::ACI_ACTIVE_SIGNED_PREKEY_ID, prepared.aci_signed_id)?;
        acct.put_u32(
            keys::ACI_NEXT_SIGNED_PREKEY_ID,
            next_id(prepared.aci_signed_id),
        )?;
        acct.put_u32(keys::ACI_LAST_RESORT_KYBER_PREKEY_ID, prepared.aci_kyber_id)?;
        acct.put_u32(
            keys::ACI_NEXT_KYBER_PREKEY_ID,
            next_id(prepared.aci_kyber_id),
        )?;

        if prepared.pni_signed.is_some() {
            acct.put_u32(keys::PNI_ACTIVE_SIGNED_PREKEY_ID, prepared.pni_signed_id)?;
        } else {
            acct.remove(keys::PNI_ACTIVE_SIGNED_PREKEY_ID)?;
        }
        acct.put_u32(
            keys::PNI_NEXT_SIGNED_PREKEY_ID,
            next_id(prepared.pni_signed_id),
        )?;
        if prepared.pni_kyber.is_some() {
            acct.put_u32(keys::PNI_LAST_RESORT_KYBER_PREKEY_ID, prepared.pni_kyber_id)?;
        } else {
            acct.remove(keys::PNI_LAST_RESORT_KYBER_PREKEY_ID)?;
        }
        acct.put_u32(
            keys::PNI_NEXT_KYBER_PREKEY_ID,
            next_id(prepared.pni_kyber_id),
        )?;

        prekeys.put_signed_pre_key(
            AccountKind::Aci,
            SignedPreKeyId::from(prepared.aci_signed_id),
            &prepared.aci_signed,
        )?;
        prekeys.put_kyber_pre_key(
            AccountKind::Aci,
            KyberPreKeyId::from(prepared.aci_kyber_id),
            &prepared.aci_kyber,
            true,
        )?;

        if let (Some(sp), Some(kp)) = (prepared.pni_signed.as_ref(), prepared.pni_kyber.as_ref()) {
            prekeys.put_signed_pre_key(
                AccountKind::Pni,
                SignedPreKeyId::from(prepared.pni_signed_id),
                sp,
            )?;
            prekeys.put_kyber_pre_key(
                AccountKind::Pni,
                KyberPreKeyId::from(prepared.pni_kyber_id),
                kp,
                true,
            )?;
        }

        // Written last inside the same atomic transaction: its presence marks the account linked.
        acct.put_u32(keys::DEVICE_ID, device_id)?;
        Ok(())
    })?;

    Ok(())
}

fn parse_identity(
    public: Option<&[u8]>,
    private: Option<&[u8]>,
) -> std::result::Result<Option<IdentityKeyPair>, SignalError> {
    let (Some(pub_bytes), Some(priv_bytes)) = (public, private) else {
        return Ok(None);
    };
    if pub_bytes.is_empty() || priv_bytes.is_empty() {
        return Ok(None);
    }
    let public_key = IdentityKey::decode(pub_bytes)?;
    let private_key = PrivateKey::deserialize(priv_bytes)?;
    Ok(Some(IdentityKeyPair::new(public_key, private_key)))
}

pub fn generate_signed_prekey(
    id: u32,
    identity_private: &PrivateKey,
) -> std::result::Result<SignedPreKeyRecord, SignalError> {
    let mut rng = rand::rng();
    let pair = KeyPair::generate(&mut rng);
    let sig = identity_private.calculate_signature(&pair.public_key.serialize(), &mut rng)?;
    Ok(SignedPreKeyRecord::new(
        SignedPreKeyId::from(id),
        Timestamp::from_epoch_millis(now_millis()),
        &pair,
        &sig,
    ))
}

pub fn generate_kyber_prekey(
    id: u32,
    identity_private: &PrivateKey,
) -> std::result::Result<KyberPreKeyRecord, SignalError> {
    Ok(KyberPreKeyRecord::generate(
        kem::KeyType::Kyber1024,
        KyberPreKeyId::from(id),
        identity_private,
    )?)
}

// --- Primary-side linked device management & linking Signal Desktop ---

/// One other device attached to this account, as shown on the Linked devices screen.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LinkedDeviceInfo {
    pub id: i32,
    pub name: String,
    pub last_seen: i64,
}

/// Outcome of scanning a `sgnl://linkdevice` QR code from the main device.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LinkDeviceOutcome {
    Linked,
    BadCode,
    LimitReached,
    NotPrimary,
    NotConnected,
    Failed(String),
}

const PRIMARY_DEVICE_ID: u32 = 1;
const DEVICE_LIMIT_STATUS: u16 = 411;
/// How long the primary waits for the new device to register after the envelope is sent.
const LINK_WAIT_SECS: u64 = 20;

/// Fetches all other devices attached to this account and decrypts their names.
pub async fn list_linked_devices(
    auth_ws: &ChatConnection,
    store: &StillStore,
) -> Result<Vec<LinkedDeviceInfo>> {
    let (local_device_id, aci_identity) = store.with_conn(|conn| {
        let acct = AccountDao::new(conn);
        Ok((acct.device_id()?, acct.identity_key_pair(AccountKind::Aci)?))
    })?;
    let Some(identity) = aci_identity else {
        return Err(SignalError::Config("store missing ACI identity").into());
    };
    let remote = fetch_linked_devices(auth_ws).await?;
    let mut out: Vec<LinkedDeviceInfo> = remote
        .into_iter()
        .filter(|d| u32::from(d.id) != local_device_id)
        .map(|d| {
            let name = if d.encrypted_name.is_empty() {
                String::new()
            } else {
                decrypt_device_name(&d.encrypted_name, &identity)
                    .ok()
                    .and_then(|bytes| String::from_utf8(bytes.to_vec()).ok())
                    .unwrap_or_default()
            };
            LinkedDeviceInfo {
                id: i32::from(d.id),
                name,
                last_seen: d.last_seen_ms,
            }
        })
        .collect();
    out.sort_by_key(|d| d.id);
    log::info!("Fetched {} linked device(s)", out.len());
    Ok(out)
}

/// Removes one linked device from the account. Only the primary device may remove others,
/// and device 1 itself is never removed here.
pub async fn unlink_device(
    auth_ws: &ChatConnection,
    store: &StillStore,
    target_device_id: i32,
) -> Result<bool> {
    let local_device_id = store.with_conn(|conn| AccountDao::new(conn).device_id())?;
    if local_device_id != PRIMARY_DEVICE_ID || target_device_id <= PRIMARY_DEVICE_ID as i32 {
        return Ok(false);
    }
    let Ok(dev_u8) = u8::try_from(target_device_id) else {
        return Ok(false);
    };
    let Ok(dev_id) = DeviceId::new(dev_u8) else {
        return Ok(false);
    };
    match remove_linked_device(auth_ws, dev_id).await {
        Ok(()) => Ok(true),
        Err(e) => {
            log::warn!("Removing linked device failed: {e}");
            Ok(false)
        }
    }
}

/// Builds the [`ProvisionMessage`] sent by this primary device to a secondary device.
/// Generates and persists a 32-byte `media_root_backup_key` once if not yet stored.
fn build_primary_provision_message(
    store: &StillStore,
    verification_code: String,
) -> std::result::Result<ProvisionMessage, LinkDeviceOutcome> {
    let state = store.transaction(|conn| {
        let acct = AccountDao::new(conn);
        let device_id = acct.device_id()?;
        let aci_str = acct.aci()?;
        let pni_str = acct.pni()?;
        let number = acct.number()?;
        let aci_id = acct.identity_key_pair(AccountKind::Aci)?;
        let pni_id = acct.identity_key_pair(AccountKind::Pni)?;
        let profile_key = acct.get_bytes(keys::PROFILE_KEY)?;
        let pool = acct.get_secret_string(keys::ACCOUNT_ENTROPY_POOL)?;
        let auth_salt = acct.get_bytes(keys::AUTH_CREDENTIAL_SALT)?;
        let read_receipts = acct
            .get_string(keys::SETTING_READ_RECEIPTS)?
            .map(|v| v != "false")
            .unwrap_or(true);

        // Generated once per account and reused for all future linked devices, matching Signal.
        let media_root = match acct.get_bytes(keys::MEDIA_ROOT_BACKUP_KEY)? {
            Some(bytes) if bytes.len() == 32 => bytes,
            _ => {
                let mut generated = Zeroizing::new(vec![0u8; 32]);
                rand::rng().fill_bytes(&mut generated);
                acct.put_bytes(keys::MEDIA_ROOT_BACKUP_KEY, &generated)?;
                generated
            }
        };

        Ok((
            device_id,
            aci_str,
            pni_str,
            number,
            aci_id,
            pni_id,
            profile_key,
            pool,
            media_root,
            auth_salt,
            read_receipts,
        ))
    });

    let (
        device_id,
        aci_str,
        pni_str,
        number,
        aci_id,
        pni_id,
        profile_key,
        pool,
        media_root,
        auth_salt,
        read_receipts,
    ) = state.map_err(|_| LinkDeviceOutcome::Failed("store".into()))?;

    if device_id != PRIMARY_DEVICE_ID {
        return Err(LinkDeviceOutcome::NotPrimary);
    }
    let Some(aci) = parse_aci(aci_str.as_deref(), None) else {
        return Err(LinkDeviceOutcome::NotPrimary);
    };
    let Some(aci_id) = aci_id else {
        return Err(LinkDeviceOutcome::NotPrimary);
    };
    let Some(profile_key) = profile_key.filter(|k| k.len() == 32) else {
        return Err(LinkDeviceOutcome::NotPrimary);
    };
    let Some(pool) = pool.filter(|p| p.as_str().parse::<AccountEntropyPool>().is_ok()) else {
        return Err(LinkDeviceOutcome::NotPrimary);
    };

    // Match Signal-Android LinkDeviceApi: include phone number + PNI + PNI identity all-or-none.
    let pni_parsed = parse_pni(pni_str.as_deref(), None);
    let complete_pni = match (number, pni_parsed, pni_id) {
        (Some(n), Some(p), Some(id)) => Some((n, p, id)),
        _ => None,
    };

    let aci_priv = Zeroizing::new(aci_id.private_key().serialize().to_vec());
    let (e164, pni_str_out, pni_bin_out, pni_pub_out, pni_priv_out) = match complete_pni {
        Some((n, p, id)) => (
            Some(n),
            Some(p.service_id_string()),
            Some(ServiceId::from(p).raw_uuid().as_bytes().to_vec()),
            Some(id.identity_key().serialize().to_vec()),
            Some(Zeroizing::new(id.private_key().serialize().to_vec()).to_vec()),
        ),
        None => (None, None, None, None, None),
    };

    Ok(ProvisionMessage {
        aci_identity_key_public: Some(aci_id.identity_key().serialize().to_vec()),
        aci_identity_key_private: Some(aci_priv.to_vec()),
        pni_identity_key_public: pni_pub_out,
        pni_identity_key_private: pni_priv_out,
        aci: Some(aci.service_id_string()),
        pni: pni_str_out,
        number: e164,
        provisioning_code: Some(verification_code),
        user_agent: None,
        profile_key: Some(profile_key.to_vec()),
        read_receipts: Some(read_receipts),
        provisioning_version: Some(1),
        ephemeral_backup_key: None,
        account_entropy_pool: Some((*pool).clone()),
        media_root_backup_key: Some(media_root.to_vec()),
        aci_binary: Some(ServiceId::from(aci).raw_uuid().as_bytes().to_vec()),
        pni_binary: pni_bin_out,
        auth_credential_salt: auth_salt.map(|s| s.to_vec()),
    })
}

/// Links another device (e.g. Signal Desktop) to this account by sending an encrypted
/// `ProvisionEnvelope` from this phone as the account's primary device.
pub async fn link_other_device(
    auth_ws: &ChatConnection,
    store: &StillStore,
    qr_text: &str,
) -> LinkDeviceOutcome {
    let Ok((device_identifier, device_pub_key)) = parse_link_uri(qr_text) else {
        return LinkDeviceOutcome::BadCode;
    };

    // Validate primary device eligibility before making a network call.
    if let Err(outcome) = build_primary_provision_message(store, String::new()) {
        return outcome;
    }

    let provisioning = match fetch_provisioning_code(auth_ws).await {
        Ok(code) => code,
        Err(SignalError::HttpStatus { status, .. }) if status == DEVICE_LIMIT_STATUS => {
            return LinkDeviceOutcome::LimitReached;
        }
        Err(SignalError::HttpStatus { status, .. }) => {
            return LinkDeviceOutcome::Failed(format!("code {status}"));
        }
        Err(_) => return LinkDeviceOutcome::Failed("network".into()),
    };

    let msg = match build_primary_provision_message(store, provisioning.code) {
        Ok(m) => m,
        Err(outcome) => return outcome,
    };

    let envelope = match encrypt_provision_envelope(&device_pub_key, &msg) {
        Ok(env) => env,
        Err(_) => return LinkDeviceOutcome::BadCode,
    };

    match send_provisioning_message(auth_ws, &device_identifier, &envelope).await {
        Ok(()) => {
            // The message is only half of it: the new device still has to register. Waiting
            // here means the device list is already up to date when the screen returns.
            if let Some(token) = provisioning.token_identifier.as_deref() {
                match wait_for_linked_device(auth_ws, token, LINK_WAIT_SECS).await {
                    Ok(true) => log::info!("New device finished linking"),
                    Ok(false) => {
                        log::info!("New device did not finish linking before the wait ended")
                    }
                    Err(e) => log::warn!("Waiting for the new device failed: {e}"),
                }
            }
            LinkDeviceOutcome::Linked
        }
        Err(SignalError::HttpStatus { status, .. }) if status == DEVICE_LIMIT_STATUS => {
            LinkDeviceOutcome::LimitReached
        }
        Err(SignalError::HttpStatus { status, .. }) => {
            LinkDeviceOutcome::Failed(format!("code {status}"))
        }
        Err(_) => LinkDeviceOutcome::Failed("network".into()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use still_store::DB_KEY_LEN;

    #[test]
    fn primary_provision_message_roundtrips_and_persists_media_root_key() {
        let mut suffix = [0u8; 8];
        rand::rng().fill_bytes(&mut suffix);
        let path =
            std::env::temp_dir().join(format!("still_link_primary_{}.db", hex::encode(suffix)));
        let mut db_key = [0u8; DB_KEY_LEN];
        rand::rng().fill_bytes(&mut db_key);
        let store = StillStore::open(&path, &db_key).unwrap();

        let mut rng = rand::rng();
        let aci_id = IdentityKeyPair::generate(&mut rng);
        let pni_id = IdentityKeyPair::generate(&mut rng);
        let secondary = IdentityKeyPair::generate(&mut rng);
        let pool = AccountEntropyPool::generate(&mut rng).to_string();
        let mut profile_key = [0u8; 32];
        rng.fill_bytes(&mut profile_key);
        let mut salt = [0u8; 16];
        rng.fill_bytes(&mut salt);

        store
            .transaction(|conn| {
                let acct = AccountDao::new(conn);
                acct.put_u32(keys::DEVICE_ID, 1)?;
                acct.put_str(keys::ACI, "11111111-2222-3333-4444-555555555555")?;
                acct.put_str(keys::PNI, "PNI:aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee")?;
                acct.put_str(keys::NUMBER, "+15550100")?;
                acct.set_identity_key_pair(AccountKind::Aci, &aci_id)?;
                acct.set_identity_key_pair(AccountKind::Pni, &pni_id)?;
                acct.put_bytes(keys::PROFILE_KEY, &profile_key)?;
                acct.put_str(keys::ACCOUNT_ENTROPY_POOL, &pool)?;
                acct.put_bytes(keys::AUTH_CREDENTIAL_SALT, &salt)?;
                Ok(())
            })
            .unwrap();

        let msg1 = build_primary_provision_message(&store, "654321".into()).unwrap();
        let env = encrypt_provision_envelope(secondary.public_key(), &msg1).unwrap();
        let decoded = decrypt_provision_envelope(&secondary, &env).unwrap();

        assert_eq!(decoded.provisioning_code.as_deref(), Some("654321"));
        assert_eq!(
            decoded.aci.as_deref(),
            Some("11111111-2222-3333-4444-555555555555")
        );
        assert_eq!(decoded.aci_binary.as_ref().map(Vec::len), Some(16));
        assert_eq!(decoded.pni_binary.as_ref().map(Vec::len), Some(16));
        assert_eq!(decoded.account_entropy_pool.as_deref(), Some(pool.as_str()));
        assert_eq!(
            decoded.auth_credential_salt.as_deref(),
            Some(salt.as_slice())
        );
        let first_media_key = decoded.media_root_backup_key.clone().unwrap();
        assert_eq!(first_media_key.len(), 32);

        // Calling a second time must reuse the persisted media_root_backup_key.
        let msg2 = build_primary_provision_message(&store, "999999".into()).unwrap();
        assert_eq!(
            msg2.media_root_backup_key.as_deref(),
            Some(first_media_key.as_slice())
        );

        // Linked device (device_id != 1) must be rejected as NotPrimary.
        store
            .with_conn(|conn| AccountDao::new(conn).put_u32(keys::DEVICE_ID, 2))
            .unwrap();
        assert_eq!(
            build_primary_provision_message(&store, "111111".into()),
            Err(LinkDeviceOutcome::NotPrimary)
        );

        drop(store);
        for ext in ["", "-wal", "-shm", "-journal"] {
            let mut s = path.as_os_str().to_os_string();
            s.push(ext);
            let _ = std::fs::remove_file(s);
        }
    }
}
