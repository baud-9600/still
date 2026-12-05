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
use libsignal_core::{Aci, Pni};
use libsignal_net::chat::server_requests::ProvisioningEvent;
use libsignal_protocol::{
    GenericSignedPreKey as _, IdentityKey, IdentityKeyPair, KeyPair, KyberPreKeyId,
    KyberPreKeyRecord, PrivateKey, SignedPreKeyId, SignedPreKeyRecord, Timestamp, kem,
};
use prost::Message as _;
use rand::Rng as _;
use still_signal::SignalError;
use still_signal::cipher::{parse_aci, parse_pni};
use still_signal::proto::signalservice::{ProvisionEnvelope, ProvisionMessage};
use still_signal::provisioning::{
    DeviceAttributes, DeviceCapabilities, KyberPreKeyEntity, RegisterSecondaryRequest,
    SignedPreKeyEntity, build_link_uri, decrypt_provision_envelope, encrypt_device_name,
    register_secondary_device,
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
    let device_id =
        register_secondary_device(transport, prepared.aci, &prepared.password, &prepared.request)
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
