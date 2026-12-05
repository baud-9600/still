//! Primary device promotion (`PrimaryRegistration.kt`), new-number / moved-number sign-up
//! (`SignUp.kt` from `registration` branch), post-registration SVR2 PIN restore, and initial
//! profile name upload.

use std::sync::Arc;
use std::time::Duration;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64;
use libsignal_account_keys::{AccountEntropyPool, SvrKey};
use libsignal_core::{Aci, Pni};
use libsignal_net::chat::{ChatConnection, LanguageList};
use libsignal_net_chat::api::RequestError;
use libsignal_net_chat::api::registration::{
    AccountKeys, CreateSession, NewMessageNotification, PniAccountMaterial,
    ProvidedAccountAttributes, RegisterAccountError, RegisterAccountResponse, RegistrationLock,
    RequestVerificationCodeError, SkipDeviceTransfer, SubmitVerificationError,
    VerificationTransport,
};
use libsignal_net_chat::registration::{
    RegistrationService, reregister_account, reregister_account_without_number,
};
use libsignal_protocol::{
    IdentityKeyPair, KyberPreKeyId, KyberPreKeyRecord, SignedPreKeyId, SignedPreKeyRecord,
};
use rand::{Rng as _, SeedableRng as _};
use still_signal::cipher::parse_aci;
use still_signal::messages::derive_unidentified_access_key;
use still_signal::registration::{
    Svr2RestoreOutcome, TransportRegistrationConnector, default_registration_capabilities,
    fetch_svr2_auth, restore_master_key_svr2, set_versioned_profile_name,
};
use still_signal::transport::SignalTransport;
use still_store::account::{AccountDao, keys};
use still_store::{AccountKind, PreKeyDao, StillStore};
use zeroize::Zeroizing;

use crate::Result;
use crate::linking::{PREKEY_MAXIMUM_ID, generate_kyber_prekey, generate_signed_prekey};

pub const PRIMARY_DEVICE_ID: u32 = 1;

fn next_prekey_id(id: u32) -> u32 {
    let n = (id + 1) % PREKEY_MAXIMUM_ID;
    if n == 0 { 1 } else { n }
}

fn generate_password() -> Zeroizing<String> {
    let mut raw = Zeroizing::new([0u8; 18]);
    rand::RngCore::fill_bytes(&mut rand::rng(), &mut *raw);
    Zeroizing::new(BASE64.encode(*raw))
}

/// Generated registration key material committed atomically after Signal accepts the registration.
pub struct PrimaryKeysBundle {
    pub password: Zeroizing<String>,
    pub aci_identity: IdentityKeyPair,
    pub pni_identity: IdentityKeyPair,
    pub profile_key: Zeroizing<[u8; 32]>,
    pub aci_registration_id: u16,
    pub pni_registration_id: u16,
    pub aci_signed_id: u32,
    pub aci_kyber_id: u32,
    pub pni_signed_id: u32,
    pub pni_kyber_id: u32,
    pub aci_signed: SignedPreKeyRecord,
    pub aci_kyber: KyberPreKeyRecord,
    pub pni_signed: SignedPreKeyRecord,
    pub pni_kyber: KyberPreKeyRecord,
}

impl PrimaryKeysBundle {
    pub fn generate(
        aci_identity: IdentityKeyPair,
        pni_identity: IdentityKeyPair,
        profile_key: [u8; 32],
    ) -> Result<Self> {
        let mut rng = rand::rng();
        let aci_registration_id = rng.random_range(1u16..=16_380);
        let pni_registration_id = rng.random_range(1u16..=16_380);
        let aci_signed_id = rng.random_range(1u32..PREKEY_MAXIMUM_ID);
        let aci_kyber_id = rng.random_range(1u32..PREKEY_MAXIMUM_ID);
        let pni_signed_id = rng.random_range(1u32..PREKEY_MAXIMUM_ID);
        let pni_kyber_id = rng.random_range(1u32..PREKEY_MAXIMUM_ID);

        let aci_signed = generate_signed_prekey(aci_signed_id, aci_identity.private_key())?;
        let aci_kyber = generate_kyber_prekey(aci_kyber_id, aci_identity.private_key())?;
        let pni_signed = generate_signed_prekey(pni_signed_id, pni_identity.private_key())?;
        let pni_kyber = generate_kyber_prekey(pni_kyber_id, pni_identity.private_key())?;

        Ok(Self {
            password: generate_password(),
            aci_identity,
            pni_identity,
            profile_key: Zeroizing::new(profile_key),
            aci_registration_id,
            pni_registration_id,
            aci_signed_id,
            aci_kyber_id,
            pni_signed_id,
            pni_kyber_id,
            aci_signed,
            aci_kyber,
            pni_signed,
            pni_kyber,
        })
    }
}

// --- Primary Device Promotion (port of PrimaryRegistration.kt) ---

/// Promotes a linked secondary device to device 1 using the account's recovery password
/// (derived from `account_entropy_pool` or SVR2 `master_key`).
///
/// Returns `Ok(None)` on success, or `Ok(Some(user_facing_reason))` if Signal refused.
/// Nothing local changes unless Signal accepts the registration.
pub async fn promote_to_primary(
    transport: Arc<SignalTransport>,
    store: &StillStore,
) -> std::result::Result<(), String> {
    let loaded = store
        .with_conn(|conn| {
            let acct = AccountDao::new(conn);
            Ok((
                acct.master_key()?,
                acct.aci()?,
                acct.number()?,
                acct.identity_key_pair(AccountKind::Aci)?,
                acct.identity_key_pair(AccountKind::Pni)?,
                acct.get_bytes(keys::PROFILE_KEY)?,
            ))
        })
        .map_err(|_| "Could not read local account store.".to_owned())?;

    let (Some(master_key), Some(aci_str), number, Some(aci_id), Some(pni_id), Some(pk_vec)) =
        loaded
    else {
        return Err(
            "This link is missing account keys or phone-number identity. Link again first."
                .to_owned(),
        );
    };
    let Some(aci) = parse_aci(Some(&aci_str), None) else {
        return Err("Not linked.".to_owned());
    };
    let Ok(profile_key) = <[u8; 32]>::try_from(pk_vec.as_slice()) else {
        return Err("Invalid local profile key.".to_owned());
    };

    let bundle = PrimaryKeysBundle::generate(aci_id, pni_id, profile_key)
        .map_err(|_| "Could not generate prekeys.".to_owned())?;

    let svr = SvrKey::new(*master_key);
    let recovery_password = Zeroizing::new(svr.derive_registration_recovery_password());
    let uak = derive_unidentified_access_key(&bundle.profile_key);

    let attempt = |reg_lock: Option<String>| {
        let transport = Arc::clone(&transport);
        let number = number.clone();
        let recovery_password = recovery_password.clone();
        let bundle_ref = &bundle;
        async move {
            let attrs = ProvidedAccountAttributes {
                recovery_password: recovery_password.as_slice(),
                registration_id: bundle_ref.aci_registration_id,
                name: None,
                registration_lock: reg_lock.as_deref(),
                unidentified_access_key: &uak,
                unrestricted_unidentified_access: false,
                capabilities: default_registration_capabilities(),
                discoverable_by_phone_number: false,
            };
            let aci_keys = AccountKeys {
                identity_key: bundle_ref.aci_identity.public_key(),
                signed_pre_key: (&bundle_ref.aci_signed).into(),
                pq_last_resort_pre_key: (&bundle_ref.aci_kyber).into(),
            };
            let pni_material = PniAccountMaterial {
                registration_id: bundle_ref.pni_registration_id,
                keys: AccountKeys {
                    identity_key: bundle_ref.pni_identity.public_key(),
                    signed_pre_key: (&bundle_ref.pni_signed).into(),
                    pq_last_resort_pre_key: (&bundle_ref.pni_kyber).into(),
                },
            };
            let connector = TransportRegistrationConnector::boxed(transport);
            if let Some(num) = number.as_deref() {
                reregister_account(
                    num,
                    connector,
                    NewMessageNotification::WillFetchMessages,
                    attrs,
                    Some(SkipDeviceTransfer),
                    aci_keys,
                    pni_material,
                    &bundle_ref.password,
                )
                .await
            } else {
                let mut rng = rand::rngs::StdRng::from_os_rng();
                reregister_account_without_number(
                    aci,
                    connector,
                    NewMessageNotification::WillFetchMessages,
                    attrs,
                    Some(SkipDeviceTransfer),
                    None,
                    aci_keys,
                    &bundle_ref.password,
                    &mut rng,
                )
                .await
            }
        }
    };

    let mut res = attempt(None).await;
    if matches!(
        res,
        Err(RequestError::Other(RegisterAccountError::RegistrationLock(_)))
    ) {
        let lock_token = Zeroizing::new(hex::encode(svr.derive_registration_lock()));
        res = attempt(Some((*lock_token).clone())).await;
    }

    let response = match res {
        Ok(r) => r,
        Err(RequestError::Other(RegisterAccountError::RegistrationRecoveryVerificationFailed)) => {
            return Err("Signal did not accept this device's account key.".to_owned());
        }
        Err(RequestError::RetryLater(_)) => {
            return Err("Signal asks to wait before trying again.".to_owned());
        }
        Err(RequestError::Other(RegisterAccountError::RegistrationLock(_))) => {
            return Err("Registration lock could not be passed.".to_owned());
        }
        Err(RequestError::Timeout | RequestError::ServerSideError) => {
            return Err("No connection. Nothing was changed.".to_owned());
        }
        Err(_) => {
            log::warn!("Primary promotion refused by Signal");
            return Err("Signal refused promotion. Nothing was changed.".to_owned());
        }
    };

    commit_primary_promotion(store, &bundle, &response)
        .map_err(|_| "Registered with Signal, but local commit failed.".to_owned())?;
    log::info!("Promoted to primary device (device 1)");
    Ok(())
}

/// Atomically commits primary-device credentials & prekeys after promotion, wiping old
/// secondary-device sessions while preserving chat history.
pub fn commit_primary_promotion(
    store: &StillStore,
    bundle: &PrimaryKeysBundle,
    response: &RegisterAccountResponse,
) -> Result<()> {
    store.transaction(|conn| {
        let acct = AccountDao::new(conn);
        let prekeys = PreKeyDao::new(conn);
        acct.clear_device_protocol_tables()?;

        acct.put_str(keys::PASSWORD, &bundle.password)?;
        if let Some(pni) = response.pni {
            acct.put_str(keys::PNI, &pni.service_id_string())?;
        }
        if let Some(num) = response.number.as_deref().filter(|s| !s.is_empty()) {
            acct.put_str(keys::NUMBER, num)?;
        }
        if let Some(salt) = response.auth_credential_salt.as_deref() {
            acct.put_bytes(keys::AUTH_CREDENTIAL_SALT, salt)?;
        }

        write_prekey_bundle_and_ids(&acct, &prekeys, bundle)?;
        acct.put_u32(keys::DEVICE_ID, PRIMARY_DEVICE_ID)?;
        Ok(())
    })?;
    Ok(())
}

// --- New-number / Moved-number Sign-up (port of SignUp.kt from `registration` branch) ---

/// State machine output for registering a phone number directly on Still.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SignUpStep {
    Captcha,
    EnterCode,
    EnterName,
    EnterPin,
    Done,
    Failed(String),
}

/// Interactive phone-number sign-up session (SMS/voice verification, captcha, SVR2 PIN unlock).
pub struct SignUpSession {
    transport: Arc<SignalTransport>,
    store: StillStore,
    service: Option<RegistrationService<'static>>,
    number: Option<String>,
    pending_name: String,
    lock: Option<RegistrationLock>,
}

impl SignUpSession {
    pub fn new(transport: Arc<SignalTransport>, store: StillStore) -> Self {
        Self {
            transport,
            store,
            service: None,
            number: None,
            pending_name: String::new(),
            lock: None,
        }
    }

    pub async fn start(&mut self, e164: &str) -> SignUpStep {
        self.number = Some(e164.to_owned());
        let create = CreateSession {
            number: e164.to_owned(),
            ..Default::default()
        };
        let connector = TransportRegistrationConnector::boxed(Arc::clone(&self.transport));
        match RegistrationService::create_session(create, connector).await {
            Ok(svc) => {
                self.service = Some(svc);
                self.advance_from_session().await
            }
            Err(RequestError::RetryLater(_)) => SignUpStep::Failed(
                "Signal asks to wait before trying this number again.".to_owned(),
            ),
            Err(RequestError::Other(_)) => {
                SignUpStep::Failed("Signal did not accept that number.".to_owned())
            }
            Err(_) => {
                SignUpStep::Failed("No connection to Signal. Check the network and try again.".to_owned())
            }
        }
    }

    pub async fn captcha(&mut self, token: &str) -> SignUpStep {
        let Some(svc) = self.service.as_mut() else {
            return SignUpStep::Failed("Start again.".to_owned());
        };
        let clean = token.strip_prefix("signalcaptcha://").unwrap_or(token);
        match svc.submit_captcha(clean).await {
            Ok(()) => self.advance_from_session().await,
            Err(RequestError::Other(_)) => {
                SignUpStep::Failed("Signal did not accept the captcha. Try it again.".to_owned())
            }
            Err(_) => {
                SignUpStep::Failed("No connection to Signal. Check the network and try again.".to_owned())
            }
        }
    }

    pub async fn resend(&mut self, voice: bool) -> SignUpStep {
        self.request_code(voice).await
    }

    pub async fn code(&mut self, raw_code: &str) -> SignUpStep {
        let Some(svc) = self.service.as_mut() else {
            return SignUpStep::Failed("Start again.".to_owned());
        };
        let digits: String = raw_code.chars().filter(char::is_ascii_digit).collect();
        match svc.submit_verification_code(&digits).await {
            Ok(()) => {
                if svc.session_state().verified {
                    SignUpStep::EnterName
                } else {
                    SignUpStep::Failed("That code is not right.".to_owned())
                }
            }
            Err(RequestError::Other(SubmitVerificationError::NotReadyForVerification(_))) => {
                SignUpStep::EnterName
            }
            Err(RequestError::RetryLater(_)) => {
                SignUpStep::Failed("Too many tries. Wait a while.".to_owned())
            }
            Err(RequestError::Other(_)) => SignUpStep::Failed("That code is not right.".to_owned()),
            Err(_) => {
                SignUpStep::Failed("No connection to Signal. Check the network and try again.".to_owned())
            }
        }
    }

    pub async fn finish(&mut self, name: &str) -> SignUpStep {
        self.pending_name = name.trim().to_owned();
        self.register_with_master(None).await
    }

    pub async fn pin(&mut self, pin: &str) -> SignUpStep {
        let Some(locked) = self.lock.clone() else {
            return SignUpStep::Failed("Start again.".to_owned());
        };
        let Some(auth) = locked.svr2_credentials else {
            return SignUpStep::Failed(locked_for(Some(locked.time_remaining)));
        };
        match restore_master_key_svr2(&self.transport, &auth, pin).await {
            Svr2RestoreOutcome::Restored(master_key) => {
                self.register_with_master(Some(master_key)).await
            }
            Svr2RestoreOutcome::PinMismatch { tries_remaining } => {
                if tries_remaining > 0 {
                    SignUpStep::Failed(format!(
                        "That PIN is not right. {tries_remaining} {} left.",
                        if tries_remaining == 1 { "try" } else { "tries" }
                    ))
                } else {
                    SignUpStep::Failed(format!(
                        "No tries left. {}",
                        locked_for(Some(locked.time_remaining))
                    ))
                }
            }
            Svr2RestoreOutcome::Missing => SignUpStep::Failed(format!(
                "Signal has no PIN stored for this number. {}",
                locked_for(Some(locked.time_remaining))
            )),
            Svr2RestoreOutcome::NetworkError(_) => SignUpStep::Failed(
                "No connection to Signal. Check the network and try again.".to_owned(),
            ),
            Svr2RestoreOutcome::OtherError(_) => {
                SignUpStep::Failed("Something went wrong. Try again.".to_owned())
            }
        }
    }

    async fn advance_from_session(&mut self) -> SignUpStep {
        let Some(svc) = self.service.as_ref() else {
            return SignUpStep::Failed("Start again.".to_owned());
        };
        let state = svc.session_state();
        if state.verified {
            return SignUpStep::EnterName;
        }
        if state.allowed_to_request_code {
            return self.request_code(false).await;
        }
        if state
            .requested_information
            .contains(&libsignal_net_chat::api::ChallengeOption::Captcha)
        {
            return SignUpStep::Captcha;
        }
        SignUpStep::Failed(
            "Signal is not sending codes to this number right now. Try again later.".to_owned(),
        )
    }

    async fn request_code(&mut self, voice: bool) -> SignUpStep {
        let Some(svc) = self.service.as_mut() else {
            return SignUpStep::Failed("Start again.".to_owned());
        };
        let transport = if voice {
            VerificationTransport::Voice
        } else {
            VerificationTransport::Sms
        };
        match svc
            .request_verification_code(transport, "android-ng", LanguageList::default())
            .await
        {
            Ok(()) => SignUpStep::EnterCode,
            Err(RequestError::RetryLater(_)) => SignUpStep::Failed(
                "Signal asks to wait before sending another code.".to_owned(),
            ),
            Err(RequestError::Other(RequestVerificationCodeError::NotReadyForVerification(_))) => {
                SignUpStep::Captcha
            }
            Err(RequestError::Other(
                RequestVerificationCodeError::SendFailed(_)
                | RequestVerificationCodeError::CodeNotDeliverable(_),
            )) => SignUpStep::Failed(if voice {
                "A call is not available for this number.".to_owned()
            } else {
                "A text is not available for this number. Try a call.".to_owned()
            }),
            Err(RequestError::Other(_)) => {
                SignUpStep::Failed("Signal could not send a code.".to_owned())
            }
            Err(_) => {
                SignUpStep::Failed("No connection to Signal. Check the network and try again.".to_owned())
            }
        }
    }

    async fn register_with_master(&mut self, master: Option<Zeroizing<[u8; 32]>>) -> SignUpStep {
        let Some(svc) = self.service.as_mut() else {
            return SignUpStep::Failed("Start again.".to_owned());
        };
        let mut rng = rand::rng();
        let has_recovered_master = master.is_some();
        let (pool, master_key) = match master {
            Some(m) => (None, m),
            None => {
                let p = AccountEntropyPool::generate(&mut rng);
                let mk = Zeroizing::new(p.derive_svr_key());
                (Some(Zeroizing::new(p.to_string())), mk)
            }
        };

        let aci_id = IdentityKeyPair::generate(&mut rng);
        let pni_id = IdentityKeyPair::generate(&mut rng);
        let mut profile_key = [0u8; 32];
        rand::RngCore::fill_bytes(&mut rng, &mut profile_key);
        let Ok(bundle) = PrimaryKeysBundle::generate(aci_id, pni_id, profile_key) else {
            return SignUpStep::Failed("Could not generate account keys.".to_owned());
        };

        let svr = SvrKey::new(*master_key);
        let recovery_password = Zeroizing::new(svr.derive_registration_recovery_password());
        let reg_lock_str = has_recovered_master
            .then(|| Zeroizing::new(hex::encode(svr.derive_registration_lock())));
        let uak = derive_unidentified_access_key(&bundle.profile_key);

        let attrs = ProvidedAccountAttributes {
            recovery_password: recovery_password.as_slice(),
            registration_id: bundle.aci_registration_id,
            name: None,
            registration_lock: reg_lock_str.as_deref().map(String::as_str),
            unidentified_access_key: &uak,
            unrestricted_unidentified_access: false,
            capabilities: default_registration_capabilities(),
            discoverable_by_phone_number: true,
        };
        let aci_keys = AccountKeys {
            identity_key: bundle.aci_identity.public_key(),
            signed_pre_key: (&bundle.aci_signed).into(),
            pq_last_resort_pre_key: (&bundle.aci_kyber).into(),
        };
        let pni_material = PniAccountMaterial {
            registration_id: bundle.pni_registration_id,
            keys: AccountKeys {
                identity_key: bundle.pni_identity.public_key(),
                signed_pre_key: (&bundle.pni_signed).into(),
                pq_last_resort_pre_key: (&bundle.pni_kyber).into(),
            },
        };

        let account = match svc
            .register_account(
                NewMessageNotification::WillFetchMessages,
                attrs,
                Some(SkipDeviceTransfer),
                aci_keys,
                pni_material,
                &bundle.password,
            )
            .await
        {
            Ok(acc) => acc,
            Err(RequestError::Other(RegisterAccountError::RegistrationLock(lock_data))) => {
                let has_creds = lock_data.svr2_credentials.is_some();
                let rem = lock_data.time_remaining;
                self.lock = Some(lock_data);
                return if has_recovered_master {
                    SignUpStep::Failed("Signal did not accept the key from that PIN.".to_owned())
                } else if !has_creds {
                    SignUpStep::Failed(locked_for(Some(rem)))
                } else {
                    SignUpStep::EnterPin
                };
            }
            Err(RequestError::RetryLater(_)) => {
                return SignUpStep::Failed("Signal asks to wait before trying again.".to_owned());
            }
            Err(RequestError::Other(RegisterAccountError::InvalidSession)) => {
                return SignUpStep::Failed("The code has expired. Start again.".to_owned());
            }
            Err(RequestError::Other(_)) => {
                return SignUpStep::Failed("Signal refused to create the account.".to_owned());
            }
            Err(_) => {
                return SignUpStep::Failed(
                    "No connection to Signal. Check the network and try again.".to_owned(),
                );
            }
        };

        let recovered_master = if pool.is_none() {
            Some(&*master_key)
        } else {
            None
        };
        if commit_signup_account(
            &self.store,
            &bundle,
            &account,
            self.number.as_deref(),
            pool.as_deref().map(String::as_str),
            recovered_master,
            &self.pending_name,
        )
        .is_err()
        {
            return SignUpStep::Failed("Registered with Signal, but local save failed.".to_owned());
        }

        log::info!(
            "{}",
            if account.reregistration {
                "Registered a moved number"
            } else {
                "Registered a new account"
            }
        );
        SignUpStep::Done
    }
}

/// Atomically persists a newly signed-up primary account into the encrypted SQLite store.
#[allow(clippy::too_many_arguments)]
pub fn commit_signup_account(
    store: &StillStore,
    bundle: &PrimaryKeysBundle,
    account: &RegisterAccountResponse,
    fallback_number: Option<&str>,
    entropy_pool: Option<&str>,
    recovered_master_key: Option<&[u8; 32]>,
    pending_profile_name: &str,
) -> Result<()> {
    store.transaction(|conn| {
        let acct = AccountDao::new(conn);
        let prekeys = PreKeyDao::new(conn);

        acct.put_str(keys::ACI, &account.aci.service_id_string())?;
        if let Some(pni) = account.pni {
            acct.put_str(keys::PNI, &pni.service_id_string())?;
        }
        let number = account
            .number
            .as_deref()
            .filter(|s| !s.is_empty())
            .or(fallback_number);
        if let Some(num) = number {
            acct.put_str(keys::NUMBER, num)?;
        }
        acct.put_str(keys::PASSWORD, &bundle.password)?;
        acct.put_bytes(keys::PROFILE_KEY, &*bundle.profile_key)?;

        if let Some(pool) = entropy_pool {
            acct.put_str(keys::ACCOUNT_ENTROPY_POOL, pool)?;
            acct.remove(keys::MASTER_KEY)?;
        } else if let Some(mk) = recovered_master_key {
            acct.put_bytes(keys::MASTER_KEY, mk)?;
            acct.remove(keys::ACCOUNT_ENTROPY_POOL)?;
        }

        if account.reregistration && recovered_master_key.is_none() {
            acct.put_str(keys::PIN_RESTORE_OFFERED, "true")?;
        } else {
            acct.remove(keys::PIN_RESTORE_OFFERED)?;
        }

        if let Some(salt) = account.auth_credential_salt.as_deref() {
            acct.put_bytes(keys::AUTH_CREDENTIAL_SALT, salt)?;
        }
        acct.put_str(keys::READ_RECEIPTS, "true")?;
        acct.set_identity_key_pair(AccountKind::Aci, &bundle.aci_identity)?;
        acct.set_identity_key_pair(AccountKind::Pni, &bundle.pni_identity)?;

        write_prekey_bundle_and_ids(&acct, &prekeys, bundle)?;

        if !pending_profile_name.is_empty() {
            acct.put_str(keys::PENDING_NAME, pending_profile_name)?;
        }
        acct.put_u32(keys::DEVICE_ID, PRIMARY_DEVICE_ID)?;
        Ok(())
    })?;
    Ok(())
}

/// Post-registration SVR2 PIN restore (for moved numbers without registration lock).
/// Returns `Ok(())` on success, or `Err(user_facing_reason)`.
pub async fn restore_with_pin_post_registration(
    transport: &SignalTransport,
    auth_ws: &ChatConnection,
    store: &StillStore,
    pin: &str,
) -> std::result::Result<(), String> {
    let auth = fetch_svr2_auth(auth_ws)
        .await
        .map_err(|_| "No connection to Signal. Try again.".to_owned())?;

    match restore_master_key_svr2(transport, &auth, pin).await {
        Svr2RestoreOutcome::Restored(master_key) => {
            store
                .transaction(|conn| {
                    let acct = AccountDao::new(conn);
                    acct.put_bytes(keys::MASTER_KEY, &*master_key)?;
                    acct.remove(keys::ACCOUNT_ENTROPY_POOL)?;
                    acct.remove(keys::PIN_RESTORE_OFFERED)?;
                    acct.remove(keys::STORAGE_VERSION)?;
                    Ok(())
                })
                .map_err(|_| "Could not store recovered master key.".to_owned())?;
            Ok(())
        }
        Svr2RestoreOutcome::PinMismatch { tries_remaining } => {
            if tries_remaining > 0 {
                Err(format!(
                    "That PIN is not right. {tries_remaining} {} left.",
                    if tries_remaining == 1 { "try" } else { "tries" }
                ))
            } else {
                Err("No tries left. The PIN store is locked.".to_owned())
            }
        }
        Svr2RestoreOutcome::Missing => {
            Err("Signal has no PIN stored for this account.".to_owned())
        }
        Svr2RestoreOutcome::NetworkError(_) => {
            Err("No connection to Signal. Try again.".to_owned())
        }
        Svr2RestoreOutcome::OtherError(_) => Err("Something went wrong. Try again.".to_owned()),
    }
}

/// Uploads the initial profile name saved during sign-up once connected.
pub async fn upload_pending_profile_name(
    auth_ws: &ChatConnection,
    store: &StillStore,
) -> Result<bool> {
    let loaded = store.with_conn(|conn| {
        let acct = AccountDao::new(conn);
        Ok((
            acct.get_string(keys::PENDING_NAME)?,
            acct.aci()?,
            acct.get_bytes(keys::PROFILE_KEY)?,
        ))
    })?;
    let (Some(name), Some(aci_str), Some(pk_vec)) = loaded else {
        return Ok(false);
    };
    let Some(aci) = parse_aci(Some(&aci_str), None) else {
        return Ok(false);
    };
    let Ok(pk) = <[u8; 32]>::try_from(pk_vec.as_slice()) else {
        return Ok(false);
    };

    set_versioned_profile_name(auth_ws, aci, pk, &name).await?;
    store.with_conn(|conn| AccountDao::new(conn).remove(keys::PENDING_NAME))?;
    log::info!("Uploaded pending profile name");
    Ok(true)
}

fn write_prekey_bundle_and_ids(
    acct: &AccountDao<'_>,
    prekeys: &PreKeyDao<'_>,
    bundle: &PrimaryKeysBundle,
) -> still_store::Result<()> {
    acct.set_registration_id(AccountKind::Aci, u32::from(bundle.aci_registration_id))?;
    acct.set_registration_id(AccountKind::Pni, u32::from(bundle.pni_registration_id))?;

    acct.put_u32(keys::ACI_ACTIVE_SIGNED_PREKEY_ID, bundle.aci_signed_id)?;
    acct.put_u32(
        keys::ACI_NEXT_SIGNED_PREKEY_ID,
        next_prekey_id(bundle.aci_signed_id),
    )?;
    acct.put_u32(keys::ACI_LAST_RESORT_KYBER_PREKEY_ID, bundle.aci_kyber_id)?;
    acct.put_u32(
        keys::ACI_NEXT_KYBER_PREKEY_ID,
        next_prekey_id(bundle.aci_kyber_id),
    )?;

    acct.put_u32(keys::PNI_ACTIVE_SIGNED_PREKEY_ID, bundle.pni_signed_id)?;
    acct.put_u32(
        keys::PNI_NEXT_SIGNED_PREKEY_ID,
        next_prekey_id(bundle.pni_signed_id),
    )?;
    acct.put_u32(keys::PNI_LAST_RESORT_KYBER_PREKEY_ID, bundle.pni_kyber_id)?;
    acct.put_u32(
        keys::PNI_NEXT_KYBER_PREKEY_ID,
        next_prekey_id(bundle.pni_kyber_id),
    )?;

    prekeys.put_signed_pre_key(
        AccountKind::Aci,
        SignedPreKeyId::from(bundle.aci_signed_id),
        &bundle.aci_signed,
    )?;
    prekeys.put_kyber_pre_key(
        AccountKind::Aci,
        KyberPreKeyId::from(bundle.aci_kyber_id),
        &bundle.aci_kyber,
        true,
    )?;
    prekeys.put_signed_pre_key(
        AccountKind::Pni,
        SignedPreKeyId::from(bundle.pni_signed_id),
        &bundle.pni_signed,
    )?;
    prekeys.put_kyber_pre_key(
        AccountKind::Pni,
        KyberPreKeyId::from(bundle.pni_kyber_id),
        &bundle.pni_kyber,
        true,
    )?;
    Ok(())
}

fn locked_for(remaining: Option<Duration>) -> String {
    match remaining {
        Some(d) => {
            let ms = d.as_millis() as u64;
            let days = ms.div_ceil(86_400_000).max(1);
            format!(
                "Signal keeps it locked for {days} more {}.",
                if days == 1 { "day" } else { "days" }
            )
        }
        None => "Register it in the Signal app, then link Still.".to_owned(),
    }
}

/// Helper for tests creating a mock `RegisterAccountResponse`.
pub fn make_register_response(
    aci: Aci,
    pni: Option<Pni>,
    number: Option<String>,
    reregistration: bool,
) -> RegisterAccountResponse {
    RegisterAccountResponse {
        aci,
        number,
        pni,
        username_hash: None,
        username_link_handle: None,
        storage_capable: true,
        entitlements: Default::default(),
        reregistration,
        auth_credential_salt: Some(vec![0xAB; 16].into_boxed_slice()),
    }
}
