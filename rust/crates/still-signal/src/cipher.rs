//! Signal envelope decryption (Whisper, PreKey/PQXDH+SPQR, Sealed Sender v1/v2, Plaintext, Receipt)
//! and ISO/IEC 7816-4 content padding.
//!
//! Mirrors Kotlin `SignalServiceCipher.decrypt` and `PushTransportDetails`.

use libsignal_core::{Aci, DeviceId, Pni, ServiceId};
use libsignal_protocol::{
    CiphertextMessageType, IdentityKeyStore, KyberPreKeyStore, PlaintextContent, PreKeySignalMessage,
    PreKeyStore, ProtocolAddress, PublicKey, SenderKeyStore, SessionStore, SignalMessage,
    SignalProtocolError, SignedPreKeyStore, Timestamp, group_decrypt, message_decrypt_prekey,
    message_decrypt_signal, sealed_sender_decrypt_to_usmc,
};
use prost::Message as _;
use zeroize::Zeroizing;

use crate::proto::signalservice::{
    Content, Envelope, ReceiptMessage, content, envelope, receipt_message,
};
use crate::{Result, SignalError};

const PADDING_BLOCK_SIZE: usize = 80;

/// Metadata + decoded [`Content`] from a decrypted Signal [`Envelope`].
#[derive(Debug, Clone)]
pub struct DecryptedEnvelope {
    pub content: Content,
    pub sender_service_id: ServiceId,
    pub sender_e164: Option<String>,
    pub sender_device_id: DeviceId,
    pub sealed_sender: bool,
    pub ciphertext_type: CiphertextMessageType,
    pub server_timestamp: u64,
    pub server_delivered_timestamp: u64,
}

/// Parses a Signal [`ServiceId`] from either its 17-byte fixed-width binary form,
/// 16-byte raw ACI UUID bytes, or canonical string representation.
pub fn parse_service_id(
    string_form: Option<&str>,
    binary_form: Option<&[u8]>,
) -> Option<ServiceId> {
    if let Some(bytes) = binary_form {
        if let Ok(fixed) = <[u8; 17]>::try_from(bytes)
            && let Some(sid) = ServiceId::parse_from_service_id_fixed_width_binary(&fixed)
        {
            return Some(sid);
        }
        if let Ok(uuid_bytes) = <[u8; 16]>::try_from(bytes) {
            return Some(ServiceId::Aci(Aci::from_uuid_bytes(uuid_bytes)));
        }
    }
    string_form.and_then(ServiceId::parse_from_service_id_string)
}

/// Parses an [`Aci`] from either a 16-byte UUID, 17-byte prefixed ServiceId binary, or string.
pub fn parse_aci(string_form: Option<&str>, binary_form: Option<&[u8]>) -> Option<Aci> {
    if let Some(ServiceId::Aci(aci)) = parse_service_id(string_form, binary_form) {
        return Some(aci);
    }
    string_form
        .filter(|s| !s.is_empty())
        .and_then(Aci::parse_from_service_id_string)
}

/// Parses a [`Pni`] from either a 16-byte raw UUID (as in `ProvisionMessage.pni_binary`),
/// a 17-byte prefixed ServiceId binary, or a canonical `"PNI:<uuid>"` / raw UUID string.
pub fn parse_pni(string_form: Option<&str>, binary_form: Option<&[u8]>) -> Option<Pni> {
    if let Some(bytes) = binary_form {
        if let Ok(fixed) = <[u8; 17]>::try_from(bytes)
            && let Some(ServiceId::Pni(pni)) =
                ServiceId::parse_from_service_id_fixed_width_binary(&fixed)
        {
            return Some(pni);
        }
        if let Ok(uuid_bytes) = <[u8; 16]>::try_from(bytes) {
            return Some(Pni::from_uuid_bytes(uuid_bytes));
        }
    }
    let s = string_form.filter(|s| !s.is_empty())?;
    if let Some(pni) = Pni::parse_from_service_id_string(s) {
        return Some(pni);
    }
    let stripped = s.strip_prefix("PNI:").unwrap_or(s);
    uuid::Uuid::parse_str(stripped)
        .ok()
        .map(|u| Pni::from_uuid_bytes(*u.as_bytes()))
}

/// Strips Signal's ISO/IEC 7816-4 (`0x80 0x00*`) padding from a decrypted message body.
pub fn strip_padding(padded: &[u8]) -> &[u8] {
    for (i, &b) in padded.iter().enumerate().rev() {
        if b == 0x80 {
            return &padded[..i];
        } else if b != 0x00 {
            return padded;
        }
    }
    padded
}

/// Adds Signal's ISO/IEC 7816-4 padding (matches `PushTransportDetails.getPaddedMessageBody`:
/// aligns `body.len() + 2` up to an 80-byte block, then subtracts 1 so AES-CBC adds 1 pad byte).
pub fn add_padding(body: &[u8]) -> Vec<u8> {
    let message_len_with_terminator = body.len() + 2;
    let mut parts = message_len_with_terminator / PADDING_BLOCK_SIZE;
    if !message_len_with_terminator.is_multiple_of(PADDING_BLOCK_SIZE) {
        parts += 1;
    }
    let padded_len = parts * PADDING_BLOCK_SIZE - 1;
    let mut out = vec![0u8; padded_len];
    out[..body.len()].copy_from_slice(body);
    out[body.len()] = 0x80;
    out
}

/// Metadata extracted from an incoming envelope (including Sealed Sender USMC) whose inner
/// decryption failed, enabling `SendQueue::request_resend` to archive the broken session and
/// issue a valid `DecryptionErrorMessage`.
#[derive(Debug, Clone)]
pub struct UndecryptableEnvelope {
    pub sender_service_id: ServiceId,
    pub sender_device_id: DeviceId,
    pub ciphertext_type: CiphertextMessageType,
    pub ciphertext: Vec<u8>,
    pub timestamp: u64,
    pub group_id: Option<Vec<u8>>,
}

/// Returns true if a `SignalProtocolError` indicates a session/prekey mismatch where asking
/// the sender to resend (via `DecryptionErrorMessage`) can recover the session.
pub fn is_resendable_protocol_error(err: &SignalProtocolError) -> bool {
    // Replayed last-resort Kyber prekey ("reused base key") must NOT archive the active session.
    if matches!(err, SignalProtocolError::InvalidMessage(_, msg) if msg == "reused base key") {
        return false;
    }
    matches!(
        err,
        SignalProtocolError::InvalidPreKeyId
            | SignalProtocolError::InvalidSignedPreKeyId
            | SignalProtocolError::InvalidKyberPreKeyId
            | SignalProtocolError::InvalidMessage(_, _)
            | SignalProtocolError::SessionNotFound(_)
            | SignalProtocolError::InvalidSenderKeySession { .. }
            | SignalProtocolError::NoSenderKeyState { .. }
            | SignalProtocolError::InvalidKeyAgreement
            | SignalProtocolError::InvalidProtobufEncoding
    )
}

/// Decrypts an incoming Signal [`Envelope`] using the local account's protocol stores.
#[allow(clippy::too_many_arguments)]
pub async fn decrypt_envelope<S>(
    envelope: &Envelope,
    server_delivered_timestamp: u64,
    local_service_id: ServiceId,
    local_e164: Option<&str>,
    local_device_id: DeviceId,
    trust_roots: &[PublicKey],
    store: &mut S,
) -> Result<Option<DecryptedEnvelope>>
where
    S: IdentityKeyStore
        + SessionStore
        + PreKeyStore
        + SignedPreKeyStore
        + KyberPreKeyStore
        + SenderKeyStore
        + Clone,
{
    let env_type = envelope.r#type();
    let server_timestamp = envelope
        .server_timestamp
        .or(envelope.client_timestamp)
        .unwrap_or(server_delivered_timestamp);

    if env_type == envelope::Type::ServerDeliveryReceipt {
        let sender = parse_service_id(
            envelope.source_service_id.as_deref(),
            envelope.source_service_id_binary.as_deref(),
        )
        .ok_or(SignalError::InvalidEnvelope("receipt missing sender"))?;
        let sender_device_id = envelope
            .source_device_id
            .and_then(|d| u8::try_from(d).ok())
            .and_then(|d| DeviceId::new(d).ok())
            .unwrap_or_else(|| DeviceId::new(1).expect("1 is valid device id"));
        let ts = envelope.client_timestamp.unwrap_or(server_timestamp);
        let content = Content {
            content: Some(content::Content::ReceiptMessage(ReceiptMessage {
                r#type: Some(receipt_message::Type::Delivery as i32),
                timestamp: vec![ts],
            })),
            ..Default::default()
        };
        return Ok(Some(DecryptedEnvelope {
            content,
            sender_service_id: sender,
            sender_e164: None,
            sender_device_id,
            sealed_sender: false,
            ciphertext_type: CiphertextMessageType::Plaintext,
            server_timestamp,
            server_delivered_timestamp,
        }));
    }

    let Some(raw_content) = envelope.content.as_deref() else {
        return Ok(None);
    };

    let local_uuid = local_service_id.service_id_string();
    let local_address = ProtocolAddress::new(local_uuid.clone(), local_device_id);
    let mut rng = rand::rng();

    match env_type {
        envelope::Type::DoubleRatchet => {
            let (sender, sender_device_id, remote_address) = envelope_source_address(envelope)?;
            let err_ts = envelope.client_timestamp.unwrap_or(server_timestamp);
            let wrap_err = |source: SignalProtocolError| SignalError::Undecryptable {
                source,
                info: Box::new(UndecryptableEnvelope {
                    sender_service_id: sender,
                    sender_device_id,
                    ciphertext_type: CiphertextMessageType::Whisper,
                    ciphertext: raw_content.to_vec(),
                    timestamp: err_ts,
                    group_id: None,
                }),
            };
            let msg = SignalMessage::try_from(raw_content).map_err(wrap_err)?;
            let mut id_store = store.clone();
            let padded = Zeroizing::new(
                message_decrypt_signal(
                    &msg,
                    &remote_address,
                    &local_address,
                    store,
                    &mut id_store,
                    &mut rng,
                )
                .await
                .map_err(wrap_err)?,
            );
            let content = Content::decode(strip_padding(&padded))?;
            Ok(Some(DecryptedEnvelope {
                content,
                sender_service_id: sender,
                sender_e164: None,
                sender_device_id,
                sealed_sender: false,
                ciphertext_type: CiphertextMessageType::Whisper,
                server_timestamp,
                server_delivered_timestamp,
            }))
        }
        envelope::Type::PrekeyMessage => {
            let (sender, sender_device_id, remote_address) = envelope_source_address(envelope)?;
            let err_ts = envelope.client_timestamp.unwrap_or(server_timestamp);
            let wrap_err = |source: SignalProtocolError| SignalError::Undecryptable {
                source,
                info: Box::new(UndecryptableEnvelope {
                    sender_service_id: sender,
                    sender_device_id,
                    ciphertext_type: CiphertextMessageType::PreKey,
                    ciphertext: raw_content.to_vec(),
                    timestamp: err_ts,
                    group_id: None,
                }),
            };
            let msg = PreKeySignalMessage::try_from(raw_content).map_err(wrap_err)?;
            let mut id_store = store.clone();
            let mut pk_store = store.clone();
            let spk_store = store.clone();
            let mut kyber_store = store.clone();
            let decrypted = message_decrypt_prekey(
                &msg,
                &remote_address,
                &local_address,
                store,
                &mut id_store,
                &mut pk_store,
                &spk_store,
                &mut kyber_store,
                &mut rng,
            )
            .await
            .map_err(wrap_err)?;
            let padded = Zeroizing::new(decrypted.plaintext);
            let content = Content::decode(strip_padding(&padded))?;
            Ok(Some(DecryptedEnvelope {
                content,
                sender_service_id: sender,
                sender_e164: None,
                sender_device_id,
                sealed_sender: false,
                ciphertext_type: CiphertextMessageType::PreKey,
                server_timestamp,
                server_delivered_timestamp,
            }))
        }
        envelope::Type::PlaintextContent => {
            let (sender, sender_device_id, _) = envelope_source_address(envelope)?;
            let pt = PlaintextContent::try_from(raw_content)?;
            let content = Content::decode(strip_padding(pt.body()))?;
            Ok(Some(DecryptedEnvelope {
                content,
                sender_service_id: sender,
                sender_e164: None,
                sender_device_id,
                sealed_sender: false,
                ciphertext_type: CiphertextMessageType::Plaintext,
                server_timestamp,
                server_delivered_timestamp,
            }))
        }
        envelope::Type::UnidentifiedSender => {
            let usmc = sealed_sender_decrypt_to_usmc(raw_content, store).await?;
            let cert = usmc.sender()?;
            let ts = Timestamp::from_epoch_millis(server_timestamp);
            let trusted = trust_roots
                .iter()
                .any(|root| cert.validate(root, ts).unwrap_or(false));
            if !trusted {
                return Err(SignalError::Protocol(
                    SignalProtocolError::InvalidSealedSenderMessage(
                        "sender certificate trust root validation failed".into(),
                    ),
                ));
            }

            let sender_uuid = cert.sender_uuid()?.to_owned();
            let sender_e164 = cert.sender_e164()?.map(ToOwned::to_owned);
            let sender_device_id = cert.sender_device_id()?;

            let is_self_uuid = sender_uuid == local_uuid;
            let is_self_e164 = match (local_e164, sender_e164.as_deref()) {
                (Some(a), Some(b)) => a == b,
                _ => false,
            };
            if (is_self_uuid || is_self_e164) && sender_device_id == local_device_id {
                return Err(SignalError::Protocol(
                    SignalProtocolError::SealedSenderSelfSend,
                ));
            }

            let sender_service_id = ServiceId::parse_from_service_id_string(&sender_uuid)
                .ok_or(SignalError::InvalidEnvelope("invalid sealed sender uuid"))?;
            let remote_address = ProtocolAddress::new(sender_uuid, sender_device_id);

            let msg_type = usmc.msg_type()?;
            let inner_bytes = usmc.contents()?;
            let group_id = usmc.group_id()?.map(ToOwned::to_owned);
            let err_ts = envelope.client_timestamp.unwrap_or(server_timestamp);
            let wrap_err = |source: SignalProtocolError| SignalError::Undecryptable {
                source,
                info: Box::new(UndecryptableEnvelope {
                    sender_service_id,
                    sender_device_id,
                    ciphertext_type: msg_type,
                    ciphertext: inner_bytes.to_vec(),
                    timestamp: err_ts,
                    group_id: group_id.clone(),
                }),
            };
            let mut id_store = store.clone();
            let mut pk_store = store.clone();
            let spk_store = store.clone();
            let mut kyber_store = store.clone();

            let content = match msg_type {
                CiphertextMessageType::Whisper => {
                    let msg = SignalMessage::try_from(inner_bytes).map_err(wrap_err)?;
                    let padded = Zeroizing::new(
                        message_decrypt_signal(
                            &msg,
                            &remote_address,
                            &local_address,
                            store,
                            &mut id_store,
                            &mut rng,
                        )
                        .await
                        .map_err(wrap_err)?,
                    );
                    Content::decode(strip_padding(&padded))?
                }
                CiphertextMessageType::PreKey => {
                    let msg = PreKeySignalMessage::try_from(inner_bytes).map_err(wrap_err)?;
                    let decrypted = message_decrypt_prekey(
                        &msg,
                        &remote_address,
                        &local_address,
                        store,
                        &mut id_store,
                        &mut pk_store,
                        &spk_store,
                        &mut kyber_store,
                        &mut rng,
                    )
                    .await
                    .map_err(wrap_err)?;
                    let padded = Zeroizing::new(decrypted.plaintext);
                    Content::decode(strip_padding(&padded))?
                }
                CiphertextMessageType::SenderKey => {
                    let padded = Zeroizing::new(
                        group_decrypt(inner_bytes, store, &remote_address)
                            .await
                            .map_err(wrap_err)?,
                    );
                    Content::decode(strip_padding(&padded))?
                }
                CiphertextMessageType::Plaintext => {
                    let pt = PlaintextContent::try_from(inner_bytes)?;
                    Content::decode(strip_padding(pt.body()))?
                }
            };

            Ok(Some(DecryptedEnvelope {
                content,
                sender_service_id,
                sender_e164,
                sender_device_id,
                sealed_sender: true,
                ciphertext_type: msg_type,
                server_timestamp,
                server_delivered_timestamp,
            }))
        }
        _ => Ok(None),
    }
}

fn envelope_source_address(envelope: &Envelope) -> Result<(ServiceId, DeviceId, ProtocolAddress)> {
    let sender = parse_service_id(
        envelope.source_service_id.as_deref(),
        envelope.source_service_id_binary.as_deref(),
    )
    .ok_or(SignalError::InvalidEnvelope("envelope missing source service id"))?;
    let raw_dev = envelope
        .source_device_id
        .ok_or(SignalError::InvalidEnvelope("envelope missing source device"))?;
    let dev_u8 = u8::try_from(raw_dev)
        .map_err(|_| SignalError::InvalidEnvelope("source device id out of range"))?;
    let device_id = DeviceId::new(dev_u8)
        .map_err(|_| SignalError::InvalidEnvelope("invalid source device id"))?;
    let addr = ProtocolAddress::new(sender.service_id_string(), device_id);
    Ok((sender, device_id, addr))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn padding_roundtrips_to_80_byte_blocks() {
        for len in [0usize, 1, 17, 79, 80, 81, 200] {
            let body: Vec<u8> = (0..len).map(|i| (i % 251) as u8).collect();
            let padded = add_padding(&body);
            assert_eq!((padded.len() + 1) % PADDING_BLOCK_SIZE, 0);
            assert_eq!(strip_padding(&padded), body.as_slice());
        }
    }

    #[test]
    fn resendable_error_classification_excludes_reused_base_key() {
        assert!(!is_resendable_protocol_error(&SignalProtocolError::InvalidState(
            "process_prekey",
            "reused base key".into(),
        )));
        assert!(!is_resendable_protocol_error(
            &SignalProtocolError::DuplicatedMessage(1, 2)
        ));
        assert!(is_resendable_protocol_error(
            &SignalProtocolError::InvalidMessage(
                CiphertextMessageType::Whisper,
                "bad mac".into(),
            )
        ));
    }
}
