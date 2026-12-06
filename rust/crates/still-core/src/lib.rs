//! Platform-agnostic Still engine core.
//!
//! Shared across Android (via `still-ffi` / BoltFFI) and future Rust frontends
//! (desktop GPUI, CLI) without leaking platform or FFI details.

pub mod attachments;
pub mod calls;
pub mod directory;
pub mod engine;
pub mod history;
pub mod linking;
pub mod platform;
pub mod prekeys;
pub mod processor;
pub mod receive;
pub mod registration;
pub mod sender;

use std::path::Path;

use still_store::{CIPHER_SUITE_ID, DB_KEY_LEN, EncryptedStore};
use thiserror::Error;
use zeroize::Zeroizing;

#[derive(Debug, Error)]
pub enum CoreError {
    #[error("store error: {0}")]
    Store(#[from] still_store::StoreError),
    #[error("signal error: {0}")]
    Signal(#[from] still_signal::SignalError),
}

pub type Result<T> = std::result::Result<T, CoreError>;

/// Diagnostic report produced by [`run_self_check`].
#[derive(Debug, Clone)]
pub struct CoreDiagnostics {
    pub sqlite_version: String,
    pub codec_version: String,
    pub cipher_suite: String,
    pub signal_chat_host: String,
    pub kyber1024_pub_bytes: u32,
    pub db_roundtrip_ok: bool,
    pub wrong_key_rejected: bool,
}

/// Runs a full end-to-end self-check against an encrypted database at `db_path`:
/// 1. Opens/creates the DB encrypted with AES-256 + HMAC-SHA512 using `raw_key` (32 bytes).
/// 2. Verifies round-trip read/write and confirms reopening with a wrong key fails.
/// 3. Exercises `libsignal-protocol` (Curve25519 + ML-KEM-1024), `libsignal-account-keys`,
///    and `libsignal-net` (BoringSSL).
pub fn run_self_check(db_path: impl AsRef<Path>, raw_key: &[u8]) -> Result<CoreDiagnostics> {
    let db_path = db_path.as_ref();
    let mut key = Zeroizing::new([0u8; DB_KEY_LEN]);
    if raw_key.len() != DB_KEY_LEN {
        return Err(still_store::StoreError::InvalidKeyLength(raw_key.len()).into());
    }
    key.copy_from_slice(raw_key);

    let (sqlite_version, codec_version, db_roundtrip_ok) = {
        let store = EncryptedStore::open(db_path, &*key)?;
        store.put_kv("still.rust.phase0", "ok")?;
        let val = store.get_kv("still.rust.phase0")?;
        let att_path = db_path.with_extension("stla.check");
        let vault = store.attachment_vault();
        vault.write_encrypted(&att_path, b"still-vault-ok")?;
        let decrypted = vault.read_decrypted(&att_path)?;
        let _ = std::fs::remove_file(&att_path);
        (
            store.sqlite_version()?,
            store.codec_version()?,
            val.as_deref() == Some("ok") && decrypted.as_slice() == b"still-vault-ok",
        )
    };

    let mut wrong = Zeroizing::new(*key);
    wrong[0] ^= 0xFF;
    let wrong_key_rejected = EncryptedStore::open(db_path, &*wrong).is_err();

    let sig = still_signal::verify_crypto_and_net()?;

    Ok(CoreDiagnostics {
        sqlite_version,
        codec_version,
        cipher_suite: CIPHER_SUITE_ID.to_string(),
        signal_chat_host: sig.chat_host,
        kyber1024_pub_bytes: sig.kyber_pub_len as u32,
        db_roundtrip_ok,
        wrong_key_rejected,
    })
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;
    use std::sync::{Arc, Mutex};
    use std::time::{SystemTime, UNIX_EPOCH};

    use libsignal_account_keys::AccountEntropyPool;
    use libsignal_core::{Aci, DeviceId, Pni};
    use libsignal_protocol::{
        CiphertextMessageType, ContentHint, GenericSignedPreKey as _, IdentityKeyPair, KeyPair,
        PlaintextContent, PreKeyBundle, ProtocolAddress, SenderCertificate, ServerCertificate,
        Timestamp, UnidentifiedSenderMessageContent, create_sender_key_distribution_message,
        group_encrypt, message_encrypt, process_prekey_bundle, sealed_sender_encrypt,
        sealed_sender_encrypt_from_usmc,
    };
    use prost::Message as _;
    use still_signal::cipher::add_padding;
    use still_signal::directory::group_id_b64_from_master_key;
    use still_signal::proto::signalservice::{
        AccountRecord, BodyRange, ContactRecord, Content, DataMessage, EditMessage, Envelope,
        GroupContextV2, GroupV2Record, ProvisionMessage, ReceiptMessage, StorageRecord,
        SyncMessage, TypingMessage, account_record, body_range, contact_record, content,
        data_message, envelope, receipt_message, storage_record, sync_message, typing_message,
    };
    use still_signal::provisioning::{decrypt_provision_envelope, encrypt_provision_envelope};
    use still_signal::transport::SignalTransport;
    use still_store::account::{AccountDao, keys};
    use still_store::chats::{ChatDao, MESSAGE_STATUS_DELIVERED, MESSAGE_STATUS_READ, ThreadRow};
    use still_store::{AccountKind, StillStore};

    use crate::directory::apply_storage_records;
    use crate::linking::{commit_secondary_link, prepare_secondary_link};
    use crate::platform::{DesktopPower, EventSink, NewMessage};
    use crate::processor::EnvelopeProcessor;
    use crate::receive::ReceiveLoop;

    struct TempDb {
        path: PathBuf,
    }

    impl TempDb {
        fn new(name: &str) -> Self {
            let mut rng = rand::rng();
            let suffix: u64 = rand::Rng::random(&mut rng);
            let path = std::env::temp_dir().join(format!("still-core-test-{name}-{suffix}.db"));
            Self { path }
        }

        fn open(&self, key_byte: u8) -> StillStore {
            StillStore::open(&self.path, &[key_byte; 32]).expect("open encrypted test db")
        }
    }

    impl Drop for TempDb {
        fn drop(&mut self) {
            let _ = std::fs::remove_file(&self.path);
            let _ = std::fs::remove_file(format!("{}-wal", self.path.display()));
            let _ = std::fs::remove_file(format!("{}-shm", self.path.display()));
        }
    }

    #[derive(Default)]
    struct RecordingSink {
        messages: Mutex<Vec<NewMessage>>,
        typing: Mutex<Vec<(i64, bool)>>,
        delivered: Mutex<Vec<(String, i64)>>,
        filed_batches: Mutex<usize>,
        undecryptable: Mutex<usize>,
        resend_requests: Mutex<usize>,
        read_elsewhere: Mutex<Vec<i64>>,
    }

    impl EventSink for RecordingSink {
        fn on_new_message(&self, msg: NewMessage) {
            self.messages.lock().unwrap().push(msg);
        }
        fn on_typing(&self, thread_id: i64, started: bool) {
            self.typing.lock().unwrap().push((thread_id, started));
        }
        fn on_delivered(&self, sender_aci: String, sent_at: i64) {
            self.delivered.lock().unwrap().push((sender_aci, sent_at));
        }
        fn on_messages_filed(&self) {
            *self.filed_batches.lock().unwrap() += 1;
        }
        fn on_undecryptable(&self, _info: still_signal::cipher::UndecryptableEnvelope) {
            *self.undecryptable.lock().unwrap() += 1;
        }
        fn on_resend_request(
            &self,
            _sender_aci: String,
            _device_id: u32,
            _decryption_error_proto: Vec<u8>,
        ) {
            *self.resend_requests.lock().unwrap() += 1;
        }
        fn on_read_elsewhere(&self, thread_id: i64) {
            self.read_elsewhere.lock().unwrap().push(thread_id);
        }
    }

    fn make_provision_message(
        aci: Aci,
        pni: Pni,
        number: &str,
        aci_id: &IdentityKeyPair,
        pni_id: &IdentityKeyPair,
    ) -> ProvisionMessage {
        let mut rng = rand::rng();
        let pool = AccountEntropyPool::generate(&mut rng);
        ProvisionMessage {
            aci: Some(aci.service_id_string()),
            aci_binary: Some(
                libsignal_core::ServiceId::from(aci)
                    .raw_uuid()
                    .as_bytes()
                    .to_vec(),
            ),
            pni: Some(pni.service_id_string()),
            pni_binary: Some(
                libsignal_core::ServiceId::from(pni)
                    .raw_uuid()
                    .as_bytes()
                    .to_vec(),
            ),
            number: Some(number.into()),
            provisioning_code: Some("654321".into()),
            aci_identity_key_public: Some(aci_id.identity_key().serialize().to_vec()),
            aci_identity_key_private: Some(aci_id.private_key().serialize().to_vec()),
            pni_identity_key_public: Some(pni_id.identity_key().serialize().to_vec()),
            pni_identity_key_private: Some(pni_id.private_key().serialize().to_vec()),
            profile_key: Some(vec![0x42; 32]),
            account_entropy_pool: Some(pool.to_string()),
            ephemeral_backup_key: Some(vec![0x99; 32]),
            read_receipts: Some(true),
            ..Default::default()
        }
    }

    #[test]
    fn secondary_linking_provision_decrypt_and_atomic_commit() {
        let db_file = TempDb::new("linking");
        let store = db_file.open(0x11);
        let mut rng = rand::rng();

        // Pre-populate a message and a stale session to verify messages survive while sessions clear.
        let thread_id = store
            .with_conn(|conn| {
                let dao = ChatDao::new(conn);
                let tid = dao.insert_thread(&ThreadRow {
                    id: 0,
                    recipient_id: None,
                    group_id: Some("group-keep".into()),
                    group_master_key: None,
                    title: Some("Old Chat".into()),
                    last_message_at: 1000,
                    snippet: Some("hi".into()),
                    unread: 0,
                    expire_timer: 0,
                    group_revision: 1,
                    can_edit: false,
                    muted: false,
                    pinned: false,
                    blocked: false,
                    archived: false,
                })?;
                conn.execute(
                    "INSERT INTO session (account, address, deviceId, record) VALUES (0, 'stale', 1, X'0102')",
                    [],
                )?;
                Ok(tid)
            })
            .unwrap();

        let secondary_ephemeral = IdentityKeyPair::generate(&mut rng);
        let aci = Aci::from_uuid_bytes([0xAA; 16]);
        let pni = Pni::from_uuid_bytes([0xBB; 16]);
        let aci_id = IdentityKeyPair::generate(&mut rng);
        let pni_id = IdentityKeyPair::generate(&mut rng);

        let wire_msg = make_provision_message(aci, pni, "+15550001111", &aci_id, &pni_id);
        let env = encrypt_provision_envelope(secondary_ephemeral.public_key(), &wire_msg).unwrap();
        let decrypted = decrypt_provision_envelope(&secondary_ephemeral, &env).unwrap();

        let prepared = prepare_secondary_link(&decrypted, "Still Kompakt").unwrap();
        assert_eq!(prepared.request.verification_code, "654321");
        assert!(prepared.request.pni_signed_pre_key.is_some());
        assert!(prepared.request.pni_pq_last_resort_pre_key.is_some());

        commit_secondary_link(&store, &prepared, 2).unwrap();

        store
            .with_conn(|conn| {
                let acct = AccountDao::new(conn);
                assert!(acct.is_linked()?);
                assert_eq!(acct.device_id()?, 2);
                assert_eq!(
                    acct.aci()?.as_deref(),
                    Some(aci.service_id_string().as_str())
                );
                assert_eq!(
                    acct.pni()?.as_deref(),
                    Some(pni.service_id_string().as_str())
                );
                assert!(acct.master_key()?.is_some());
                assert_eq!(
                    acct.get_bytes(keys::HISTORY_EPHEMERAL_KEY)?.unwrap().len(),
                    32
                );

                // Stale session wiped, existing chat preserved.
                let sess_count: i64 =
                    conn.query_row("SELECT COUNT(*) FROM session", [], |r| r.get(0))?;
                assert_eq!(sess_count, 0);
                assert!(ChatDao::new(conn).thread(thread_id)?.is_some());
                Ok(())
            })
            .unwrap();

        assert_eq!(
            store
                .protocol_store(AccountKind::Aci)
                .load_all_signed_pre_keys()
                .unwrap()
                .len(),
            1
        );
        assert_eq!(
            store
                .protocol_store(AccountKind::Aci)
                .load_last_resort_kyber_pre_keys()
                .unwrap()
                .len(),
            1
        );
        assert_eq!(
            store
                .protocol_store(AccountKind::Pni)
                .load_last_resort_kyber_pre_keys()
                .unwrap()
                .len(),
            1
        );
    }

    #[test]
    fn storage_service_read_only_apply_populates_contacts_groups_and_pins() {
        let db_file = TempDb::new("storage");
        let store = db_file.open(0x22);

        let alice_aci = Aci::from_uuid_bytes([0x10; 16]);
        let bob_aci = Aci::from_uuid_bytes([0x20; 16]);
        let group_mk = [0x33u8; 32];
        let expected_gid = group_id_b64_from_master_key(group_mk);

        let records = vec![
            StorageRecord {
                record: Some(storage_record::Record::Contact(ContactRecord {
                    aci: alice_aci.service_id_string(),
                    e164: "+15551112222".into(),
                    profile_key: vec![0x77; 32],
                    given_name: "Alice".into(),
                    family_name: "Profile".into(),
                    nickname: Some(contact_record::Name {
                        given: "Ali".into(),
                        family: "Nick".into(),
                    }),
                    ..Default::default()
                })),
            },
            StorageRecord {
                record: Some(storage_record::Record::Contact(ContactRecord {
                    aci_binary: libsignal_core::ServiceId::from(bob_aci)
                        .raw_uuid()
                        .as_bytes()
                        .to_vec(),
                    system_given_name: "Bob".into(),
                    blocked: true,
                    ..Default::default()
                })),
            },
            StorageRecord {
                record: Some(storage_record::Record::GroupV2(GroupV2Record {
                    master_key: group_mk.to_vec(),
                    archived: true,
                    ..Default::default()
                })),
            },
            StorageRecord {
                record: Some(storage_record::Record::Account(AccountRecord {
                    pinned_conversations: vec![
                        account_record::PinnedConversation {
                            identifier: Some(
                                account_record::pinned_conversation::Identifier::Contact(
                                    account_record::pinned_conversation::Contact {
                                        service_id: alice_aci.service_id_string(),
                                        ..Default::default()
                                    },
                                ),
                            ),
                        },
                        account_record::PinnedConversation {
                            identifier: Some(
                                account_record::pinned_conversation::Identifier::GroupMasterKey(
                                    group_mk.to_vec(),
                                ),
                            ),
                        },
                    ],
                    ..Default::default()
                })),
            },
        ];

        let (contacts, groups) = apply_storage_records(&store, &records, 42).unwrap();
        assert_eq!(contacts, 2);
        assert_eq!(groups, 1);

        store
            .with_conn(|conn| {
                let dao = ChatDao::new(conn);
                let acct = AccountDao::new(conn);
                assert_eq!(acct.get_i64(keys::STORAGE_VERSION)?, Some(42));

                let alice = dao
                    .recipient_by_aci(&alice_aci.service_id_string())?
                    .expect("alice stored");
                assert_eq!(alice.name.as_deref(), Some("Ali Nick"));
                assert_eq!(alice.profile_name.as_deref(), Some("Alice Profile"));
                assert_eq!(alice.e164.as_deref(), Some("+15551112222"));
                let alice_thread = dao
                    .thread_by_recipient(alice.id)?
                    .expect("alice pinned thread");
                assert!(alice_thread.pinned);

                let bob = dao
                    .recipient_by_aci(&bob_aci.service_id_string())?
                    .expect("bob stored");
                assert_eq!(bob.name.as_deref(), Some("Bob"));
                let bob_thread = dao
                    .thread_by_recipient(bob.id)?
                    .expect("blocked thread created");
                assert!(bob_thread.blocked);

                let group_thread = dao.thread_by_group(&expected_gid)?.expect("group thread");
                assert!(group_thread.pinned);
                assert!(group_thread.archived);
                assert_eq!(group_thread.group_revision, -1);
                Ok(())
            })
            .unwrap();
    }

    #[tokio::test]
    async fn end_to_end_pqxdh_sealed_sender_and_processor_flow() {
        let alice_file = TempDb::new("e2e-alice");
        let bob_file = TempDb::new("e2e-bob");
        let alice_store = alice_file.open(0x31);
        let bob_store = bob_file.open(0x32);

        let mut rng = rand::rng();
        let alice_aci = Aci::from_uuid_bytes([0x01; 16]);
        let alice_pni = Pni::from_uuid_bytes([0x02; 16]);
        let bob_aci = Aci::from_uuid_bytes([0x03; 16]);
        let bob_pni = Pni::from_uuid_bytes([0x04; 16]);

        let alice_id = IdentityKeyPair::generate(&mut rng);
        let alice_pni_id = IdentityKeyPair::generate(&mut rng);
        let bob_id = IdentityKeyPair::generate(&mut rng);
        let bob_pni_id = IdentityKeyPair::generate(&mut rng);

        let alice_prep = prepare_secondary_link(
            &make_provision_message(
                alice_aci,
                alice_pni,
                "+15550000001",
                &alice_id,
                &alice_pni_id,
            ),
            "Alice",
        )
        .unwrap();
        commit_secondary_link(&alice_store, &alice_prep, 1).unwrap();

        let bob_prep = prepare_secondary_link(
            &make_provision_message(bob_aci, bob_pni, "+15550000002", &bob_id, &bob_pni_id),
            "Bob",
        )
        .unwrap();
        commit_secondary_link(&bob_store, &bob_prep, 1).unwrap();

        // Bob knows Carol's name for non-self mention resolution.
        let carol_aci = Aci::from_uuid_bytes([0x05; 16]);
        bob_store
            .with_conn(|conn| {
                let dao = ChatDao::new(conn);
                let id = dao.insert_recipient(&still_store::chats::RecipientRow {
                    id: 0,
                    aci: Some(carol_aci.service_id_string()),
                    pni: None,
                    e164: Some("+15550000003".into()),
                    name: Some("Carol".into()),
                    profile_key: None,
                    profile_name: None,
                    profile_fetched_at: 0,
                    expire_timer_version: 0,
                })?;
                assert!(id > 0);
                Ok(())
            })
            .unwrap();

        // Establish Alice -> Bob PQXDH + SPQR session from Bob's committed prekey bundle.
        let bob_bundle = PreKeyBundle::new(
            bob_prep.aci_registration_id,
            DeviceId::new(1).unwrap(),
            None,
            bob_prep.aci_signed.id().unwrap(),
            bob_prep.aci_signed.public_key().unwrap(),
            bob_prep.aci_signed.signature().unwrap().to_vec(),
            bob_prep.aci_kyber.id().unwrap(),
            bob_prep.aci_kyber.public_key().unwrap(),
            bob_prep.aci_kyber.signature().unwrap().to_vec(),
            *bob_prep.aci_identity.identity_key(),
        )
        .unwrap();

        let alice_addr =
            ProtocolAddress::new(alice_aci.service_id_string(), DeviceId::new(1).unwrap());
        let bob_addr = ProtocolAddress::new(bob_aci.service_id_string(), DeviceId::new(1).unwrap());

        let mut alice_sess = alice_store.protocol_store(AccountKind::Aci);
        let mut alice_ident = alice_store.protocol_store(AccountKind::Aci);
        process_prekey_bundle(
            &bob_addr,
            &alice_addr,
            &mut alice_sess,
            &mut alice_ident,
            &bob_bundle,
            SystemTime::now(),
            &mut rng,
        )
        .await
        .unwrap();

        // Prepare test Sealed Sender trust root + certificate for Alice.
        let trust_root = KeyPair::generate(&mut rng);
        let server_key = KeyPair::generate(&mut rng);
        let server_cert =
            ServerCertificate::new(1, server_key.public_key, &trust_root.private_key, &mut rng)
                .unwrap();
        let now_ms = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_millis() as u64;
        let alice_cert = SenderCertificate::new(
            alice_aci.service_id_string(),
            Some("+15550000001".into()),
            *alice_id.public_key(),
            DeviceId::new(1).unwrap(),
            Timestamp::from_epoch_millis(now_ms + 3_600_000),
            server_cert,
            &server_key.private_key,
            &mut rng,
        )
        .unwrap();

        let sink = Arc::new(RecordingSink::default());
        let processor = Arc::new(EnvelopeProcessor::new(
            bob_store.clone(),
            bob_aci.service_id_string(),
            sink.clone(),
        ));
        let transport = Arc::new(SignalTransport::production().unwrap());
        let receive_loop = ReceiveLoop::from_store(
            transport,
            bob_store.clone(),
            processor.clone(),
            Arc::new(DesktopPower),
            sink.clone(),
        )
        .unwrap()
        .with_trust_roots(vec![trust_root.public_key]);

        // 1) Alice sends PreKey PQXDH message with self (@you) + contact (@Carol) mentions and disappearing timer.
        let sent_ts_1 = now_ms;
        let dm1 = Content {
            content: Some(content::Content::DataMessage(DataMessage {
                body: Some("Hello \u{FFFC} and \u{FFFC}!".into()),
                body_ranges: vec![
                    BodyRange {
                        start: Some(6),
                        length: Some(1),
                        associated_value: Some(body_range::AssociatedValue::MentionAci(
                            bob_aci.service_id_string(),
                        )),
                    },
                    BodyRange {
                        start: Some(12),
                        length: Some(1),
                        associated_value: Some(body_range::AssociatedValue::MentionAci(
                            carol_aci.service_id_string(),
                        )),
                    },
                ],
                timestamp: Some(sent_ts_1),
                expire_timer: Some(300),
                ..Default::default()
            })),
            ..Default::default()
        };
        let ct1 = message_encrypt(
            &add_padding(&dm1.encode_to_vec()),
            &bob_addr,
            &alice_addr,
            &mut alice_sess,
            &mut alice_ident,
            SystemTime::now(),
            &mut rng,
        )
        .await
        .unwrap();
        assert_eq!(ct1.message_type(), CiphertextMessageType::PreKey);
        let env1 = Envelope {
            r#type: Some(envelope::Type::PrekeyMessage as i32),
            source_service_id: Some(alice_aci.service_id_string()),
            source_device_id: Some(1),
            client_timestamp: Some(sent_ts_1),
            server_timestamp: Some(sent_ts_1),
            content: Some(ct1.serialize().to_vec()),
            ..Default::default()
        };
        receive_loop
            .enqueue_envelope(&env1.encode_to_vec(), sent_ts_1 as i64)
            .unwrap();
        assert_eq!(receive_loop.drain_cache().await.unwrap(), 1);

        {
            let msgs = sink.messages.lock().unwrap();
            assert_eq!(msgs.len(), 1);
            assert_eq!(msgs[0].body, "Hello @you and @Carol!");
        }
        assert_eq!(sink.delivered.lock().unwrap().len(), 1);
        assert_eq!(*sink.filed_batches.lock().unwrap(), 1);

        // 2) Alice sends a Sealed Sender EditMessage, Reaction, and TypingMessage.
        let edit_content = Content {
            content: Some(content::Content::EditMessage(EditMessage {
                target_sent_timestamp: Some(sent_ts_1),
                data_message: Some(DataMessage {
                    body: Some("Hello @Bob (edited)".into()),
                    timestamp: Some(sent_ts_1 + 10),
                    ..Default::default()
                }),
            })),
            ..Default::default()
        };
        let sealed_edit = sealed_sender_encrypt(
            &bob_addr,
            &alice_cert,
            &add_padding(&edit_content.encode_to_vec()),
            &mut alice_sess,
            &mut alice_ident,
            SystemTime::now(),
            &mut rng,
        )
        .await
        .unwrap();
        let env_edit = Envelope {
            r#type: Some(envelope::Type::UnidentifiedSender as i32),
            server_timestamp: Some(sent_ts_1 + 10),
            content: Some(sealed_edit),
            ..Default::default()
        };

        let reaction_content = Content {
            content: Some(content::Content::DataMessage(DataMessage {
                reaction: Some(data_message::Reaction {
                    emoji: Some("🔥".into()),
                    remove: Some(false),
                    target_author_aci: Some(alice_aci.service_id_string()),
                    target_sent_timestamp: Some(sent_ts_1),
                    ..Default::default()
                }),
                timestamp: Some(sent_ts_1 + 20),
                expire_timer: Some(300),
                ..Default::default()
            })),
            ..Default::default()
        };
        let sealed_reaction = sealed_sender_encrypt(
            &bob_addr,
            &alice_cert,
            &add_padding(&reaction_content.encode_to_vec()),
            &mut alice_sess,
            &mut alice_ident,
            SystemTime::now(),
            &mut rng,
        )
        .await
        .unwrap();
        let env_reaction = Envelope {
            r#type: Some(envelope::Type::UnidentifiedSender as i32),
            server_timestamp: Some(sent_ts_1 + 20),
            content: Some(sealed_reaction),
            ..Default::default()
        };

        let typing_content = Content {
            content: Some(content::Content::TypingMessage(TypingMessage {
                timestamp: Some(sent_ts_1 + 30),
                action: Some(typing_message::Action::Started as i32),
                group_id: None,
            })),
            ..Default::default()
        };
        let sealed_typing = sealed_sender_encrypt(
            &bob_addr,
            &alice_cert,
            &add_padding(&typing_content.encode_to_vec()),
            &mut alice_sess,
            &mut alice_ident,
            SystemTime::now(),
            &mut rng,
        )
        .await
        .unwrap();
        let env_typing = Envelope {
            r#type: Some(envelope::Type::UnidentifiedSender as i32),
            server_timestamp: Some(sent_ts_1 + 30),
            content: Some(sealed_typing),
            ..Default::default()
        };

        // 3) Alice sends a SenderKeyDistributionMessage followed by a SenderKey sealed group message.
        let dist_id = uuid::Uuid::from_bytes([0x55; 16]);
        let mut alice_sk = alice_store.protocol_store(AccountKind::Aci);
        let skdm =
            create_sender_key_distribution_message(&alice_addr, dist_id, &mut alice_sk, &mut rng)
                .await
                .unwrap();
        let skdm_content = Content {
            sender_key_distribution_message: Some(skdm.serialized().to_vec()),
            ..Default::default()
        };
        let sealed_skdm = sealed_sender_encrypt(
            &bob_addr,
            &alice_cert,
            &add_padding(&skdm_content.encode_to_vec()),
            &mut alice_sess,
            &mut alice_ident,
            SystemTime::now(),
            &mut rng,
        )
        .await
        .unwrap();
        let env_skdm = Envelope {
            r#type: Some(envelope::Type::UnidentifiedSender as i32),
            server_timestamp: Some(sent_ts_1 + 40),
            content: Some(sealed_skdm),
            ..Default::default()
        };

        let group_mk = [0x88u8; 32];
        let group_content = Content {
            content: Some(content::Content::DataMessage(DataMessage {
                body: Some("Group hello via SenderKey".into()),
                timestamp: Some(sent_ts_1 + 50),
                group_v2: Some(GroupContextV2 {
                    master_key: Some(group_mk.to_vec()),
                    revision: Some(2),
                    ..Default::default()
                }),
                ..Default::default()
            })),
            ..Default::default()
        };
        let sk_msg = group_encrypt(
            &mut alice_sk,
            &alice_addr,
            dist_id,
            &add_padding(&group_content.encode_to_vec()),
            &mut rng,
        )
        .await
        .unwrap();
        let usmc = UnidentifiedSenderMessageContent::new(
            CiphertextMessageType::SenderKey,
            alice_cert.clone(),
            sk_msg.serialized().to_vec(),
            ContentHint::Resendable,
            None,
        )
        .unwrap();
        let sealed_group =
            sealed_sender_encrypt_from_usmc(&bob_addr, &usmc, &alice_ident, &mut rng)
                .await
                .unwrap();
        let env_group = Envelope {
            r#type: Some(envelope::Type::UnidentifiedSender as i32),
            server_timestamp: Some(sent_ts_1 + 50),
            content: Some(sealed_group),
            ..Default::default()
        };

        // 4) Security check: forged Plaintext DataMessage + forged remote SyncMessage must be rejected,
        // while a legitimate PlaintextContent DecryptionErrorMessage triggers `on_resend_request`.
        let legit_dem = PlaintextContent::from(
            libsignal_protocol::DecryptionErrorMessage::for_original(
                ct1.serialize(),
                CiphertextMessageType::PreKey,
                Timestamp::from_epoch_millis(sent_ts_1),
                1,
            )
            .unwrap(),
        );
        let env_dem = Envelope {
            r#type: Some(envelope::Type::PlaintextContent as i32),
            source_service_id: Some(alice_aci.service_id_string()),
            source_device_id: Some(1),
            server_timestamp: Some(sent_ts_1 + 55),
            content: Some(legit_dem.serialized().to_vec()),
            ..Default::default()
        };

        let forged_pt_body = Content {
            content: Some(content::Content::DataMessage(DataMessage {
                body: Some("FORGED PLAINTEXT".into()),
                timestamp: Some(sent_ts_1 + 58),
                ..Default::default()
            })),
            ..Default::default()
        }
        .encode_to_vec();
        let mut forged_pt_wire = Vec::with_capacity(2 + forged_pt_body.len());
        forged_pt_wire.push(0xC0); // PlaintextContent::PLAINTEXT_CONTEXT_IDENTIFIER_BYTE
        forged_pt_wire.extend_from_slice(&forged_pt_body);
        forged_pt_wire.push(0x80); // PlaintextContent::PADDING_BOUNDARY_BYTE
        let env_forged_pt = Envelope {
            r#type: Some(envelope::Type::PlaintextContent as i32),
            source_service_id: Some(alice_aci.service_id_string()),
            source_device_id: Some(1),
            server_timestamp: Some(sent_ts_1 + 58),
            content: Some(forged_pt_wire),
            ..Default::default()
        };
        let forged_sync = Content {
            content: Some(content::Content::SyncMessage(SyncMessage {
                content: Some(sync_message::Content::Sent(sync_message::Sent {
                    destination_service_id: Some(alice_aci.service_id_string()),
                    timestamp: Some(sent_ts_1 + 60),
                    message: Some(DataMessage {
                        body: Some("FORGED SYNC".into()),
                        ..Default::default()
                    }),
                    ..Default::default()
                })),
                ..Default::default()
            })),
            ..Default::default()
        };
        let sealed_forged_sync = sealed_sender_encrypt(
            &bob_addr,
            &alice_cert,
            &add_padding(&forged_sync.encode_to_vec()),
            &mut alice_sess,
            &mut alice_ident,
            SystemTime::now(),
            &mut rng,
        )
        .await
        .unwrap();
        let env_forged_sync = Envelope {
            r#type: Some(envelope::Type::UnidentifiedSender as i32),
            server_timestamp: Some(sent_ts_1 + 60),
            content: Some(sealed_forged_sync),
            ..Default::default()
        };

        for (i, env) in [
            env_edit,
            env_reaction,
            env_typing,
            env_skdm,
            env_group,
            env_dem,
            env_forged_pt,
            env_forged_sync,
        ]
        .into_iter()
        .enumerate()
        {
            receive_loop
                .enqueue_envelope(
                    &env.encode_to_vec(),
                    (sent_ts_1 + 10 + i as u64 * 10) as i64,
                )
                .unwrap();
        }
        assert_eq!(receive_loop.drain_cache().await.unwrap(), 8);

        // Verify Bob's encrypted DB state.
        let alice_tid = bob_store
            .with_conn(|conn| {
                let dao = ChatDao::new(conn);
                let tid = dao
                    .thread_id_by_aci(&alice_aci.service_id_string())?
                    .expect("alice thread exists");
                let thread = dao.thread(tid)?.unwrap();
                assert_eq!(thread.expire_timer, 300);
                assert_eq!(thread.snippet.as_deref(), Some("Hello @Bob (edited)"));

                let msgs = dao.messages(tid, 10)?;
                assert_eq!(msgs.len(), 1);
                assert!(msgs[0].edited);
                assert_eq!(msgs[0].body.as_deref(), Some("Hello @Bob (edited)"));
                assert_eq!(msgs[0].reactions.as_deref(), Some("🔥"));

                // Group message arrived cleanly via SenderKey.
                let gid = group_id_b64_from_master_key(group_mk);
                let g_thread = dao.thread_by_group(&gid)?.expect("group thread created");
                assert_eq!(g_thread.group_revision, -1);
                let g_msgs = dao.messages(g_thread.id, 10)?;
                assert_eq!(g_msgs.len(), 1);
                assert_eq!(g_msgs[0].body.as_deref(), Some("Group hello via SenderKey"));

                // Forged SyncMessage and forged Plaintext DataMessage were NOT stored.
                assert!(dao.search("FORGED SYNC")?.is_empty());
                assert!(dao.search("FORGED PLAINTEXT")?.is_empty());
                Ok(tid)
            })
            .unwrap();

        // Typing indicator resolved to Alice's thread ID; legitimate resend request surfaced.
        assert_eq!(*sink.typing.lock().unwrap(), vec![(alice_tid, true)]);
        assert_eq!(*sink.resend_requests.lock().unwrap(), 1);

        // 5) Outgoing message + Delivery & Read Receipt transitions.
        let out_id = processor
            .outgoing(alice_tid, Some("Bob reply"), None, None)
            .unwrap()
            .expect("outgoing inserted");
        let out_sent_at = bob_store
            .with_conn(|conn| {
                let dao = ChatDao::new(conn);
                let m = dao.message(out_id)?.unwrap();
                conn.execute("UPDATE message SET status = 1 WHERE id = ?1", [out_id])?;
                Ok(m.sent_at)
            })
            .unwrap();

        let delivery_receipt = Content {
            content: Some(content::Content::ReceiptMessage(ReceiptMessage {
                r#type: Some(receipt_message::Type::Delivery as i32),
                timestamp: vec![out_sent_at as u64],
            })),
            ..Default::default()
        };
        processor
            .process(&delivery_receipt, &alice_aci.service_id_string(), None)
            .unwrap();
        assert_eq!(
            bob_store
                .with_conn(|conn| Ok(ChatDao::new(conn).message(out_id)?.unwrap().status))
                .unwrap(),
            MESSAGE_STATUS_DELIVERED
        );

        let read_receipt = Content {
            content: Some(content::Content::ReceiptMessage(ReceiptMessage {
                r#type: Some(receipt_message::Type::Read as i32),
                timestamp: vec![out_sent_at as u64],
            })),
            ..Default::default()
        };
        processor
            .process(&read_receipt, &alice_aci.service_id_string(), None)
            .unwrap();
        assert_eq!(
            bob_store
                .with_conn(|conn| Ok(ChatDao::new(conn).message(out_id)?.unwrap().status))
                .unwrap(),
            MESSAGE_STATUS_READ
        );
    }

    #[tokio::test]
    async fn prekey_manager_replenishes_rotates_and_prunes_preserving_active_keys() {
        let db_file = TempDb::new("prekeys");
        let store = db_file.open(0x41);
        let mut rng = rand::rng();

        let aci = Aci::from_uuid_bytes([0x61; 16]);
        let pni = Pni::from_uuid_bytes([0x62; 16]);
        let aci_id = IdentityKeyPair::generate(&mut rng);
        let pni_id = IdentityKeyPair::generate(&mut rng);
        let prep = prepare_secondary_link(
            &make_provision_message(aci, pni, "+15551234567", &aci_id, &pni_id),
            "Still",
        )
        .unwrap();
        commit_secondary_link(&store, &prep, 2).unwrap();

        let mgr = crate::prekeys::PreKeyManager::new(store.clone());
        let t0 = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_millis() as i64;

        // Low counts -> replenish 100 EC + 100 Kyber; signed/last-resort are brand new so not rotated.
        let plan1 = mgr
            .plan_refresh(AccountKind::Aci, 0, 0, t0)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(plan1.one_time_ec.as_ref().unwrap().len(), 100);
        assert_eq!(plan1.one_time_kyber.as_ref().unwrap().len(), 100);
        assert!(plan1.signed.is_none());
        assert!(plan1.last_resort_kyber.is_none());
        mgr.commit_plan(&plan1).unwrap();

        // Healthy counts 1h later -> no-op.
        let plan_noop = mgr
            .plan_refresh(AccountKind::Aci, 50, 50, t0 + 3_600_000)
            .await
            .unwrap()
            .unwrap();
        assert!(plan_noop.is_empty());

        // 3 days later -> rotate signed EC + last-resort Kyber.
        let t3d = t0 + 3 * 24 * 3600 * 1000;
        let plan_rot = mgr
            .plan_refresh(AccountKind::Aci, 50, 50, t3d)
            .await
            .unwrap()
            .unwrap();
        assert!(plan_rot.signed.is_some());
        assert!(plan_rot.last_resort_kyber.is_some());
        mgr.commit_plan(&plan_rot).unwrap();
        assert_eq!(
            store
                .protocol_store(AccountKind::Aci)
                .load_all_signed_pre_keys()
                .unwrap()
                .len(),
            2
        );

        // 35 days after t0 -> old signed + old last-resort pruned, active keys strictly preserved.
        let t35d = t0 + 35 * 24 * 3600 * 1000;
        let pruned = mgr.clean_up_rotated(AccountKind::Aci, t35d).unwrap();
        assert_eq!(pruned, 2);
        assert_eq!(
            store
                .protocol_store(AccountKind::Aci)
                .load_all_signed_pre_keys()
                .unwrap()
                .len(),
            1
        );
        assert_eq!(
            store
                .protocol_store(AccountKind::Aci)
                .load_last_resort_kyber_pre_keys()
                .unwrap()
                .len(),
            1
        );
    }

    #[test]
    fn attachment_manager_downloads_into_encrypted_vault_and_inlines_long_text() {
        let db_file = TempDb::new("attachments");
        let store = db_file.open(0x42);
        let att_dir = std::env::temp_dir().join(format!(
            "still-att-test-{}",
            rand::Rng::random::<u64>(&mut rand::rng())
        ));
        let transport = Arc::new(SignalTransport::production().unwrap());
        let mgr =
            crate::attachments::AttachmentManager::new(store.clone(), transport, att_dir.clone());

        let (att_img, att_long, msg_long_id) = store
            .with_conn(|conn| {
                let dao = ChatDao::new(conn);
                let tid = dao.insert_thread(&ThreadRow {
                    id: 0,
                    recipient_id: None,
                    group_id: Some("g-att".into()),
                    group_master_key: None,
                    title: Some("Media".into()),
                    last_message_at: 1000,
                    snippet: None,
                    unread: 0,
                    expire_timer: 0,
                    group_revision: 1,
                    can_edit: false,
                    muted: false,
                    pinned: false,
                    blocked: false,
                    archived: false,
                })?;
                let m1 = dao.insert_message(&still_store::chats::MessageRow {
                    id: 0,
                    thread_id: tid,
                    sender_id: None,
                    sent_at: 1001,
                    received_at: 1001,
                    body: None,
                    attachment_count: 1,
                    status: 1,
                    expires_in: 0,
                    expire_started_at: None,
                    unread: false,
                    quote_text: None,
                    quote_author_id: None,
                    edited: false,
                    quote_sent_at: None,
                    kind: 0,
                    revision_at: None,
                })?;
                let a1 = dao.insert_attachment(&still_store::chats::AttachmentRow {
                    id: 0,
                    message_id: m1,
                    pointer: Some(vec![1]),
                    content_type: "image/jpeg".into(),
                    file_name: Some("photo.jpg".into()),
                    size: 64,
                    voice_note: false,
                    local_path: None,
                })?;
                let m2 = dao.insert_message(&still_store::chats::MessageRow {
                    id: 0,
                    thread_id: tid,
                    sender_id: None,
                    sent_at: 1002,
                    received_at: 1002,
                    body: Some("truncated...".into()),
                    attachment_count: 1,
                    status: 1,
                    expires_in: 0,
                    expire_started_at: None,
                    unread: false,
                    quote_text: None,
                    quote_author_id: None,
                    edited: false,
                    quote_sent_at: None,
                    kind: 0,
                    revision_at: None,
                })?;
                let a2 = dao.insert_attachment(&still_store::chats::AttachmentRow {
                    id: 0,
                    message_id: m2,
                    pointer: Some(vec![1]),
                    content_type: "text/x-signal-plain".into(),
                    file_name: None,
                    size: 128,
                    voice_note: false,
                    local_path: None,
                })?;
                Ok((
                    dao.attachment(a1)?.unwrap(),
                    dao.attachment(a2)?.unwrap(),
                    m2,
                ))
            })
            .unwrap();

        // 1) Image downloaded -> stored encrypted in AttachmentVault (plaintext absent on disk).
        let img_secret = b"TOP-SECRET-IMAGE-BYTES-NEVER-PLAINTEXT-ON-FLASH";
        let enc_img = still_signal::cdn::encrypt_attachment(img_secret).unwrap();
        assert!(
            mgr.store_decrypted_download(
                &att_img,
                &enc_img.ciphertext,
                &*enc_img.key,
                &enc_img.digest,
                Some(img_secret.len()),
            )
            .unwrap()
        );
        let stored_path = store
            .with_conn(|conn| {
                Ok(ChatDao::new(conn)
                    .attachment(att_img.id)?
                    .unwrap()
                    .local_path)
            })
            .unwrap()
            .expect("vault path recorded");
        let on_disk = std::fs::read(&stored_path).unwrap();
        assert!(!on_disk.windows(10).any(|w| w == b"TOP-SECRET"));
        let roundtrip = mgr
            .read_attachment_bytes(std::path::Path::new(&stored_path))
            .unwrap();
        assert_eq!(roundtrip.as_slice(), img_secret);

        // 2) Long text `text/x-signal-plain` -> inlined into `message.body` and attachment row deleted.
        let long_text = "This is a very long Signal message delivered via CDN attachment.";
        let enc_long = still_signal::cdn::encrypt_attachment(long_text.as_bytes()).unwrap();
        assert!(
            mgr.store_decrypted_download(
                &att_long,
                &enc_long.ciphertext,
                &*enc_long.key,
                &enc_long.digest,
                Some(long_text.len()),
            )
            .unwrap()
        );
        store
            .with_conn(|conn| {
                let dao = ChatDao::new(conn);
                assert_eq!(
                    dao.message(msg_long_id)?.unwrap().body.as_deref(),
                    Some(long_text)
                );
                assert!(dao.attachment(att_long.id)?.is_none());
                Ok(())
            })
            .unwrap();

        let _ = std::fs::remove_dir_all(&att_dir);
    }

    #[test]
    fn history_import_decrypts_and_imports_contacts_chats_messages_and_reactions() {
        let db_file = TempDb::new("history");
        let store = db_file.open(0x43);

        let self_aci = Aci::from_uuid_bytes([0x71; 16]);
        let alice_aci = Aci::from_uuid_bytes([0x72; 16]);
        let eph_key = [0x99u8; 32];
        let secrets = still_signal::backup::derive_history_backup_secrets(eph_key, self_aci);

        // Minimal protobuf encoder helpers for backup.proto frames.
        fn varint(mut v: u64, out: &mut Vec<u8>) {
            loop {
                let mut b = (v & 0x7f) as u8;
                v >>= 7;
                if v != 0 {
                    b |= 0x80;
                }
                out.push(b);
                if v == 0 {
                    break;
                }
            }
        }
        fn f_varint(field: u32, v: u64, out: &mut Vec<u8>) {
            varint((field as u64) << 3, out);
            varint(v, out);
        }
        fn f_bytes(field: u32, data: &[u8], out: &mut Vec<u8>) {
            varint(((field as u64) << 3) | 2, out);
            varint(data.len() as u64, out);
            out.extend_from_slice(data);
        }

        // Frame 0: BackupInfo (skipped).
        let frame_info = vec![0x08, 0x01];

        // Frame 1: Recipient #1 = Self (field 5 = Self {}).
        let mut r_self = Vec::new();
        f_varint(1, 1, &mut r_self);
        f_bytes(5, &[], &mut r_self);
        let mut frame_r_self = Vec::new();
        f_bytes(2, &r_self, &mut frame_r_self);

        // Frame 2: Recipient #2 = Alice Contact.
        let mut contact = Vec::new();
        f_bytes(
            1,
            libsignal_core::ServiceId::from(alice_aci)
                .raw_uuid()
                .as_bytes(),
            &mut contact,
        );
        f_varint(4, 15559990000, &mut contact);
        f_bytes(11, b"Alice", &mut contact);
        let mut r_alice = Vec::new();
        f_varint(1, 2, &mut r_alice);
        f_bytes(2, &contact, &mut r_alice);
        let mut frame_r_alice = Vec::new();
        f_bytes(2, &r_alice, &mut frame_r_alice);

        // Frame 3: Chat #10 with Alice (pinned=1, expireTimer=600_000ms).
        let mut chat = Vec::new();
        f_varint(1, 10, &mut chat);
        f_varint(2, 2, &mut chat);
        f_varint(4, 1, &mut chat); // pinnedOrder
        f_varint(5, 600_000, &mut chat); // expireTimerMs
        let mut frame_chat = Vec::new();
        f_bytes(3, &chat, &mut frame_chat);

        // Frame 4: ChatItem incoming message from Alice with reaction from Self.
        let mut text = Vec::new();
        f_bytes(1, b"Imported history hello!", &mut text);
        let mut reaction = Vec::new();
        f_bytes(1, "❤️".as_bytes(), &mut reaction);
        f_varint(2, 1, &mut reaction); // Self
        let mut standard = Vec::new();
        f_bytes(2, &text, &mut standard);
        f_bytes(6, &reaction, &mut standard);
        let mut incoming_details = Vec::new();
        f_varint(1, 1_700_000_000_500, &mut incoming_details);
        let mut item = Vec::new();
        f_varint(1, 10, &mut item);
        f_varint(2, 2, &mut item); // author Alice
        f_varint(3, 1_700_000_000_000, &mut item);
        f_bytes(8, &incoming_details, &mut item);
        f_bytes(11, &standard, &mut item);
        let mut frame_item = Vec::new();
        f_bytes(4, &item, &mut frame_item);

        let archive = still_signal::backup::encrypt_backup_frames(
            &[
                frame_info,
                frame_r_self,
                frame_r_alice,
                frame_chat,
                frame_item,
            ],
            &secrets,
        )
        .unwrap();

        let mut progress_steps = Vec::new();
        let count = crate::history::import_archive_bytes(
            &store,
            &self_aci.service_id_string(),
            eph_key,
            &archive,
            &mut |p| {
                if let Some(s) = p {
                    progress_steps.push(s.to_owned());
                }
            },
        )
        .unwrap();
        assert_eq!(count, 1);
        assert!(!progress_steps.is_empty());

        store
            .with_conn(|conn| {
                let dao = ChatDao::new(conn);
                let alice = dao
                    .recipient_by_aci(&alice_aci.service_id_string())?
                    .expect("alice imported");
                assert_eq!(alice.profile_name.as_deref(), Some("Alice"));
                assert_eq!(alice.e164.as_deref(), Some("+15559990000"));

                let thread = dao.thread_by_recipient(alice.id)?.expect("chat imported");
                assert!(thread.pinned);
                assert_eq!(thread.expire_timer, 600);
                assert_eq!(thread.snippet.as_deref(), Some("Imported history hello!"));

                let msgs = dao.messages(thread.id, 10)?;
                assert_eq!(msgs.len(), 1);
                assert_eq!(msgs[0].body.as_deref(), Some("Imported history hello!"));
                assert_eq!(msgs[0].reactions.as_deref(), Some("❤️"));
                Ok(())
            })
            .unwrap();
    }

    #[test]
    fn signup_primary_promotion_safety_retry_and_calls_bridge() {
        let db_file = TempDb::new("reg-calls");
        let store = db_file.open(0x44);
        let mut rng = rand::rng();

        let self_aci = Aci::from_uuid_bytes([0x81; 16]);
        let self_pni = Pni::from_uuid_bytes([0x82; 16]);
        let remote_aci = Aci::from_uuid_bytes([0x83; 16]);

        let aci_id = IdentityKeyPair::generate(&mut rng);
        let pni_id = IdentityKeyPair::generate(&mut rng);
        let bundle =
            crate::registration::PrimaryKeysBundle::generate(aci_id, pni_id, [0x55; 32]).unwrap();
        let resp = crate::registration::make_register_response(
            self_aci,
            Some(self_pni),
            Some("+15553334444".into()),
            true,
        );

        let pool = AccountEntropyPool::generate(&mut rng).to_string();
        crate::registration::commit_signup_account(
            &store,
            &bundle,
            &resp,
            Some("+15553334444"),
            Some(&pool),
            None,
            "Still User",
        )
        .unwrap();

        store
            .with_conn(|conn| {
                let acct = AccountDao::new(conn);
                assert_eq!(acct.device_id()?, 1);
                assert_eq!(
                    acct.get_string(keys::PIN_RESTORE_OFFERED)?.as_deref(),
                    Some("true")
                );
                assert_eq!(
                    acct.get_string(keys::PENDING_NAME)?.as_deref(),
                    Some("Still User")
                );
                Ok(())
            })
            .unwrap();

        // Store remote identity and test CallsBridge 32-byte key extraction + proto conversion.
        let remote_id = IdentityKeyPair::generate(&mut rng);
        store
            .protocol_store(AccountKind::Aci)
            .force_save_identity(&remote_aci.service_id_string(), remote_id.identity_key())
            .unwrap();
        let call_keys = crate::calls::peer_call_keys(&store, &remote_aci.service_id_string())
            .unwrap()
            .expect("call keys found");
        assert_eq!(call_keys.remote_public_key_32.len(), 32);
        assert_eq!(call_keys.local_public_key_32.len(), 32);

        let offer_proto = crate::calls::OutgoingCallMessage::Offer {
            call_id: 99,
            video: false,
            opaque: vec![1, 2, 3],
            destination_device_id: Some(1),
        }
        .into_proto();
        assert_eq!(offer_proto.offer.unwrap().id, Some(99));
        assert_eq!(offer_proto.destination_device_id, Some(1));

        // Safety-number approval & message retry via SendQueue.
        let new_remote_id = IdentityKeyPair::generate(&mut rng);
        let (retry_tid, retry_mid) = store
            .with_conn(|conn| {
                let dao = ChatDao::new(conn);
                let rid = dao.insert_recipient(&still_store::chats::RecipientRow {
                    id: 0,
                    aci: Some(remote_aci.service_id_string()),
                    pni: None,
                    e164: None,
                    name: Some("Remote".into()),
                    profile_key: None,
                    profile_name: None,
                    profile_fetched_at: 0,
                    expire_timer_version: 0,
                })?;
                let tid = dao.insert_thread(&ThreadRow {
                    id: 0,
                    recipient_id: Some(rid),
                    group_id: None,
                    group_master_key: None,
                    title: None,
                    last_message_at: 0,
                    snippet: None,
                    unread: 0,
                    expire_timer: 0,
                    group_revision: -1,
                    can_edit: false,
                    muted: false,
                    pinned: false,
                    blocked: false,
                    archived: false,
                })?;
                let mid = dao.insert_message(&still_store::chats::MessageRow {
                    id: 0,
                    thread_id: tid,
                    sender_id: None,
                    sent_at: 5000,
                    received_at: 5000,
                    body: Some("retry me".into()),
                    attachment_count: 0,
                    status: still_store::chats::MESSAGE_STATUS_FAILED,
                    expires_in: 0,
                    expire_started_at: None,
                    unread: false,
                    quote_text: None,
                    quote_author_id: None,
                    edited: false,
                    quote_sent_at: None,
                    kind: 0,
                    revision_at: None,
                })?;
                let k = format!(
                    "{}{}",
                    keys::PENDING_IDENTITY_PREFIX,
                    remote_aci.service_id_string()
                );
                AccountDao::new(conn).put_bytes(&k, &new_remote_id.identity_key().serialize())?;
                Ok((tid, mid))
            })
            .unwrap();
        let transport = Arc::new(SignalTransport::production().unwrap());
        let att_mgr = Arc::new(crate::attachments::AttachmentManager::new(
            store.clone(),
            transport,
            std::env::temp_dir(),
        ));
        let send_q =
            crate::sender::SendQueue::from_store(store.clone(), att_mgr, Arc::new(DesktopPower))
                .unwrap();
        send_q
            .approve_identity_and_retry(retry_mid, retry_tid)
            .unwrap();
        assert_eq!(
            store
                .protocol_store(AccountKind::Aci)
                .stored_identity_key(&remote_aci.service_id_string())
                .unwrap()
                .unwrap(),
            *new_remote_id.identity_key()
        );
        assert_eq!(
            store
                .with_conn(|conn| Ok(ChatDao::new(conn).message(retry_mid)?.unwrap().status))
                .unwrap(),
            still_store::chats::MESSAGE_STATUS_SENDING
        );

        // Primary promotion clears stale sessions while keeping device 1 + prekeys valid.
        store
            .with_conn(|conn| {
                conn.execute(
                    "INSERT INTO session (account, address, deviceId, record) VALUES (0, 'old', 2, X'01')",
                    [],
                )?;
                Ok(())
            })
            .unwrap();
        let new_bundle = crate::registration::PrimaryKeysBundle::generate(
            bundle.aci_identity,
            bundle.pni_identity,
            [0x55; 32],
        )
        .unwrap();
        crate::registration::commit_primary_promotion(&store, &new_bundle, &resp).unwrap();
        store
            .with_conn(|conn| {
                let sess_count: i64 =
                    conn.query_row("SELECT COUNT(*) FROM session", [], |r| r.get(0))?;
                assert_eq!(sess_count, 0);
                assert_eq!(AccountDao::new(conn).device_id()?, 1);
                Ok(())
            })
            .unwrap();
    }
}
