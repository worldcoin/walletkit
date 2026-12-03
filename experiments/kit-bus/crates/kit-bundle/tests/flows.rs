//! Runs the bundle's flows against a host simulated in Rust. The host only
//! ever sees serialized envelopes, as a native host would.

use std::sync::{Arc, Mutex};
use std::time::Duration;

use kit_bus::proto::{envelope::Kind, response, Envelope, Request, Response};
use kit_bus::{Bus, BusError, Code, Context};
use kit_protocol::authenticator::v1::{
    ApproveRegistrationRequest, CompleteRegistrationRequest, CredentialsServiceClient,
    ListCredentialsRequest, RegistrationServiceClient,
    SignRecoveryAgentChallengeRequest,
};
use kit_protocol::backup::v1::{BackupServiceClient, CreateBackupRequest};
use kit_protocol::host::v1::{
    AttestResponse, AttestationServiceClient, KeystoreServiceClient, SealRequest,
    SealResponse,
};
use kit_protocol::nfc::v1::{
    ChipReaderServiceClient, DataGroup, DocumentType, EnrollDocumentRequest,
    NfcServiceClient, ReadDocumentResponse,
};
use kit_protocol::orb::v1::{
    BindRecoveryAgentRequest, EnrollRequest, EnrollResponse, OrbServiceClient,
};
use kit_protocol::{issuer_schema_ids, parties};
use prost::Message;

const BUDGET: Duration = Duration::from_secs(5);

#[derive(Clone, Copy, PartialEq)]
enum Attestation {
    Works,
    BackendDown,
    NeverAnswers,
}

/// A device: the Rust bundle plus a simulated native host.
struct Device {
    bus: Bus,
    /// Frames the host received that were not requests for its services.
    inbox: Arc<Mutex<Vec<Envelope>>>,
}

impl Device {
    fn new(attestation: Attestation) -> Self {
        let bus = kitbus::assemble();
        let inbox = Arc::new(Mutex::new(Vec::new()));
        let host_bus = bus.clone();
        let host_inbox = inbox.clone();
        bus.attach_port(
            parties::APP,
            Arc::new(move |frame: Vec<u8>| {
                let envelope = Envelope::decode(frame.as_slice())
                    .expect("the router sends valid envelopes");
                let Some(Kind::Request(request)) = &envelope.kind else {
                    host_inbox.lock().unwrap().push(envelope);
                    return;
                };
                let Some(result) = serve_host_request(attestation, request) else {
                    return;
                };
                let reply = Envelope {
                    id: envelope.id,
                    from: String::new(),
                    to: envelope.from.clone(),
                    trace_id: envelope.trace_id.clone(),
                    kind: Some(Kind::Response(Response {
                        result: Some(result),
                    })),
                };
                host_bus
                    .deliver(&reply.encode_to_vec())
                    .expect("the router accepts the host's response");
            }),
        );
        bus.register_port_service(parties::HOST, AttestationServiceClient::SERVICE);
        bus.register_port_service(parties::HOST, KeystoreServiceClient::SERVICE);
        bus.register_port_service(
            parties::ISSUER_NFC,
            ChipReaderServiceClient::SERVICE,
        );
        Self { bus, inbox }
    }

    fn app(&self) -> kit_bus::BusHandle {
        self.bus.handle(parties::APP)
    }

    async fn enroll_orb(&self, signup_id: &str) -> Result<EnrollResponse, BusError> {
        OrbServiceClient::new(self.app(), parties::ISSUER_ORB)
            .enroll(
                &ctx(),
                EnrollRequest {
                    signup_id: signup_id.to_owned(),
                },
            )
            .await
    }

    async fn orb_credential_count(&self) -> usize {
        CredentialsServiceClient::new(
            self.bus.handle(parties::ISSUER_ORB),
            parties::AUTHENTICATOR,
        )
        .list_credentials(
            &ctx(),
            ListCredentialsRequest {
                issuer_schema_id: issuer_schema_ids::PROOF_OF_HUMANITY,
            },
        )
        .await
        .expect("the Orb kit may list its own credentials")
        .credentials
        .len()
    }

    /// "from -> to Method" for every request routed so far.
    fn requests(&self) -> Vec<String> {
        self.bus
            .trace(false)
            .into_iter()
            .filter(|event| !event.is_response)
            .map(|event| {
                let method = event
                    .method
                    .rsplit('/')
                    .next()
                    .unwrap_or_default()
                    .to_owned();
                format!("{} -> {} {method}", event.from, event.to)
            })
            .collect()
    }
}

fn serve_host_request(
    attestation: Attestation,
    request: &Request,
) -> Option<response::Result> {
    let payload = match request.method.as_str() {
        "worldid.host.v1.AttestationService/Attest" => match attestation {
            Attestation::Works => AttestResponse {
                token: "attested".to_owned(),
            }
            .encode_to_vec(),
            Attestation::BackendDown => {
                return Some(response::Result::Error(
                    BusError::upstream("attestation-gateway", 503, 3).into(),
                ))
            }
            Attestation::NeverAnswers => return None,
        },
        "worldid.host.v1.KeystoreService/Seal" => {
            let request = SealRequest::decode(request.payload.as_slice())
                .expect("valid seal request");
            let mut sealed = format!("sealed[{}]:", request.key_label).into_bytes();
            sealed.extend(request.plaintext);
            SealResponse { sealed }.encode_to_vec()
        }
        "worldid.nfc.v1.ChipReaderService/ReadDocument" => ReadDocumentResponse {
            data_groups: vec![
                DataGroup {
                    name: "DG1".to_owned(),
                    data: b"mrz".to_vec(),
                },
                DataGroup {
                    name: "SOD".to_owned(),
                    data: b"signed-hashes".to_vec(),
                },
            ],
            active_authentication_signature: b"chip-signature".to_vec(),
        }
        .encode_to_vec(),
        other => {
            return Some(response::Result::Error(
                BusError::unimplemented(other).into(),
            ))
        }
    };
    Some(response::Result::Payload(payload))
}

fn ctx() -> Context {
    Context::root(parties::APP, BUDGET)
}

#[tokio::test]
async fn orb_enrollment_attests_gets_a_sub_and_stores_the_credential() {
    let device = Device::new(Attestation::Works);

    let enrolled = device.enroll_orb("signup-1").await.unwrap();

    assert_eq!(enrolled.credential_id, 1);
    assert_eq!(enrolled.expires_at, 1_900_000_000);
    assert_eq!(device.orb_credential_count().await, 1);
    assert_eq!(
        device.requests()[..4],
        [
            "app -> issuer/orb Enroll",
            "issuer/orb -> host Attest",
            "issuer/orb -> authenticator GenerateCredentialSub",
            "issuer/orb -> authenticator StoreCredential",
        ]
    );
}

#[tokio::test]
async fn recovery_agent_binding_needs_one_call_from_the_app() {
    let device = Device::new(Attestation::Works);

    OrbServiceClient::new(device.app(), parties::ISSUER_ORB)
        .bind_recovery_agent(&ctx(), BindRecoveryAgentRequest {})
        .await
        .unwrap();

    assert_eq!(
        device.requests(),
        [
            "app -> issuer/orb BindRecoveryAgent",
            "issuer/orb -> authenticator SignRecoveryAgentChallenge",
        ]
    );
}

#[tokio::test]
async fn document_enrollment_reads_the_chip_through_the_host() {
    let device = Device::new(Attestation::Works);

    let enrolled = NfcServiceClient::new(device.app(), parties::ISSUER_NFC)
        .enroll_document(
            &ctx(),
            EnrollDocumentRequest {
                document_type: DocumentType::Passport as i32,
            },
        )
        .await
        .unwrap();

    assert_eq!(enrolled.credential_id, 1);
    assert_eq!(
        device.requests(),
        [
            "app -> issuer/nfc EnrollDocument",
            "issuer/nfc -> issuer/nfc ReadDocument",
            "issuer/nfc -> host Attest",
            "issuer/nfc -> authenticator GenerateCredentialSub",
            "issuer/nfc -> authenticator StoreCredential",
        ]
    );
}

#[tokio::test]
async fn registration_moves_the_selected_credential_and_its_package_to_a_new_device() {
    let old_device = Device::new(Attestation::Works);
    let new_device = Device::new(Attestation::Works);
    old_device.enroll_orb("signup-1").await.unwrap();

    let approved =
        RegistrationServiceClient::new(old_device.app(), parties::AUTHENTICATOR)
            .approve_registration(
                &ctx(),
                ApproveRegistrationRequest {
                    issuer_schema_ids: vec![issuer_schema_ids::PROOF_OF_HUMANITY],
                    supported_attachment_kinds: vec![
                        kit_orb::ATTACHMENT_KIND.to_owned()
                    ],
                },
            )
            .await
            .unwrap();
    let completed =
        RegistrationServiceClient::new(new_device.app(), parties::AUTHENTICATOR)
            .complete_registration(
                &ctx(),
                CompleteRegistrationRequest {
                    sealed_response: approved.sealed_response,
                },
            )
            .await
            .unwrap();

    assert_eq!(completed.imported_credentials, 1);
    assert_eq!(completed.imported_attachments, 1);
    assert!(completed.ignored_attachment_kinds.is_empty());
    assert_eq!(new_device.orb_credential_count().await, 1);
}

#[tokio::test]
async fn registration_preview_lists_what_would_travel_without_the_data() {
    let device = Device::new(Attestation::Works);
    device.enroll_orb("signup-1").await.unwrap();

    let preview = RegistrationServiceClient::new(device.app(), parties::AUTHENTICATOR)
        .preview_registration(
            &ctx(),
            ApproveRegistrationRequest {
                issuer_schema_ids: vec![issuer_schema_ids::PROOF_OF_HUMANITY],
                supported_attachment_kinds: vec![kit_orb::ATTACHMENT_KIND.to_owned()],
            },
        )
        .await
        .unwrap();

    assert_eq!(preview.credential_count, 1);
    let attachments: Vec<(&str, u32, bool)> = preview
        .attachments
        .iter()
        .map(|summary| {
            (
                summary.kind.as_str(),
                summary.size_bytes,
                summary.contains_biometric_data,
            )
        })
        .collect();
    assert_eq!(attachments, [("poh_ad_v1", 25, true)]);
}

#[tokio::test]
async fn registration_sends_no_package_of_a_kind_the_new_device_did_not_list() {
    let old_device = Device::new(Attestation::Works);
    let new_device = Device::new(Attestation::Works);
    old_device.enroll_orb("signup-1").await.unwrap();

    let approved =
        RegistrationServiceClient::new(old_device.app(), parties::AUTHENTICATOR)
            .approve_registration(
                &ctx(),
                ApproveRegistrationRequest {
                    issuer_schema_ids: vec![issuer_schema_ids::PROOF_OF_HUMANITY],
                    supported_attachment_kinds: Vec::new(),
                },
            )
            .await
            .unwrap();
    let completed =
        RegistrationServiceClient::new(new_device.app(), parties::AUTHENTICATOR)
            .complete_registration(
                &ctx(),
                CompleteRegistrationRequest {
                    sealed_response: approved.sealed_response,
                },
            )
            .await
            .unwrap();

    assert_eq!(completed.imported_credentials, 1);
    assert_eq!(completed.imported_attachments, 0);
}

#[tokio::test]
async fn backup_contains_the_vault_and_every_issuers_packages() {
    let device = Device::new(Attestation::Works);
    device.enroll_orb("signup-1").await.unwrap();
    NfcServiceClient::new(device.app(), parties::ISSUER_NFC)
        .enroll_document(
            &ctx(),
            EnrollDocumentRequest {
                document_type: DocumentType::Passport as i32,
            },
        )
        .await
        .unwrap();

    let backup = BackupServiceClient::new(device.app(), parties::BACKUP)
        .create_backup(&ctx(), CreateBackupRequest {})
        .await
        .unwrap();

    let entries: Vec<(&str, &str)> = backup
        .manifest
        .iter()
        .map(|entry| (entry.designator.as_str(), entry.path.as_str()))
        .collect();
    assert_eq!(
        entries,
        [
            ("credential_vault", "account.vault"),
            ("document_pkg", "document/9303.pcp"),
            ("orb_pkg", "orb/package-0.pcp"),
        ]
    );
    assert!(backup.manifest.iter().all(|entry| entry.size_bytes > 0));
}

#[tokio::test]
async fn an_issuer_kit_cannot_read_another_issuers_credentials() {
    let device = Device::new(Attestation::Works);
    device.enroll_orb("signup-1").await.unwrap();

    let error = CredentialsServiceClient::new(
        device.bus.handle(parties::ISSUER_NFC),
        parties::AUTHENTICATOR,
    )
    .list_credentials(
        &ctx(),
        ListCredentialsRequest {
            issuer_schema_id: issuer_schema_ids::PROOF_OF_HUMANITY,
        },
    )
    .await
    .unwrap_err();

    assert_eq!(error.code, Code::PermissionDenied);
}

#[tokio::test]
async fn only_the_orb_kit_can_ask_for_an_on_chain_key_signature() {
    let device = Device::new(Attestation::Works);

    let error = CredentialsServiceClient::new(device.app(), parties::AUTHENTICATOR)
        .sign_recovery_agent_challenge(
            &ctx(),
            SignRecoveryAgentChallengeRequest {
                challenge: b"challenge".to_vec(),
            },
        )
        .await
        .unwrap_err();

    assert_eq!(error.code, Code::PermissionDenied);
}

#[tokio::test]
async fn an_upstream_failure_on_the_host_reaches_the_app_and_stores_nothing() {
    let device = Device::new(Attestation::BackendDown);

    let error = device.enroll_orb("signup-1").await.unwrap_err();

    assert_eq!(error.code, Code::Upstream);
    assert!(error.retryable);
    let upstream = error.upstream.unwrap();
    assert_eq!(
        (
            upstream.dependency.as_str(),
            upstream.http_status,
            upstream.attempts
        ),
        ("attestation-gateway", 503, 3)
    );
    assert_eq!(device.orb_credential_count().await, 0);
}

#[tokio::test]
async fn a_host_service_that_never_answers_fails_the_flow_at_its_deadline() {
    let device = Device::new(Attestation::NeverAnswers);
    let short = Context::root(parties::APP, Duration::from_millis(100));

    let error = OrbServiceClient::new(device.app(), parties::ISSUER_ORB)
        .enroll(
            &short,
            EnrollRequest {
                signup_id: "signup-1".to_owned(),
            },
        )
        .await
        .unwrap_err();

    assert_eq!(error.code, Code::DeadlineExceeded);
    assert!(error.retryable);
    assert_eq!(device.orb_credential_count().await, 0);
}

#[tokio::test]
async fn kits_report_host_services_that_were_never_registered() {
    let bus = kitbus::assemble();

    let missing: Vec<(String, String, String)> = bus
        .missing_requirements()
        .into_iter()
        .map(|needed| (needed.required_by, needed.party, needed.service))
        .collect();

    let expect = |by: &str, party: &str, service: &str| {
        (by.to_owned(), party.to_owned(), service.to_owned())
    };
    assert_eq!(
        missing,
        [
            expect("issuer/orb", "host", "worldid.host.v1.AttestationService"),
            expect(
                "issuer/nfc",
                "issuer/nfc",
                "worldid.nfc.v1.ChipReaderService"
            ),
            expect("issuer/nfc", "host", "worldid.host.v1.AttestationService"),
            expect("backup", "host", "worldid.host.v1.KeystoreService"),
        ]
    );
}

#[tokio::test]
async fn a_request_sent_as_bytes_by_the_host_gets_its_response_as_bytes() {
    let device = Device::new(Attestation::Works);
    let request = Envelope {
        id: 7,
        from: "issuer/orb".to_owned(),
        to: parties::ISSUER_ORB.to_owned(),
        trace_id: vec![9; 16],
        kind: Some(Kind::Request(Request {
            method: "worldid.orb.v1.OrbService/Enroll".to_owned(),
            payload: EnrollRequest {
                signup_id: "signup-1".to_owned(),
            }
            .encode_to_vec(),
            deadline_ms: 5_000,
        })),
    };

    device.bus.deliver(&request.encode_to_vec()).unwrap();
    let reply = wait_for_reply(&device).await;

    assert_eq!(
        (reply.id, reply.from.as_str(), reply.to.as_str()),
        (7, "issuer/orb", "app")
    );
    assert_eq!(reply.trace_id, vec![9; 16]);
    let Some(Kind::Response(Response {
        result: Some(response::Result::Payload(payload)),
    })) = reply.kind
    else {
        panic!("expected a successful response, got {:?}", reply.kind);
    };
    assert_eq!(
        EnrollResponse::decode(payload.as_slice())
            .unwrap()
            .credential_id,
        1
    );
    assert_eq!(device.requests()[0], "app -> issuer/orb Enroll");
}

async fn wait_for_reply(device: &Device) -> Envelope {
    for _ in 0..200 {
        if let Some(reply) = device.inbox.lock().unwrap().pop() {
            return reply;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    panic!("the router sent no response");
}
