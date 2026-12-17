use super::*;
use crate::{
    authenticator::RecoveryData,
    defaults::STAGING_WORLD_ID_REGISTRY,
    storage::{
        tests_utils::{temp_root_path, InMemoryStorageProvider},
        StorageProvider,
    },
};
use mockito::{Matcher, Mock, Server};
use serde_json::json;
use world_id_core::primitives::ServiceEndpoint;
use world_id_core::Signer;
use world_id_proof::artifacts::dummy::DummyZkArtifactSource;

const SEED: [u8; 32] = [9; 32];

fn client(server: &Server, provider: &InMemoryStorageProvider) -> Onboarding {
    let _ = rustls::crypto::ring::default_provider().install_default();
    let endpoint = ServiceEndpoint::direct(server.url());
    Onboarding {
        config: Config::new(
            None,
            480,
            STAGING_WORLD_ID_REGISTRY,
            endpoint.clone(),
            endpoint,
            vec![],
            2,
        )
        .unwrap(),
        artifacts: Arc::new(DummyZkArtifactSource),
        store: Arc::new(CredentialStore::from_provider(provider).unwrap()),
        trusted_agent: None,
    }
}

fn lookup(server: &mut Server, seed: &[u8]) -> Mock {
    let address = Signer::from_seed_bytes(seed)
        .unwrap()
        .onchain_signer_address();
    server
        .mock("POST", "/packed-account")
        .match_body(Matcher::Json(json!({"authenticator_address":address})))
        .with_header("content-type", "application/json")
}

fn missing(server: &mut Server, seed: &[u8]) -> Mock {
    lookup(server, seed)
        .with_status(400)
        .with_body(r#"{"code":"account_does_not_exist","message":"Unknown address"}"#)
}

async fn account(
    server: &mut Server,
    seed: &[u8],
    leaf: &str,
    agent: Address,
) -> (Mock, Mock) {
    let keys = RecoveryData::from_seed(seed).unwrap();
    let packed = lookup(server, seed)
        .with_body(json!({"packed_account_data":leaf}).to_string())
        .create_async()
        .await;
    let state = json!({
        "recovery_address":agent,
        "authenticator_addresses":[keys.authenticator_address],
        "authenticator_pubkeys":[keys.authenticator_pubkey],
        "offchain_signer_commitment":keys.offchain_signer_commitment,
        "recovery_counter":"0x0",
    });
    let history = server
        .mock("POST", "/enrollment")
        .match_body(Matcher::Json(json!({"leaf_index":leaf})))
        .with_header("content-type", "application/json")
        .with_body(json!({"original":state,"current":state}).to_string())
        .create_async()
        .await;
    (packed, history)
}

async fn registration(server: &mut Server, other: &[u8]) -> (Mock, Mock) {
    let create = server.mock("POST", "/create-account")
        .match_body(Matcher::PartialJson(json!({"authenticator_addresses":[
            Signer::from_seed_bytes(other).unwrap().onchain_signer_address()
        ]})))
        .with_header("content-type","application/json")
        .with_body(r#"{"request_id":"gw_test","kind":"create_account","status":{"state":"queued"}}"#)
        .expect(1).create_async().await;
    let status = server.mock("GET", "/status/gw_test")
        .with_header("content-type","application/json")
        .with_body(r#"{"request_id":"gw_test","kind":"create_account","status":{"state":"finalized","tx_hash":"0x1234"}}"#)
        .create_async().await;
    (create, status)
}

#[test]
fn fallback_derivation_is_stable() {
    assert_eq!(
        hex::encode(alternate_seed(&SEED).unwrap().as_slice()),
        "2a4358e5c110ca5e28b5d5bd5cf6ea98ba11e5bcf04b3300f1d7e8ff3afdbcbe"
    );
}

#[tokio::test]
async fn only_signup_registers_the_alternate_and_pins_the_verified_leaf() {
    let mut server = Server::new_async().await;
    let provider = InMemoryStorageProvider::new(temp_root_path());
    let app = client(&server, &provider);
    let alternate = alternate_seed(&SEED).unwrap();
    let other = alternate.as_slice();
    let (primary, _) =
        account(&mut server, &SEED, "0x1", Address::with_last_byte(1)).await;
    let absent = missing(&mut server, other).expect(3).create_async().await;
    let (create, _status) = registration(&mut server, other).await;
    assert!(matches!(
        app.run(&SEED, Intent::Open).await,
        Err(WalletKitError::UnauthorizedAuthenticator)
    ));
    let (registered, history) = account(&mut server, other, "0x2", Address::ZERO).await;
    let created = app.run(&SEED, Intent::Signup).await.unwrap();
    assert_eq!(created.leaf_index(), 2);
    assert_eq!(
        created.authenticator_pubkey().unwrap(),
        RecoveryData::from_seed(other).unwrap().authenticator_pubkey
    );
    created.init_storage(100).unwrap();
    absent.assert_async().await;
    absent.remove_async().await;
    primary.remove_async().await;
    let reopened = client(&server, &provider);
    assert_eq!(
        reopened
            .run(&SEED, Intent::Open)
            .await
            .unwrap()
            .leaf_index(),
        2
    );
    let _released = missing(&mut server, &SEED).create_async().await;
    let restored = client(&server, &InMemoryStorageProvider::new(temp_root_path()));
    assert_eq!(
        restored
            .run(&SEED, Intent::Open)
            .await
            .unwrap()
            .leaf_index(),
        2
    );
    registered.remove_async().await;
    history.remove_async().await;
    let _different = account(&mut server, other, "0x3", Address::ZERO).await;
    assert!(matches!(
        reopened.run(&SEED, Intent::Signup).await,
        Err(WalletKitError::UnauthorizedAuthenticator)
    ));
    create.assert_async().await;
    app.store.destroy_storage().unwrap();
    assert!(provider
        .blob_store()
        .read("signup_path.bin".into())
        .unwrap()
        .is_none());
    drop(server);
}

#[tokio::test]
async fn ambiguous_accounts_and_unavailable_history_never_trigger_signup() {
    let mut server = Server::new_async().await;
    let app = client(&server, &InMemoryStorageProvider::new(temp_root_path()));
    let create = server
        .mock("POST", "/create-account")
        .expect(0)
        .create_async()
        .await;
    let (_, history) = account(&mut server, &SEED, "0x1", Address::ZERO).await;
    let other = alternate_seed(&SEED).unwrap();
    let _alternate = account(&mut server, other.as_slice(), "0x2", Address::ZERO).await;
    assert!(matches!(
        app.run(&SEED, Intent::Signup).await,
        Err(WalletKitError::UnauthorizedAuthenticator)
    ));
    history.remove_async().await;
    for status in [403, 404, 500] {
        let unavailable = server
            .mock("POST", "/enrollment")
            .match_body(Matcher::Json(json!({"leaf_index":"0x1"})))
            .with_status(status)
            .create_async()
            .await;
        assert!(matches!(
            app.run(&SEED, Intent::Signup).await,
            Err(WalletKitError::NetworkError { .. })
        ));
        unavailable.assert_async().await;
        unavailable.remove_async().await;
    }
    create.assert_async().await;
    drop(server);
}

#[tokio::test]
async fn stale_membership_cannot_authorize_another_signup() {
    let mut server = Server::new_async().await;
    let app = client(&server, &InMemoryStorageProvider::new(temp_root_path()));
    let (packed, _) = account(&mut server, &SEED, "0x1", Address::ZERO).await;
    packed.remove_async().await;
    let packed = (alloy_core::primitives::U256::from(1) << 224usize)
        | alloy_core::primitives::U256::from(1);
    let _stale = lookup(&mut server, &SEED)
        .with_body(json!({"packed_account_data":packed}).to_string())
        .create_async()
        .await;
    let create = server
        .mock("POST", "/create-account")
        .expect(0)
        .create_async()
        .await;
    assert!(matches!(
        app.run(&SEED, Intent::Signup).await,
        Err(WalletKitError::UnauthorizedAuthenticator)
    ));
    create.assert_async().await;
    drop(server);
}

#[tokio::test]
async fn same_device_recovery_can_replace_an_alternate_key_on_the_same_leaf() {
    let mut server = Server::new_async().await;
    let provider = InMemoryStorageProvider::new(temp_root_path());
    let first = client(&server, &provider);
    let _released = missing(&mut server, &SEED).create_async().await;
    let alt = alternate_seed(&SEED).unwrap();
    let (_, original_history) =
        account(&mut server, alt.as_slice(), "0x2", Address::ZERO).await;
    first
        .run(&SEED, Intent::Open)
        .await
        .unwrap()
        .init_storage(100)
        .unwrap();
    original_history.remove_async().await;
    drop(first);
    let mut app = client(&server, &provider);
    let replacement = [7; 32];
    let other = alternate_seed(&replacement).unwrap();
    let _free = missing(&mut server, other.as_slice()).create_async().await;
    let packed = (alloy_core::primitives::U256::from(1) << 224usize)
        | alloy_core::primitives::U256::from(2);
    let _new = lookup(&mut server, &replacement)
        .with_body(json!({"packed_account_data":packed}).to_string())
        .create_async()
        .await;
    let agent = Address::with_last_byte(1);
    let keys = RecoveryData::from_seed(&replacement).unwrap();
    let recovered = json!({
        "recovery_address":agent,
        "authenticator_addresses":[keys.authenticator_address],
        "authenticator_pubkeys":[keys.authenticator_pubkey],
        "offchain_signer_commitment":keys.offchain_signer_commitment,
        "recovery_counter":"0x1"
    });
    let original = RecoveryData::from_seed(alt.as_slice()).unwrap();
    let original = json!({
        "recovery_address":Address::ZERO,
        "authenticator_addresses":[original.authenticator_address],
        "authenticator_pubkeys":[original.authenticator_pubkey],
        "offchain_signer_commitment":original.offchain_signer_commitment
    });
    let _recovery = server.mock("POST","/enrollment")
        .with_header("content-type","application/json")
        .with_body(json!({"original":original, "latest_recovery":recovered,"current":recovered}).to_string())
        .create_async().await;
    assert!(app.run(&replacement, Intent::Open).await.is_err());
    app.trusted_agent = Some(agent);
    let auth = app.run(&replacement, Intent::Open).await.unwrap();
    auth.init_storage(101).unwrap();
    assert_eq!(auth.leaf_index(), 2);
    app.store.destroy_storage().unwrap();
    drop(server);
}

#[tokio::test]
async fn duplicate_signup_requires_confirmed_conflict_before_retrying() {
    let mut server = Server::new_async().await;
    let app = client(&server, &InMemoryStorageProvider::new(temp_root_path()));
    let initial = missing(&mut server, &SEED).expect(2).create_async().await;
    let alt = alternate_seed(&SEED).unwrap();
    let other = alt.as_slice();
    let absent = missing(&mut server, other).expect(2).create_async().await;
    let duplicate = server
        .mock("POST", "/create-account")
        .with_status(400)
        .with_header("content-type", "application/json")
        .with_body(r#"{"code":"authenticator_already_exists","message":"Duplicate"}"#)
        .expect(1)
        .create_async()
        .await;
    let (retry, _status) = registration(&mut server, other).await;
    let _primary = account(&mut server, &SEED, "0x1", Address::with_last_byte(1)).await;
    let _alternate = account(&mut server, other, "0x2", Address::ZERO).await;
    let auth = app.run(&SEED, Intent::Signup).await.unwrap();
    assert_eq!(auth.leaf_index(), 2);
    for request in [initial, absent, duplicate, retry] {
        request.assert_async().await;
    }
    drop(server);
}

#[tokio::test]
async fn existing_vault_rejects_another_leaf_before_a_pin_is_saved() {
    let mut server = Server::new_async().await;
    let provider = InMemoryStorageProvider::new(temp_root_path());
    client(&server, &provider).store.init(42, 100).unwrap();
    let app = client(&server, &provider);
    let _registered = account(&mut server, &SEED, "0x1", Address::ZERO).await;
    let alternate = alternate_seed(&SEED).unwrap();
    let _absent = missing(&mut server, alternate.as_slice())
        .create_async()
        .await;
    let auth = app.run(&SEED, Intent::Open).await.unwrap();
    assert!(auth.init_storage(101).is_err());
    assert!(provider
        .blob_store()
        .read("signup_path.bin".into())
        .unwrap()
        .is_none());
    app.store.destroy_storage().unwrap();
    drop(server);
}
