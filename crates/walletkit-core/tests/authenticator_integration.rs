#![allow(missing_docs, clippy::missing_docs_in_private_items)]

mod common;

use std::sync::Arc;

use walletkit_core::defaults::STAGING_WORLD_ID_REGISTRY;
use walletkit_core::error::WalletKitError;
use walletkit_core::Authenticator;
use world_id_proof::artifacts::dummy::DummyZkArtifactSource;

#[tokio::test]
async fn missing_account_allows_registration() {
    let _ = rustls::crypto::ring::default_provider().install_default();
    let mut server = mockito::Server::new_async().await;
    let _packed = server
        .mock("POST", "/packed-account")
        .with_header("content-type", "application/json")
        .with_status(400)
        .with_body(r#"{"code":"account_does_not_exist","message":"Unknown address"}"#)
        .create_async()
        .await;
    let result = Authenticator::init_verified(
        &[9u8; 32],
        test_config(server.url()),
        Arc::new(DummyZkArtifactSource),
        common::create_test_credential_store(),
        None,
        None,
    )
    .await;
    assert!(
        matches!(result, Err(WalletKitError::AccountDoesNotExist)),
        "{result:?}"
    );
    drop(server);
}

fn test_config(url: String) -> world_id_core::primitives::Config {
    use world_id_core::primitives::{Config, ServiceEndpoint};
    Config::new(
        None,
        480,
        STAGING_WORLD_ID_REGISTRY,
        ServiceEndpoint::direct(url.clone()),
        ServiceEndpoint::direct(url),
        vec![],
        2,
    )
    .unwrap()
}

#[tokio::test]
async fn verifies_signup_before_returning_a_handle() {
    use walletkit_core::authenticator::RecoveryData;
    let _ = rustls::crypto::ring::default_provider().install_default();
    let mut server = mockito::Server::new_async().await;
    let seed = [9u8; 32];
    let keys = RecoveryData::from_seed(&seed).unwrap();
    let _packed = server
        .mock("POST", "/packed-account")
        .with_header("content-type", "application/json")
        .with_body(r#"{"packed_account_data":"0x2a"}"#)
        .create_async()
        .await;
    let initial_agent = alloy::primitives::Address::with_last_byte(42);
    let account = serde_json::json!({
        "recovery_address": initial_agent,
        "authenticator_addresses": [keys.authenticator_address],
        "authenticator_pubkeys": [keys.authenticator_pubkey],
        "offchain_signer_commitment": keys.offchain_signer_commitment,
        "recovery_counter": "0x0",
    });
    let response = server
        .mock("POST", "/enrollment")
        .match_body(mockito::Matcher::Json(
            serde_json::json!({"leaf_index":"0x2a"}),
        ))
        .with_header("content-type", "application/json")
        .with_body(
            serde_json::json!({"original": account, "current": account}).to_string(),
        )
        .expect(2)
        .create_async()
        .await;
    let url = server.url();
    let init = |expected| {
        Authenticator::init_verified(
            &seed,
            test_config(url.clone()),
            Arc::new(DummyZkArtifactSource),
            common::create_test_credential_store(),
            expected,
            None,
        )
    };
    assert!(matches!(
        init(None).await,
        Err(WalletKitError::UnauthorizedAuthenticator)
    ));
    assert_eq!(init(Some(initial_agent)).await.unwrap().leaf_index(), 42);
    response.assert_async().await;
    response.remove_async().await;
    let mut wrong = account.clone();
    wrong["authenticator_pubkeys"] = serde_json::json!(["0x1"]);
    let _wrong_key = server
        .mock("POST", "/enrollment")
        .with_header("content-type", "application/json")
        .with_body(serde_json::json!({"original":wrong,"current":account}).to_string())
        .create_async()
        .await;
    assert!(matches!(
        init(Some(initial_agent)).await,
        Err(WalletKitError::UnauthorizedAuthenticator)
    ));
    drop(server);
}

#[tokio::test]
async fn replacement_seed_requires_the_pinned_recovery_agent() {
    use walletkit_core::authenticator::RecoveryData;
    use walletkit_core::defaults::POH_RECOVERY_AGENT_ADDRESS_STAGING;
    let _ = rustls::crypto::ring::default_provider().install_default();
    let mut server = mockito::Server::new_async().await;
    let seed = [7u8; 32];
    let packed = (alloy::primitives::U256::from(1) << 224usize)
        | alloy::primitives::U256::from(42);
    let _packed = server
        .mock("POST", "/packed-account")
        .with_header("content-type", "application/json")
        .with_body(serde_json::json!({"packed_account_data":packed}).to_string())
        .create_async()
        .await;
    let enrollment = |seed: &[u8], agent: alloy::primitives::Address| {
        let keys = RecoveryData::from_seed(seed).unwrap();
        serde_json::json!({
            "recovery_address": agent,
            "authenticator_addresses": [keys.authenticator_address],
            "authenticator_pubkeys": [keys.authenticator_pubkey],
            "offchain_signer_commitment": keys.offchain_signer_commitment,
            "recovery_counter": "0x1",
        })
    };
    let original = enrollment(&[9u8; 32], alloy::primitives::Address::ZERO);
    let recovered = enrollment(&seed, POH_RECOVERY_AGENT_ADDRESS_STAGING);
    let history = serde_json::json!({
        "original": original,
        "latest_recovery": recovered,
        "current": recovered,
    });
    let _history = server
        .mock("POST", "/enrollment")
        .with_header("content-type", "application/json")
        .with_body(history.to_string())
        .create_async()
        .await;
    let init = |trusted| {
        Authenticator::init_verified(
            &seed,
            test_config(server.url()),
            Arc::new(DummyZkArtifactSource),
            common::create_test_credential_store(),
            None,
            Some(trusted),
        )
    };
    assert!(matches!(
        init(alloy::primitives::Address::with_last_byte(1)).await,
        Err(WalletKitError::UnauthorizedAuthenticator)
    ));
    assert_eq!(
        init(POH_RECOVERY_AGENT_ADDRESS_STAGING)
            .await
            .unwrap()
            .leaf_index(),
        42
    );
    drop(server);
}
