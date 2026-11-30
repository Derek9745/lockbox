mod support;

use std::time::{SystemTime, UNIX_EPOCH};

use lockbox_protocol::crypto::SigningKey;
use lockbox_protocol::crypto::keys::generate_keypair;
use lockbox_protocol::{ErrorCode, FileId, ProtocolError};
use lockbox_web::error::FlowError;
use lockbox_web::flows::{delete, fetch, upload};
use support::TestServer;

fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs()
}

async fn upload_to(server: &TestServer, owner: &SigningKey, to: &SigningKey) -> FileId {
    let mut socket = server.socket().await;
    upload(&mut socket, owner, b"data", &[to.verifying_key()], now())
        .await
        .unwrap()
        .file_id
}

fn denied(result: Result<impl std::fmt::Debug, FlowError>) -> bool {
    matches!(
        result,
        Err(FlowError::Protocol(ProtocolError::Remote(
            ErrorCode::Denied
        )))
    )
}

#[tokio::test]
async fn owner_deletes_and_a_later_fetch_is_denied() {
    let server = TestServer::start().await;
    let owner = generate_keypair();
    let recipient = generate_keypair();
    let id = upload_to(&server, &owner, &recipient).await;

    let mut socket = server.socket().await;
    delete(&mut socket, &owner, id).await.unwrap();

    let mut socket = server.socket().await;
    assert!(denied(fetch(&mut socket, &recipient, id).await));
}

#[tokio::test]
async fn recipient_who_is_not_owner_cannot_delete() {
    let server = TestServer::start().await;
    let owner = generate_keypair();
    let recipient = generate_keypair();
    let id = upload_to(&server, &owner, &recipient).await;

    let mut socket = server.socket().await;
    assert!(denied(delete(&mut socket, &recipient, id).await));

    let mut socket = server.socket().await;
    assert_eq!(fetch(&mut socket, &recipient, id).await.unwrap(), b"data");
}

#[tokio::test]
async fn deleting_twice_is_denied() {
    let server = TestServer::start().await;
    let owner = generate_keypair();
    let id = upload_to(&server, &owner, &owner).await;

    let mut socket = server.socket().await;
    delete(&mut socket, &owner, id).await.unwrap();

    let mut socket = server.socket().await;
    assert!(denied(delete(&mut socket, &owner, id).await));
}
