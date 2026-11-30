mod support;

use std::time::{SystemTime, UNIX_EPOCH};

use lockbox_protocol::chunk::CHUNK_LEN;
use lockbox_protocol::crypto::SigningKey;
use lockbox_protocol::crypto::keys::generate_keypair;
use lockbox_protocol::{ErrorCode, FileId, ProtocolError};
use lockbox_web::error::FlowError;
use lockbox_web::flows::{fetch, parse_file_id, upload};
use support::TestServer;

fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs()
}

async fn upload_to(
    server: &TestServer,
    owner: &SigningKey,
    plaintext: &[u8],
    to: &[&SigningKey],
) -> FileId {
    let recipients: Vec<_> = to.iter().map(|key| key.verifying_key()).collect();
    let mut socket = server.socket().await;
    upload(&mut socket, owner, plaintext, &recipients, now())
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
async fn recipient_gets_the_exact_bytes_back() {
    let server = TestServer::start().await;
    let owner = generate_keypair();
    let recipient = generate_keypair();
    let plaintext: Vec<u8> = (0..2 * CHUNK_LEN + 5).map(|i| (i % 251) as u8).collect();
    let id = upload_to(&server, &owner, &plaintext, &[&recipient]).await;

    let mut socket = server.socket().await;
    let fetched = fetch(&mut socket, &recipient, id).await.unwrap();

    assert_eq!(fetched, plaintext);
}

#[tokio::test]
async fn empty_file_comes_back_empty() {
    let server = TestServer::start().await;
    let owner = generate_keypair();
    let id = upload_to(&server, &owner, &[], &[&owner]).await;

    let mut socket = server.socket().await;

    assert!(fetch(&mut socket, &owner, id).await.unwrap().is_empty());
}

#[tokio::test]
async fn owner_not_on_the_list_is_denied() {
    let server = TestServer::start().await;
    let owner = generate_keypair();
    let recipient = generate_keypair();
    let id = upload_to(&server, &owner, b"secret", &[&recipient]).await;

    let mut socket = server.socket().await;

    assert!(denied(fetch(&mut socket, &owner, id).await));
}

#[tokio::test]
async fn unknown_id_is_denied_like_a_missing_file() {
    let server = TestServer::start().await;
    let key = generate_keypair();
    let mut socket = server.socket().await;

    assert!(denied(fetch(&mut socket, &key, FileId::random()).await));
}

#[test]
fn parse_file_id_rejects_spaces_and_wrong_length() {
    let id = FileId::random();

    assert_eq!(parse_file_id(&id.to_string()).unwrap(), id);
    assert!(matches!(
        parse_file_id(&format!(" {id}")),
        Err(FlowError::Protocol(ProtocolError::InvalidFileId))
    ));
    assert!(matches!(
        parse_file_id("short"),
        Err(FlowError::Protocol(ProtocolError::InvalidFileId))
    ));
}
