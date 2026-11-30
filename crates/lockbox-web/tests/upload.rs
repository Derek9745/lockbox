mod support;

use std::time::{SystemTime, UNIX_EPOCH};

use lockbox_protocol::chunk::CHUNK_LEN;
use lockbox_protocol::codec::decode;
use lockbox_protocol::crypto::envelope::MIN_CIPHERTEXT_LEN;
use lockbox_protocol::crypto::keys::generate_keypair;
use lockbox_protocol::message::{MAX_CIPHERTEXT_LEN, MAX_LIFETIME_SECS};
use lockbox_protocol::{ErrorCode, ProtocolError, Request, Response};
use lockbox_web::error::FlowError;
use lockbox_web::flows::{ensure_fits, upload};
use lockbox_web::socket::SocketError;
use support::{ScriptedSocket, TestServer};

fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs()
}

fn max_plaintext_len() -> usize {
    MAX_CIPHERTEXT_LEN as usize - MIN_CIPHERTEXT_LEN
}

#[test]
fn ensure_fits_accepts_the_limit_and_rejects_one_byte_more() {
    assert!(ensure_fits(0).is_ok());
    assert!(ensure_fits(max_plaintext_len() as u64).is_ok());
    assert!(matches!(
        ensure_fits(max_plaintext_len() as u64 + 1),
        Err(FlowError::TooLarge)
    ));
    assert!(matches!(ensure_fits(u64::MAX), Err(FlowError::TooLarge)));
}

#[tokio::test]
async fn upload_returns_the_servers_file_id_and_expiry() {
    let server = TestServer::start().await;
    let owner = generate_keypair();
    let mut socket = server.socket().await;
    let requested = now();

    let uploaded = upload(
        &mut socket,
        &owner,
        b"hello",
        &[owner.verifying_key()],
        requested,
    )
    .await
    .unwrap();

    assert_eq!(uploaded.expires_at, requested + MAX_LIFETIME_SECS);
}

#[tokio::test]
async fn expiry_is_clamped_to_the_servers_maximum() {
    let server = TestServer::start().await;
    let owner = generate_keypair();
    let mut socket = server.socket().await;
    let real_now = now();

    let uploaded = upload(
        &mut socket,
        &owner,
        b"hello",
        &[owner.verifying_key()],
        real_now + 10_000,
    )
    .await
    .unwrap();

    assert!(uploaded.expires_at <= real_now + MAX_LIFETIME_SECS + 5);
}

#[tokio::test]
async fn upload_splits_a_multi_chunk_file() {
    let server = TestServer::start().await;
    let owner = generate_keypair();
    let mut socket = server.socket().await;
    let plaintext = vec![7u8; 2 * CHUNK_LEN + 1];

    upload(
        &mut socket,
        &owner,
        &plaintext,
        &[owner.verifying_key()],
        now(),
    )
    .await
    .unwrap();

    assert_eq!(socket.sent, 2 + 3);
}

#[tokio::test]
async fn empty_file_uploads() {
    let server = TestServer::start().await;
    let owner = generate_keypair();
    let mut socket = server.socket().await;

    upload(&mut socket, &owner, &[], &[owner.verifying_key()], now())
        .await
        .unwrap();

    assert_eq!(socket.sent, 2 + 1);
}

#[tokio::test]
async fn file_at_the_size_limit_uploads() {
    let server = TestServer::start().await;
    let owner = generate_keypair();
    let mut socket = server.socket().await;
    let plaintext = vec![1u8; max_plaintext_len()];

    upload(
        &mut socket,
        &owner,
        &plaintext,
        &[owner.verifying_key()],
        now(),
    )
    .await
    .unwrap();

    assert_eq!(socket.sent, 2 + MAX_CIPHERTEXT_LEN as usize / CHUNK_LEN);
}

#[tokio::test]
async fn one_byte_over_the_limit_is_rejected_before_any_message_is_sent() {
    let server = TestServer::start().await;
    let owner = generate_keypair();
    let mut socket = server.socket().await;
    let plaintext = vec![1u8; max_plaintext_len() + 1];

    let result = upload(
        &mut socket,
        &owner,
        &plaintext,
        &[owner.verifying_key()],
        now(),
    )
    .await;

    assert!(matches!(result, Err(FlowError::TooLarge)));
    assert_eq!(socket.sent, 0);
}

#[tokio::test]
async fn owner_listed_twice_is_one_recipient() {
    let server = TestServer::start().await;
    let owner = generate_keypair();
    let mut socket = server.socket().await.recording();
    let key = owner.verifying_key();

    upload(&mut socket, &owner, b"hello", &[key, key], now())
        .await
        .unwrap();

    let Request::Upload { header, .. } = decode(&socket.frames[1]).unwrap() else {
        panic!("second frame is not the upload request");
    };
    assert_eq!(header.envelope.recipients().count(), 1);
}

#[tokio::test]
async fn server_denial_is_reported_as_remote_denied() {
    let owner = generate_keypair();
    let mut socket = ScriptedSocket::replying(&[Response::Error(ErrorCode::Denied)]);

    let result = upload(
        &mut socket,
        &owner,
        b"hello",
        &[owner.verifying_key()],
        now(),
    )
    .await;

    assert!(matches!(
        result,
        Err(FlowError::Protocol(ProtocolError::Remote(
            ErrorCode::Denied
        )))
    ));
}

#[tokio::test]
async fn closed_socket_mid_transfer_is_a_socket_error() {
    let server = TestServer::start().await;
    let owner = generate_keypair();
    let mut socket = server.socket().await.failing_after(3);
    let plaintext = vec![7u8; 2 * CHUNK_LEN];

    let result = upload(
        &mut socket,
        &owner,
        &plaintext,
        &[owner.verifying_key()],
        now(),
    )
    .await;

    assert!(matches!(
        result,
        Err(FlowError::Socket(SocketError::Closed))
    ));
}
