use lockbox_protocol::crypto::CryptoError;
use lockbox_protocol::crypto::keys::{
    generate_keypair, parse_public_key, parse_secret_key, public_key_pem, save_public_key,
    save_secret_key, secret_key_pem,
};

#[test]
fn secret_key_round_trips_through_text() {
    let key = generate_keypair();
    let pem = secret_key_pem(&key).unwrap();
    let parsed = parse_secret_key(&pem).unwrap();
    assert_eq!(parsed.to_bytes(), key.to_bytes());
}

#[test]
fn public_key_round_trips_through_text() {
    let public = generate_keypair().verifying_key();
    let pem = public_key_pem(&public).unwrap();
    assert_eq!(parse_public_key(&pem).unwrap(), public);
}

#[test]
fn text_matches_what_save_writes() {
    let dir = tempfile::tempdir().unwrap();
    let key = generate_keypair();
    let secret_path = dir.path().join("id.pem");
    let public_path = dir.path().join("id.pub.pem");
    save_secret_key(&secret_path, &key).unwrap();
    save_public_key(&public_path, &key.verifying_key()).unwrap();

    assert_eq!(
        std::fs::read_to_string(secret_path).unwrap(),
        *secret_key_pem(&key).unwrap()
    );
    assert_eq!(
        std::fs::read_to_string(public_path).unwrap(),
        public_key_pem(&key.verifying_key()).unwrap()
    );
}

#[test]
fn parse_rejects_garbage_text() {
    assert!(matches!(
        parse_secret_key("garbage"),
        Err(CryptoError::Pkcs8(_))
    ));
    assert!(matches!(
        parse_public_key("garbage"),
        Err(CryptoError::Spki(_))
    ));
}
