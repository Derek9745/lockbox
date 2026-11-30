use lockbox_protocol::crypto::keys::parse_public_key;
use lockbox_web::contacts::ContactBook;
use lockbox_web::keys::{generate_key_files, load_identity};

#[test]
fn generated_files_parse_back_to_the_same_pair() {
    let files = generate_key_files().unwrap();

    let secret = load_identity(&files.secret_pem).unwrap();
    let public = parse_public_key(&files.public_pem).unwrap();

    assert_eq!(secret.verifying_key(), public);
}

#[test]
fn every_generation_is_a_new_pair() {
    let first = generate_key_files().unwrap();
    let second = generate_key_files().unwrap();

    assert_ne!(first.public_pem, second.public_pem);
}

#[test]
fn public_pem_loads_as_a_contact() {
    let files = generate_key_files().unwrap();
    let mut book = ContactBook::new();

    book.add("Me", &files.public_pem).unwrap();

    assert_eq!(
        book.contacts()[0].key,
        load_identity(&files.secret_pem).unwrap().verifying_key()
    );
}

#[test]
fn load_identity_rejects_a_public_key_file() {
    let files = generate_key_files().unwrap();

    assert!(load_identity(&files.public_pem).is_err());
}
