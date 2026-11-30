use lockbox_protocol::crypto::keys::{encode_public_key, generate_keypair, public_key_pem};
use lockbox_protocol::crypto::{CryptoError, VerifyingKey};
use lockbox_web::contacts::{ContactBook, ContactError};

fn key() -> VerifyingKey {
    generate_keypair().verifying_key()
}

#[test]
fn adds_a_contact_from_pem_and_from_base64() {
    let alice = key();
    let bob = key();
    let mut book = ContactBook::new();

    book.add("Alice", &public_key_pem(&alice).unwrap()).unwrap();
    book.add("Bob", &encode_public_key(&bob)).unwrap();

    let contacts = book.contacts();
    assert_eq!(contacts.len(), 2);
    assert_eq!(
        (contacts[0].name.as_str(), contacts[0].key),
        ("Alice", alice)
    );
    assert_eq!((contacts[1].name.as_str(), contacts[1].key), ("Bob", bob));
}

#[test]
fn key_text_with_surrounding_whitespace_is_accepted() {
    let alice = key();
    let bob = key();
    let mut book = ContactBook::new();

    book.add(
        "Alice",
        &format!("\n  {}  \n", public_key_pem(&alice).unwrap()),
    )
    .unwrap();
    book.add("Bob", &format!("  {}\n", encode_public_key(&bob)))
        .unwrap();

    assert_eq!(book.contacts()[0].key, alice);
    assert_eq!(book.contacts()[1].key, bob);
}

#[test]
fn names_are_trimmed() {
    let mut book = ContactBook::new();

    book.add("  Alice  ", &encode_public_key(&key())).unwrap();

    assert_eq!(book.contacts()[0].name, "Alice");
}

#[test]
fn empty_or_blank_name_is_rejected() {
    let mut book = ContactBook::new();
    let text = encode_public_key(&key());

    assert!(matches!(book.add("", &text), Err(ContactError::EmptyName)));
    assert!(matches!(
        book.add("   ", &text),
        Err(ContactError::EmptyName)
    ));
    assert!(book.contacts().is_empty());
}

#[test]
fn duplicate_key_is_rejected() {
    let mut book = ContactBook::new();
    let text = encode_public_key(&key());
    book.add("Alice", &text).unwrap();

    assert!(matches!(
        book.add("Bob", &text),
        Err(ContactError::DuplicateKey)
    ));
    assert_eq!(book.contacts().len(), 1);
}

#[test]
fn duplicate_name_is_rejected() {
    let mut book = ContactBook::new();
    book.add("Alice", &encode_public_key(&key())).unwrap();

    assert!(matches!(
        book.add("Alice", &encode_public_key(&key())),
        Err(ContactError::DuplicateName)
    ));
    assert_eq!(book.contacts().len(), 1);
}

#[test]
fn invalid_key_text_is_rejected() {
    let mut book = ContactBook::new();

    assert!(matches!(
        book.add("Alice", "not a key"),
        Err(ContactError::InvalidKey(CryptoError::Base64(_)))
    ));
    assert!(matches!(
        book.add(
            "Alice",
            "-----BEGIN PUBLIC KEY-----\nAAAA\n-----END PUBLIC KEY-----"
        ),
        Err(ContactError::InvalidKey(_))
    ));
    assert!(book.contacts().is_empty());
}

#[test]
fn json_round_trip_keeps_order() {
    let mut book = ContactBook::new();
    book.add("Zed", &encode_public_key(&key())).unwrap();
    book.add("Amy", &encode_public_key(&key())).unwrap();

    let loaded = ContactBook::from_json(&book.to_json());

    assert_eq!(loaded.contacts(), book.contacts());
}

#[test]
fn corrupt_json_gives_an_empty_book() {
    for text in [
        "",
        "{",
        "[1, 2]",
        r#"[{"name": "x"}]"#,
        r#"[{"name": "x", "key": "zzz"}]"#,
    ] {
        assert!(ContactBook::from_json(text).contacts().is_empty(), "{text}");
    }
}

#[test]
fn rename_and_remove_work() {
    let alice = key();
    let bob = key();
    let mut book = ContactBook::new();
    book.add("Alice", &encode_public_key(&alice)).unwrap();
    book.add("Bob", &encode_public_key(&bob)).unwrap();

    book.rename(&alice, "Alicia").unwrap();
    assert_eq!(book.contacts()[0].name, "Alicia");
    book.rename(&alice, "Alicia").unwrap();
    assert!(matches!(
        book.rename(&alice, "Bob"),
        Err(ContactError::DuplicateName)
    ));
    assert!(matches!(
        book.rename(&alice, " "),
        Err(ContactError::EmptyName)
    ));
    assert!(matches!(
        book.rename(&key(), "Carol"),
        Err(ContactError::UnknownContact)
    ));

    book.remove(&alice);
    assert_eq!(book.contacts().len(), 1);
    assert_eq!(book.contacts()[0].key, bob);
}

#[test]
fn check_validates_without_adding() {
    let alice = key();
    let mut book = ContactBook::new();
    book.add("Alice", &encode_public_key(&alice)).unwrap();
    let bob = key();

    assert_eq!(book.check("Bob", &encode_public_key(&bob)).unwrap(), bob);
    assert!(matches!(
        book.check("Bob", &encode_public_key(&alice)),
        Err(ContactError::DuplicateKey)
    ));
    assert!(matches!(
        book.check("Alice", &encode_public_key(&bob)),
        Err(ContactError::DuplicateName)
    ));
    assert_eq!(book.contacts().len(), 1);
}

#[test]
fn blank_key_text_is_reported_as_empty() {
    let book = ContactBook::new();

    assert!(matches!(
        book.check("Alice", ""),
        Err(ContactError::EmptyKey)
    ));
    assert!(matches!(
        book.check("Alice", "  \n "),
        Err(ContactError::EmptyKey)
    ));
}

#[test]
fn add_returns_the_added_key() {
    let alice = key();
    let mut book = ContactBook::new();

    assert_eq!(
        book.add("Alice", &encode_public_key(&alice)).unwrap(),
        alice
    );
}
