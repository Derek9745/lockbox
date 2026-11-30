use lockbox_protocol::crypto::keys::{decode_public_key, encode_public_key, parse_public_key};
use lockbox_protocol::crypto::{CryptoError, VerifyingKey};
use serde::{Deserialize, Serialize};

const PEM_MARKER: &str = "-----BEGIN";

#[derive(Debug, thiserror::Error)]
pub enum ContactError {
    #[error("the name is empty")]
    EmptyName,

    #[error("the key is empty")]
    EmptyKey,

    #[error("a contact with this key already exists")]
    DuplicateKey,

    #[error("a contact with this name already exists")]
    DuplicateName,

    #[error("there is no contact with this key")]
    UnknownContact,

    #[error("the key is not valid")]
    InvalidKey(#[from] CryptoError),
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Contact {
    pub name: String,
    pub key: VerifyingKey,
}

impl Contact {
    fn parse_key(text: &str) -> Result<VerifyingKey, CryptoError> {
        let text = text.trim();
        if text.starts_with(PEM_MARKER) {
            parse_public_key(text)
        } else {
            decode_public_key(text)
        }
    }
}

#[derive(Serialize, Deserialize)]
struct StoredContact {
    name: String,
    key: String,
}

impl From<&Contact> for StoredContact {
    fn from(contact: &Contact) -> Self {
        Self {
            name: contact.name.clone(),
            key: encode_public_key(&contact.key),
        }
    }
}

impl TryFrom<StoredContact> for Contact {
    type Error = CryptoError;

    fn try_from(stored: StoredContact) -> Result<Self, Self::Error> {
        Ok(Self {
            name: stored.name,
            key: decode_public_key(&stored.key)?,
        })
    }
}

#[derive(Clone, Debug, Default)]
pub struct ContactBook {
    contacts: Vec<Contact>,
}

impl ContactBook {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn from_json(text: &str) -> Self {
        let contacts = serde_json::from_str::<Vec<StoredContact>>(text)
            .ok()
            .and_then(|stored| {
                stored
                    .into_iter()
                    .map(Contact::try_from)
                    .collect::<Result<Vec<_>, _>>()
                    .ok()
            })
            .unwrap_or_default();
        Self { contacts }
    }

    pub fn to_json(&self) -> String {
        let stored: Vec<StoredContact> = self.contacts.iter().map(StoredContact::from).collect();
        serde_json::to_string(&stored).unwrap_or_default()
    }

    pub fn contacts(&self) -> &[Contact] {
        &self.contacts
    }

    pub fn check(&self, name: &str, key_text: &str) -> Result<VerifyingKey, ContactError> {
        let name = name.trim();
        if name.is_empty() {
            return Err(ContactError::EmptyName);
        }
        if key_text.trim().is_empty() {
            return Err(ContactError::EmptyKey);
        }
        let key = Contact::parse_key(key_text)?;
        if self.contacts.iter().any(|contact| contact.key == key) {
            return Err(ContactError::DuplicateKey);
        }
        if self.contacts.iter().any(|contact| contact.name == name) {
            return Err(ContactError::DuplicateName);
        }
        Ok(key)
    }

    pub fn add(&mut self, name: &str, key_text: &str) -> Result<VerifyingKey, ContactError> {
        let key = self.check(name, key_text)?;
        self.contacts.push(Contact {
            name: name.trim().to_owned(),
            key,
        });
        Ok(key)
    }

    pub fn rename(&mut self, key: &VerifyingKey, name: &str) -> Result<(), ContactError> {
        let name = name.trim();
        if name.is_empty() {
            return Err(ContactError::EmptyName);
        }
        if self
            .contacts
            .iter()
            .any(|contact| contact.key != *key && contact.name == name)
        {
            return Err(ContactError::DuplicateName);
        }
        let contact = self
            .contacts
            .iter_mut()
            .find(|contact| contact.key == *key)
            .ok_or(ContactError::UnknownContact)?;
        contact.name = name.to_owned();
        Ok(())
    }

    pub fn remove(&mut self, key: &VerifyingKey) {
        self.contacts.retain(|contact| contact.key != *key);
    }
}
