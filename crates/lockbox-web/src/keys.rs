use lockbox_protocol::crypto::keys::{
    generate_keypair, parse_secret_key, public_key_pem, secret_key_pem,
};
use lockbox_protocol::crypto::{CryptoError, SigningKey};
use zeroize::Zeroizing;

pub struct KeyFiles {
    pub secret_pem: Zeroizing<String>,
    pub public_pem: String,
}

pub fn generate_key_files() -> Result<KeyFiles, CryptoError> {
    let key = generate_keypair();
    Ok(KeyFiles {
        secret_pem: secret_key_pem(&key)?,
        public_pem: public_key_pem(&key.verifying_key())?,
    })
}

pub fn load_identity(secret_pem: &str) -> Result<SigningKey, CryptoError> {
    parse_secret_key(secret_pem)
}
