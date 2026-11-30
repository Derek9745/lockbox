use lockbox_protocol::FileId;
use lockbox_protocol::crypto::{SigningKey, VerifyingKey};

use crate::browser::clock::now_secs;
use crate::error::FlowError;
use crate::flows::{self, Uploaded};
use crate::socket::BrowserSocket;

pub struct RemoteServer {
    url: String,
}

impl RemoteServer {
    pub fn new(url: &str) -> Self {
        Self {
            url: url.trim().to_owned(),
        }
    }

    pub async fn upload(
        &self,
        owner: &SigningKey,
        plaintext: &[u8],
        recipients: &[VerifyingKey],
    ) -> Result<Uploaded, FlowError> {
        flows::ensure_fits(plaintext.len() as u64)?;
        let mut socket = BrowserSocket::connect(&self.url)?;
        flows::upload(&mut socket, owner, plaintext, recipients, now_secs()).await
    }

    pub async fn fetch(&self, key: &SigningKey, file_id: FileId) -> Result<Vec<u8>, FlowError> {
        let mut socket = BrowserSocket::connect(&self.url)?;
        flows::fetch(&mut socket, key, file_id).await
    }

    pub async fn delete(&self, key: &SigningKey, file_id: FileId) -> Result<(), FlowError> {
        let mut socket = BrowserSocket::connect(&self.url)?;
        flows::delete(&mut socket, key, file_id).await
    }
}
