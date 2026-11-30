use lockbox_protocol::chunk::CHUNK_LEN;
use lockbox_protocol::codec::{decode, encode};
use lockbox_protocol::crypto::envelope::{Envelope, MIN_CIPHERTEXT_LEN};
use lockbox_protocol::crypto::{SigningKey, VerifyingKey};
use lockbox_protocol::message::{MAX_CIPHERTEXT_LEN, MAX_LIFETIME_SECS};
use lockbox_protocol::transfer::write_chunk;
use lockbox_protocol::{
    Challenge, Chunk, FileHeader, FileId, ProtocolError, Purpose, Request, Response, SignedRequest,
};
use serde::Serialize;
use std::str::FromStr;

use crate::error::FlowError;
use crate::socket::Socket;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Uploaded {
    pub file_id: FileId,
    pub expires_at: u64,
}

struct Connection<'a, S> {
    socket: &'a mut S,
}

impl<'a, S: Socket> Connection<'a, S> {
    fn new(socket: &'a mut S) -> Self {
        Self { socket }
    }

    async fn send<T: Serialize>(&mut self, message: &T) -> Result<(), FlowError> {
        self.socket.send(encode(message)?).await?;
        Ok(())
    }

    async fn receive(&mut self) -> Result<Response, FlowError> {
        let bytes = self.socket.receive().await?;
        match decode(&bytes)? {
            Response::Error(code) => Err(ProtocolError::Remote(code).into()),
            response => Ok(response),
        }
    }

    async fn expect(&mut self, expected: Response) -> Result<(), FlowError> {
        if self.receive().await? != expected {
            return Err(ProtocolError::UnexpectedMessage.into());
        }
        Ok(())
    }

    async fn challenge(
        &mut self,
        request: Request,
        purpose: Purpose,
        file_id: Option<FileId>,
    ) -> Result<Challenge, FlowError> {
        self.send(&request).await?;

        let Response::Challenge(challenge) = self.receive().await? else {
            return Err(ProtocolError::UnexpectedMessage.into());
        };

        if challenge.purpose() != purpose || file_id.is_some_and(|id| id != challenge.file_id()) {
            return Err(ProtocolError::ChallengeMismatch.into());
        }

        Ok(challenge)
    }
}

pub fn ensure_fits(plaintext_len: u64) -> Result<(), FlowError> {
    if plaintext_len > MAX_CIPHERTEXT_LEN - MIN_CIPHERTEXT_LEN as u64 {
        return Err(FlowError::TooLarge);
    }
    Ok(())
}

pub async fn upload<S: Socket>(
    socket: &mut S,
    owner: &SigningKey,
    plaintext: &[u8],
    recipients: &[VerifyingKey],
    now_secs: u64,
) -> Result<Uploaded, FlowError> {
    ensure_fits(plaintext.len() as u64)?;

    let (envelope, ciphertext) =
        Envelope::encrypt_to_recipients(plaintext, recipients)?.into_parts();
    let header = FileHeader {
        envelope,
        ciphertext_len: ciphertext.len() as u64,
        expires_at: now_secs + MAX_LIFETIME_SECS,
    };
    header.validate()?;

    let mut connection = Connection::new(socket);
    let challenge = connection
        .challenge(Request::BeginUpload, Purpose::Upload, None)
        .await?;
    let file_id = challenge.file_id();

    connection
        .send(&Request::Upload {
            proof: SignedRequest::answer(&challenge, owner),
            header,
        })
        .await?;
    connection.expect(Response::ReadyForUpload).await?;

    for piece in ciphertext.chunks(CHUNK_LEN) {
        connection
            .send(&Request::UploadChunk(Chunk::new(piece.to_vec())?))
            .await?;
    }

    let Response::Uploaded {
        file_id: uploaded_id,
        expires_at,
    } = connection.receive().await?
    else {
        return Err(ProtocolError::UnexpectedMessage.into());
    };

    if uploaded_id != file_id {
        return Err(ProtocolError::ChallengeMismatch.into());
    }

    Ok(Uploaded {
        file_id,
        expires_at,
    })
}

pub async fn fetch<S: Socket>(
    socket: &mut S,
    key: &SigningKey,
    file_id: FileId,
) -> Result<Vec<u8>, FlowError> {
    let mut connection = Connection::new(socket);
    let challenge = connection
        .challenge(
            Request::BeginFetch { file_id },
            Purpose::Fetch,
            Some(file_id),
        )
        .await?;

    connection
        .send(&Request::Fetch(SignedRequest::answer(&challenge, key)))
        .await?;
    let Response::FetchReady(header) = connection.receive().await? else {
        return Err(ProtocolError::UnexpectedMessage.into());
    };
    header.validate()?;

    let mut ciphertext = Vec::with_capacity(header.ciphertext_len as usize);
    let mut remaining = header.ciphertext_len;
    while remaining > 0 {
        let Response::Chunk(chunk) = connection.receive().await? else {
            return Err(ProtocolError::UnexpectedMessage.into());
        };
        remaining = write_chunk(&chunk, &mut ciphertext, remaining).await?;
    }

    Ok(header.recipient.decrypt(key, &ciphertext)?)
}

pub async fn delete<S: Socket>(
    socket: &mut S,
    key: &SigningKey,
    file_id: FileId,
) -> Result<(), FlowError> {
    let mut connection = Connection::new(socket);
    let challenge = connection
        .challenge(
            Request::BeginDelete { file_id },
            Purpose::Delete,
            Some(file_id),
        )
        .await?;

    connection
        .send(&Request::Delete(SignedRequest::answer(&challenge, key)))
        .await?;
    connection.expect(Response::Deleted).await
}

pub fn parse_file_id(text: &str) -> Result<FileId, FlowError> {
    Ok(FileId::from_str(text)?)
}
