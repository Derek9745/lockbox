use lockbox_protocol::ProtocolError;
use lockbox_protocol::crypto::CryptoError;

use crate::socket::SocketError;

#[derive(Debug, thiserror::Error)]
pub enum FlowError {
    #[error("the file exceeds the 64 MiB encrypted size limit")]
    TooLarge,

    #[error(transparent)]
    Protocol(#[from] ProtocolError),

    #[error(transparent)]
    Crypto(#[from] CryptoError),

    #[error(transparent)]
    Socket(#[from] SocketError),
}
