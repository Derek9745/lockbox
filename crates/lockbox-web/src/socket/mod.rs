#[cfg(target_arch = "wasm32")]
mod browser;

use std::future::Future;

#[cfg(target_arch = "wasm32")]
pub use browser::BrowserSocket;

#[derive(Debug, thiserror::Error)]
pub enum SocketError {
    #[error("the connection was closed")]
    Closed,

    #[error("the server sent a text message")]
    NotBinary,

    #[error("the connection failed")]
    Transport(#[source] Box<dyn std::error::Error>),
}

pub trait Socket {
    fn send(&mut self, bytes: Vec<u8>) -> impl Future<Output = Result<(), SocketError>>;

    fn receive(&mut self) -> impl Future<Output = Result<Vec<u8>, SocketError>>;
}
