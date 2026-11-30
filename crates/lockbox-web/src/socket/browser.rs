use futures_util::{SinkExt, StreamExt};
use gloo_net::websocket::futures::WebSocket;
use gloo_net::websocket::{Message, WebSocketError};

use super::{Socket, SocketError};

pub struct BrowserSocket {
    inner: WebSocket,
}

impl BrowserSocket {
    pub fn connect(url: &str) -> Result<Self, SocketError> {
        let inner =
            WebSocket::open(url).map_err(|error| SocketError::Transport(Box::new(error)))?;
        Ok(Self { inner })
    }
}

impl Socket for BrowserSocket {
    async fn send(&mut self, bytes: Vec<u8>) -> Result<(), SocketError> {
        self.inner
            .send(Message::Bytes(bytes))
            .await
            .map_err(SocketError::from)
    }

    async fn receive(&mut self) -> Result<Vec<u8>, SocketError> {
        match self.inner.next().await {
            None => Err(SocketError::Closed),
            Some(Err(error)) => Err(error.into()),
            Some(Ok(Message::Bytes(bytes))) => Ok(bytes),
            Some(Ok(Message::Text(_))) => Err(SocketError::NotBinary),
        }
    }
}

impl From<WebSocketError> for SocketError {
    fn from(error: WebSocketError) -> Self {
        match error {
            WebSocketError::ConnectionClose(_) => Self::Closed,
            other => Self::Transport(Box::new(other)),
        }
    }
}
