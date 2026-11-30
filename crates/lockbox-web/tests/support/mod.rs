#![allow(dead_code)]

use std::collections::VecDeque;
use std::sync::Arc;

use futures_util::{SinkExt, StreamExt};
use lockbox_protocol::Response;
use lockbox_protocol::codec::encode;
use lockbox_server::adapters::driven::{DiskStore, SystemClock};
use lockbox_server::app::assemble;
use lockbox_server::transport::websocket::serve;
use lockbox_web::socket::{Socket, SocketError};
use tempfile::TempDir;
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::oneshot;
use tokio_tungstenite::tungstenite::Message;
use tokio_tungstenite::{MaybeTlsStream, WebSocketStream, connect_async};

pub struct TestServer {
    pub url: String,
    stop: Option<oneshot::Sender<()>>,
    _dir: TempDir,
}

impl TestServer {
    pub async fn start() -> Self {
        let dir = tempfile::tempdir().unwrap();
        let store = Arc::new(DiskStore::new(dir.path().join("storage")).await.unwrap());
        let assembled = assemble(Arc::new(SystemClock), store);
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("ws://{}", listener.local_addr().unwrap());
        let (stop, stopped) = oneshot::channel::<()>();

        tokio::spawn(async move {
            let (result, ()) = tokio::join!(
                serve(listener, assembled.services, async {
                    let _ = stopped.await;
                }),
                assembled.worker.run(),
            );
            result.unwrap();
        });

        Self {
            url,
            stop: Some(stop),
            _dir: dir,
        }
    }

    pub async fn socket(&self) -> TestSocket {
        TestSocket::connect(&self.url).await
    }
}

impl Drop for TestServer {
    fn drop(&mut self) {
        if let Some(stop) = self.stop.take() {
            let _ = stop.send(());
        }
    }
}

pub struct TestSocket {
    stream: WebSocketStream<MaybeTlsStream<TcpStream>>,
    fail_after: Option<usize>,
    recording: bool,
    pub sent: usize,
    pub frames: Vec<Vec<u8>>,
}

impl TestSocket {
    pub async fn connect(url: &str) -> Self {
        let (stream, _) = connect_async(url).await.unwrap();
        Self {
            stream,
            fail_after: None,
            recording: false,
            sent: 0,
            frames: Vec::new(),
        }
    }

    pub fn recording(mut self) -> Self {
        self.recording = true;
        self
    }

    pub fn failing_after(mut self, sends: usize) -> Self {
        self.fail_after = Some(sends);
        self
    }
}

impl Socket for TestSocket {
    async fn send(&mut self, bytes: Vec<u8>) -> Result<(), SocketError> {
        if self.fail_after == Some(self.sent) {
            return Err(SocketError::Closed);
        }
        self.sent += 1;
        if self.recording {
            self.frames.push(bytes.clone());
        }
        self.stream
            .send(Message::Binary(bytes.into()))
            .await
            .map_err(|error| SocketError::Transport(Box::new(error)))
    }

    async fn receive(&mut self) -> Result<Vec<u8>, SocketError> {
        loop {
            match self.stream.next().await {
                None | Some(Ok(Message::Close(_))) => return Err(SocketError::Closed),
                Some(Err(error)) => return Err(SocketError::Transport(Box::new(error))),
                Some(Ok(Message::Binary(bytes))) => return Ok(bytes.to_vec()),
                Some(Ok(Message::Text(_))) => return Err(SocketError::NotBinary),
                Some(Ok(_)) => {}
            }
        }
    }
}

pub struct ScriptedSocket {
    replies: VecDeque<Vec<u8>>,
}

impl ScriptedSocket {
    pub fn replying(responses: &[Response]) -> Self {
        Self {
            replies: responses
                .iter()
                .map(|response| encode(response).unwrap())
                .collect(),
        }
    }
}

impl Socket for ScriptedSocket {
    async fn send(&mut self, _bytes: Vec<u8>) -> Result<(), SocketError> {
        Ok(())
    }

    async fn receive(&mut self) -> Result<Vec<u8>, SocketError> {
        self.replies.pop_front().ok_or(SocketError::Closed)
    }
}
