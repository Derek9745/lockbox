use js_sys::Uint8Array;
use leptos::ev::Event;
use leptos::prelude::event_target;
use wasm_bindgen_futures::JsFuture;
use web_sys::{File, HtmlInputElement};

use super::BrowserError;

#[derive(Clone)]
pub struct PickedFile {
    pub name: String,
    pub bytes: Vec<u8>,
}

impl PickedFile {
    pub fn from_event(event: &Event) -> Option<File> {
        event_target::<HtmlInputElement>(event)
            .files()
            .and_then(|files| files.get(0))
    }

    pub async fn read(file: &File) -> Result<Self, BrowserError> {
        let buffer = JsFuture::from(file.array_buffer()).await?;
        Ok(Self {
            name: file.name(),
            bytes: Uint8Array::new(&buffer).to_vec(),
        })
    }

    pub async fn read_text(file: &File) -> Result<String, BrowserError> {
        let text = JsFuture::from(file.text()).await?;
        text.as_string()
            .ok_or(BrowserError::Missing("a text reading"))
    }
}
