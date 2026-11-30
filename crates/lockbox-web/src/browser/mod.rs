pub mod clipboard;
pub mod clock;
pub mod download;
pub mod files;
pub mod focus;
pub mod scheme;
pub mod storage;

use wasm_bindgen::{JsCast, JsValue};

#[derive(Debug, thiserror::Error)]
pub enum BrowserError {
    #[error("the browser reported an error: {0}")]
    Js(String),

    #[error("the browser does not offer {0}")]
    Missing(&'static str),
}

impl From<JsValue> for BrowserError {
    fn from(value: JsValue) -> Self {
        let message = value
            .dyn_ref::<js_sys::Error>()
            .map(|error| String::from(error.message()))
            .or_else(|| value.as_string())
            .unwrap_or_else(|| "unknown error".to_owned());
        Self::Js(message)
    }
}
