use js_sys::{Function, Promise, Reflect};
use wasm_bindgen::{JsCast, JsValue};
use wasm_bindgen_futures::JsFuture;
use web_sys::{HtmlDocument, HtmlTextAreaElement};

use super::BrowserError;

pub struct Clipboard;

impl Clipboard {
    pub async fn copy(text: &str) -> Result<(), BrowserError> {
        match Self::write_text(text).await {
            Ok(()) => Ok(()),
            Err(_) => Self::copy_selected(text),
        }
    }

    async fn write_text(text: &str) -> Result<(), BrowserError> {
        let window = web_sys::window().ok_or(BrowserError::Missing("a window"))?;
        let clipboard = Reflect::get(&window.navigator(), &JsValue::from_str("clipboard"))?;
        if clipboard.is_undefined() || clipboard.is_null() {
            return Err(BrowserError::Missing("the clipboard"));
        }
        let write: Function = Reflect::get(&clipboard, &JsValue::from_str("writeText"))?
            .dyn_into()
            .map_err(|_| BrowserError::Missing("clipboard writing"))?;
        let promise: Promise = write
            .call1(&clipboard, &JsValue::from_str(text))?
            .dyn_into()
            .map_err(|_| BrowserError::Missing("clipboard writing"))?;
        JsFuture::from(promise).await?;
        Ok(())
    }

    fn copy_selected(text: &str) -> Result<(), BrowserError> {
        let document: HtmlDocument = web_sys::window()
            .and_then(|window| window.document())
            .ok_or(BrowserError::Missing("a document"))?
            .dyn_into()
            .map_err(|_| BrowserError::Missing("an HTML document"))?;
        let body = document
            .body()
            .ok_or(BrowserError::Missing("a page body"))?;
        let area: HtmlTextAreaElement = document
            .create_element("textarea")?
            .dyn_into()
            .map_err(|_| BrowserError::Missing("a text area"))?;
        area.set_value(text);
        body.append_child(&area)?;
        area.select();
        let copied = document.exec_command("copy");
        body.remove_child(&area)?;
        if copied? {
            Ok(())
        } else {
            Err(BrowserError::Missing("copying"))
        }
    }
}
