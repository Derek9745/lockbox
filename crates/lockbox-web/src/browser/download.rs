use gloo_timers::callback::Timeout;
use js_sys::{Array, Uint8Array};
use wasm_bindgen::JsCast;
use web_sys::{Blob, BlobPropertyBag, HtmlAnchorElement, Url};

use super::BrowserError;

const REVOKE_DELAY_MS: u32 = 10_000;

pub struct Download;

impl Download {
    pub fn save(name: &str, bytes: &[u8]) -> Result<(), BrowserError> {
        let parts = Array::of1(&Uint8Array::from(bytes));
        let options = BlobPropertyBag::new();
        options.set_type("application/octet-stream");
        let blob = Blob::new_with_u8_array_sequence_and_options(&parts, &options)?;
        let url = Url::create_object_url_with_blob(&blob)?;

        let document = web_sys::window()
            .and_then(|window| window.document())
            .ok_or(BrowserError::Missing("a document"))?;
        let anchor: HtmlAnchorElement = document
            .create_element("a")?
            .dyn_into()
            .map_err(|_| BrowserError::Missing("an anchor element"))?;
        anchor.set_href(&url);
        anchor.set_download(name);
        anchor.click();

        Timeout::new(REVOKE_DELAY_MS, move || {
            let _ = Url::revoke_object_url(&url);
        })
        .forget();

        Ok(())
    }
}
