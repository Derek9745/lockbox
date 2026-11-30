use wasm_bindgen::JsCast;
use web_sys::HtmlElement;

pub struct Focus;

impl Focus {
    pub fn release() {
        let active = web_sys::window()
            .and_then(|window| window.document())
            .and_then(|document| document.active_element())
            .and_then(|element| element.dyn_into::<HtmlElement>().ok());
        if let Some(element) = active {
            let _ = element.blur();
        }
    }
}
