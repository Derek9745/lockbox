pub mod contact_form;
pub mod contacts;
pub mod delete;
pub mod fetch;
pub mod keygen;
pub mod upload;
pub mod uploads;

use crate::flows::parse_file_id;

fn file_id_reason(text: &str) -> Option<String> {
    let text = text.trim();
    if text.is_empty() {
        return Some("Paste a file id.".to_owned());
    }
    parse_file_id(text)
        .err()
        .map(|_| "This isn't a valid file id.".to_owned())
}
