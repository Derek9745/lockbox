mod action;
mod field;
mod notice;
mod panel;
mod segmented;

pub use action::{Action, Tone};
pub use field::FieldBlock;
pub use notice::Notice;
pub use panel::Panel;
pub use segmented::Segmented;

use std::sync::atomic::{AtomicUsize, Ordering};

pub fn unique_id(prefix: &str) -> String {
    static NEXT: AtomicUsize = AtomicUsize::new(0);
    format!("{prefix}-{}", NEXT.fetch_add(1, Ordering::Relaxed))
}
