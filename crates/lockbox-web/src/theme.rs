use std::collections::HashMap;

use thaw::Theme;

const BRAND: [(i32, &str); 16] = [
    (10, "#0a0830"),
    (20, "#0f0c4f"),
    (30, "#15106e"),
    (40, "#1a148d"),
    (50, "#1f18ac"),
    (60, "#241bcc"),
    (70, "#3027e3"),
    (80, "#4d45e8"),
    (90, "#5f58ed"),
    (100, "#726bf2"),
    (110, "#857ff6"),
    (120, "#9994f9"),
    (130, "#ada9fb"),
    (140, "#c2bffd"),
    (150, "#d8d6fe"),
    (160, "#eeedff"),
];

pub struct Brand;

impl Brand {
    fn palette() -> HashMap<i32, &'static str> {
        BRAND.into_iter().collect()
    }

    pub fn light() -> Theme {
        Theme::custom_light(&Self::palette())
    }

    pub fn dark() -> Theme {
        Theme::custom_dark(&Self::palette())
    }
}
