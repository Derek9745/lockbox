use leptos::prelude::*;
use thaw::{MessageBar, MessageBarBody, MessageBarIntent, MessageBarTitle};

#[component]
pub fn Notice(
    #[prop(into)] message: Signal<String>,
    #[prop(optional)] title: Option<&'static str>,
    #[prop(optional)] success: bool,
) -> impl IntoView {
    view! {
        <Show when=move || !message.get().is_empty()>
            <MessageBar
                class="notice"
                intent=if success { MessageBarIntent::Success } else { MessageBarIntent::Error }
            >
                <MessageBarBody>
                    {title.map(|title| view! { <MessageBarTitle>{title}</MessageBarTitle> })}
                    {move || sentence(&message.get())}
                </MessageBarBody>
            </MessageBar>
        </Show>
    }
}

fn sentence(text: &str) -> String {
    let text = text.trim();
    let mut chars = text.chars();
    let Some(first) = chars.next() else {
        return String::new();
    };
    let mut out: String = first.to_uppercase().chain(chars).collect();
    if !out.ends_with(['.', '!', '?']) {
        out.push('.');
    }
    out
}
