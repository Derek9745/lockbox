use icondata_core::Icon as IconData;
use leptos::ev::MouseEvent;
use leptos::prelude::*;
use thaw::Icon;

use super::unique_id;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Tone {
    Solid,
    #[default]
    Outline,
    Ghost,
    Danger,
}

impl Tone {
    fn class(self) -> &'static str {
        match self {
            Tone::Solid => "action--solid",
            Tone::Outline => "action--outline",
            Tone::Ghost => "action--ghost",
            Tone::Danger => "action--danger",
        }
    }
}

/// Closed buttons use `aria-disabled` rather than `disabled`, so they keep focus and the
/// reason tooltip stays reachable.
#[component]
pub fn Action(
    #[prop(optional, into)] tone: Signal<Tone>,
    #[prop(optional, into)] icon: Option<IconData>,
    #[prop(optional, into)] disabled_reason: Signal<Option<String>>,
    #[prop(optional, into)] busy: Signal<bool>,
    #[prop(optional)] small: bool,
    #[prop(optional, into)] on_click: Option<Callback<MouseEvent>>,
    children: Children,
) -> impl IntoView {
    let tip_id = unique_id("reason");
    let closed = move || disabled_reason.with(Option::is_some);
    let described_by = {
        let tip_id = tip_id.clone();
        move || closed().then(|| tip_id.clone())
    };

    let click = move |event: MouseEvent| {
        if closed() {
            event.prevent_default();
            event.stop_propagation();
            return;
        }
        if let Some(on_click) = on_click {
            on_click.run(event);
        }
    };

    view! {
        <span class="action-wrap">
            <button
                type="button"
                class=move || {
                    let mut class = format!("action {}", tone.get().class());
                    if small {
                        class.push_str(" action--small");
                    }
                    if closed() {
                        class.push_str(" action--closed");
                    }
                    class
                }
                aria-disabled=move || closed().then_some("true")
                aria-busy=move || busy.get().then_some("true")
                aria-describedby=described_by
                on:click=click
            >
                {move || {
                    if busy.get() {
                        view! { <span class="action-spinner" aria-hidden="true"></span> }.into_any()
                    } else if let Some(icon) = icon {
                        view! { <Icon icon width="16px" height="16px" class="action-icon" /> }
                            .into_any()
                    } else {
                        ().into_any()
                    }
                }}
                <span class="action-label">{children()}</span>
            </button>
            {move || {
                disabled_reason
                    .get()
                    .map(|reason| {
                        view! {
                            <span role="tooltip" id=tip_id.clone() class="action-tip">
                                {reason}
                            </span>
                        }
                    })
            }}
        </span>
    }
}
