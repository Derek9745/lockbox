use icondata_core::Icon as IconData;
use leptos::prelude::*;
use thaw::{Card, Icon, MessageBar, MessageBarBody, MessageBarIntent, Text, TextTag};

#[component]
pub fn Panel(
    title: &'static str,
    description: &'static str,
    icon: IconData,
    children: Children,
) -> impl IntoView {
    view! {
        <Card class="panel">
            <div class="panel-head">
                <span class="panel-icon">
                    <Icon icon width="22px" height="22px" />
                </span>
                <div>
                    <Text tag=TextTag::H2 class="panel-title">
                        {title}
                    </Text>
                    <Text tag=TextTag::P class="panel-description">
                        {description}
                    </Text>
                </div>
            </div>
            <div class="panel-body">{children()}</div>
        </Card>
    }
}

#[component]
pub fn Notice(
    #[prop(into)] message: Signal<String>,
    #[prop(optional)] success: bool,
) -> impl IntoView {
    view! {
        <Show when=move || !message.get().is_empty()>
            <MessageBar intent=if success {
                MessageBarIntent::Success
            } else {
                MessageBarIntent::Error
            }>
                <MessageBarBody>{move || message.get()}</MessageBarBody>
            </MessageBar>
        </Show>
    }
}
