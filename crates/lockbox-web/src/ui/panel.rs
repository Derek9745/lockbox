use icondata_core::Icon as IconData;
use leptos::prelude::*;
use thaw::Icon;

#[component]
pub fn Panel(
    #[prop(into)] title: Signal<String>,
    #[prop(optional)] description: Option<&'static str>,
    icon: IconData,
    children: Children,
) -> impl IntoView {
    view! {
        <section class="panel">
            <header class="panel-head">
                <span class="panel-icon" aria-hidden="true">
                    <Icon icon width="20px" height="20px" />
                </span>
                <div>
                    <h2 class="panel-title">{move || title.get()}</h2>
                    {description.map(|text| view! { <p class="panel-description">{text}</p> })}
                </div>
            </header>
            <div class="panel-body">{children()}</div>
        </section>
    }
}
