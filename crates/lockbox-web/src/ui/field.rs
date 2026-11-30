use leptos::prelude::*;

#[component]
pub fn FieldBlock(
    label: &'static str,
    #[prop(into)] control_id: String,
    #[prop(optional)] help: Option<&'static str>,
    #[prop(optional, into)] problem: Signal<Option<String>>,
    children: Children,
) -> impl IntoView {
    view! {
        <div class="field">
            <label class="field-label" for=control_id>
                {label}
            </label>
            {children()}
            {move || match problem.get() {
                Some(problem) => view! { <span class="field-problem">{problem}</span> }.into_any(),
                None => help.map(|help| view! { <span class="field-help">{help}</span> }).into_any(),
            }}
        </div>
    }
}
