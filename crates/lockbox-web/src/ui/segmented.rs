use leptos::ev::KeyboardEvent;
use leptos::prelude::*;

#[component]
pub fn Segmented<T>(
    value: RwSignal<T>,
    options: Vec<(T, &'static str)>,
    label: &'static str,
) -> impl IntoView
where
    T: Copy + PartialEq + Send + Sync + 'static,
{
    let values: Vec<T> = options.iter().map(|(option, _)| *option).collect();

    let step = move |event: KeyboardEvent| {
        let delta: isize = match event.key().as_str() {
            "ArrowRight" | "ArrowDown" => 1,
            "ArrowLeft" | "ArrowUp" => -1,
            _ => return,
        };
        event.prevent_default();
        let current = values
            .iter()
            .position(|option| *option == value.get_untracked())
            .unwrap_or(0) as isize;
        let next = (current + delta).rem_euclid(values.len() as isize) as usize;
        value.set(values[next]);
    };

    view! {
        <div class="segmented" role="radiogroup" aria-label=label on:keydown=step>
            {options
                .into_iter()
                .map(|(option, text)| {
                    let chosen = move || value.get() == option;
                    view! {
                        <button
                            type="button"
                            role="radio"
                            class="segment"
                            class:segment--on=chosen
                            aria-checked=move || if chosen() { "true" } else { "false" }
                            tabindex=move || if chosen() { "0" } else { "-1" }
                            on:click=move |_| value.set(option)
                        >
                            {text}
                        </button>
                    }
                })
                .collect_view()}
        </div>
    }
}
