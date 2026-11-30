use icondata_ai::{AiDownloadOutlined, AiKeyOutlined, AiSafetyCertificateOutlined};
use leptos::ev::MouseEvent;
use leptos::prelude::*;

use crate::browser::download::Download;
use crate::keys::{KeyFiles, generate_key_files};
use crate::ui::{Action, Notice, Panel, Tone};

#[component]
pub fn KeygenScreen() -> impl IntoView {
    let files: RwSignal<Option<KeyFiles>> = RwSignal::new(None);
    let message = RwSignal::new(String::new());
    let generated = move || files.with(Option::is_some);

    let generate = move |_: MouseEvent| match generate_key_files() {
        Ok(new_files) => {
            files.set(Some(new_files));
            message.set(String::new());
        }
        Err(error) => message.set(error.to_string()),
    };

    let save = move |name: &'static str, private: bool| {
        let saved = files.with(|files| {
            files.as_ref().map(|files| {
                let pem = if private {
                    &files.secret_pem
                } else {
                    &files.public_pem
                };
                Download::save(name, pem.as_bytes())
            })
        });
        if let Some(Err(error)) = saved {
            message.set(error.to_string());
        }
    };

    view! {
        <Panel
            title="Generate key pair"
            description="Share the public key with senders. Keep the private key secret."
            icon=AiSafetyCertificateOutlined
        >
            <div class="form-actions">
                <Action
                    tone=Signal::derive(move || {
                        if generated() { Tone::Outline } else { Tone::Solid }
                    })
                    icon=AiKeyOutlined
                    on_click=generate
                >
                    {move || if generated() { "Generate a new pair" } else { "Generate key pair" }}
                </Action>
            </div>
            <Show when=generated>
                <div class="form-actions">
                    <Action
                        tone=Tone::Solid
                        icon=AiDownloadOutlined
                        on_click=move |_: MouseEvent| save("lockbox.pem", true)
                    >
                        "Download private key"
                    </Action>
                    <Action
                        icon=AiDownloadOutlined
                        on_click=move |_: MouseEvent| save("lockbox.pub.pem", false)
                    >
                        "Download public key"
                    </Action>
                </div>
            </Show>
            <Notice message=message title="Couldn't make the keys" />
        </Panel>
    }
}
