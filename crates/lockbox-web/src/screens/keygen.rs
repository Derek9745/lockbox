use icondata_ai::{AiDownloadOutlined, AiKeyOutlined, AiSafetyCertificateOutlined};
use leptos::ev::MouseEvent;
use leptos::prelude::*;
use thaw::{Button, ButtonAppearance, Flex, FlexGap, MessageBar, MessageBarBody};

use crate::browser::download::Download;
use crate::keys::{KeyFiles, generate_key_files};
use crate::ui::{Notice, Panel};

#[component]
pub fn KeygenScreen() -> impl IntoView {
    let files: RwSignal<Option<KeyFiles>> = RwSignal::new(None);
    let message = RwSignal::new(String::new());

    let generate = move |_: MouseEvent| match generate_key_files() {
        Ok(generated) => {
            files.set(Some(generated));
            message.set(String::new());
        }
        Err(error) => message.set(error.to_string()),
    };

    let save_secret = move |_: MouseEvent| {
        let saved = files.with(|files| {
            files
                .as_ref()
                .map(|files| Download::save("lockbox.pem", files.secret_pem.as_bytes()))
        });
        if let Some(Err(error)) = saved {
            message.set(error.to_string());
        }
    };

    let save_public = move |_: MouseEvent| {
        let saved = files.with(|files| {
            files
                .as_ref()
                .map(|files| Download::save("lockbox.pub.pem", files.public_pem.as_bytes()))
        });
        if let Some(Err(error)) = saved {
            message.set(error.to_string());
        }
    };

    view! {
        <Panel
            title="Keygen"
            description="Make a new key pair. Nothing is stored in this browser."
            icon=AiSafetyCertificateOutlined
        >
            <MessageBar>
                <MessageBarBody>
                    "Keep the private file to yourself. Give the public file to anyone who wants to send you something."
                </MessageBarBody>
            </MessageBar>
            <div>
                <Button
                    appearance=ButtonAppearance::Primary
                    icon=AiKeyOutlined
                    on_click=generate
                >
                    "Generate keys"
                </Button>
            </div>
            <Show when=move || files.with(Option::is_some)>
                <Flex gap=FlexGap::Medium>
                    <Button icon=AiDownloadOutlined on_click=save_secret>
                        "Download private key"
                    </Button>
                    <Button icon=AiDownloadOutlined on_click=save_public>
                        "Download public key"
                    </Button>
                </Flex>
            </Show>
            <Notice message=message />
        </Panel>
    }
}
