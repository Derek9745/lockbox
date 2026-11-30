use icondata_ai::AiCloudDownloadOutlined;
use leptos::ev::MouseEvent;
use leptos::prelude::*;
use leptos::task::spawn_local;
use thaw::Input;

use crate::app::AppState;
use crate::browser::download::Download;
use crate::flows::parse_file_id;
use crate::remote::RemoteServer;
use crate::screens::file_id_reason;
use crate::ui::{Action, FieldBlock, Notice, Panel, Tone, unique_id};

#[component]
pub fn FetchScreen() -> impl IntoView {
    let state = expect_context::<AppState>();
    let busy = RwSignal::new(false);
    let message = RwSignal::new(String::new());
    let saved = RwSignal::new(String::new());

    let disabled_reason = Signal::derive(move || {
        if busy.get() {
            return Some("Fetching the file.".to_owned());
        }
        if state.identity.with(Option::is_none) {
            return Some("Load your private key.".to_owned());
        }
        file_id_reason(&state.fetch_id.get())
    });

    let start = move |_: MouseEvent| {
        let Some(key) = state.identity.get_untracked() else {
            return;
        };
        let Ok(file_id) = state.fetch_id.with_untracked(|id| parse_file_id(id.trim())) else {
            return;
        };

        let server = RemoteServer::new(&state.server_url.get_untracked());
        busy.set(true);
        message.set(String::new());
        saved.set(String::new());
        spawn_local(async move {
            match server.fetch(&key, file_id).await {
                Ok(bytes) => {
                    let name = format!("lockbox-{file_id}");
                    match Download::save(&name, &bytes) {
                        Ok(()) => saved.set(format!("Saved as {name}")),
                        Err(error) => message.set(error.to_string()),
                    }
                }
                Err(error) => message.set(error.to_string()),
            }
            busy.set(false);
        });
    };

    let input_id = unique_id("file-id");

    view! {
        <Panel title="Fetch file" icon=AiCloudDownloadOutlined>
            <FieldBlock label="File id" control_id=input_id.clone()>
                <Input id=input_id value=state.fetch_id placeholder="q3Jz9xV0b1kQ…" />
            </FieldBlock>
            <div class="form-actions">
                <Action
                    tone=Tone::Solid
                    icon=AiCloudDownloadOutlined
                    busy=busy
                    disabled_reason=disabled_reason
                    on_click=start
                >
                    "Fetch file"
                </Action>
            </div>
            <Notice message=message title="Couldn't fetch the file" />
            <Notice message=saved success=true />
        </Panel>
    }
}
