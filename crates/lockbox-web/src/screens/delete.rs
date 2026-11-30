use icondata_ai::AiDeleteOutlined;
use leptos::ev::MouseEvent;
use leptos::prelude::*;
use leptos::task::spawn_local;
use thaw::Input;

use crate::app::AppState;
use crate::flows::parse_file_id;
use crate::remote::RemoteServer;
use crate::screens::file_id_reason;
use crate::ui::{Action, FieldBlock, Notice, Panel, Tone, unique_id};

#[component]
pub fn DeleteScreen() -> impl IntoView {
    let state = expect_context::<AppState>();
    let busy = RwSignal::new(false);
    let message = RwSignal::new(String::new());
    let deleted = RwSignal::new(String::new());

    let disabled_reason = Signal::derive(move || {
        if busy.get() {
            return Some("Deleting the file.".to_owned());
        }
        if state.identity.with(Option::is_none) {
            return Some("Load your private key.".to_owned());
        }
        file_id_reason(&state.delete_id.get())
    });

    let start = move |_: MouseEvent| {
        let Some(key) = state.identity.get_untracked() else {
            return;
        };
        let Ok(file_id) = state
            .delete_id
            .with_untracked(|id| parse_file_id(id.trim()))
        else {
            return;
        };

        let server = RemoteServer::new(&state.server_url.get_untracked());
        busy.set(true);
        message.set(String::new());
        deleted.set(String::new());
        spawn_local(async move {
            match server.delete(&key, file_id).await {
                Ok(()) => {
                    state.uploads.update(|list| list.remove(file_id));
                    state.delete_id.set(String::new());
                    deleted.set(format!("Deleted {file_id}"));
                }
                Err(error) => message.set(error.to_string()),
            }
            busy.set(false);
        });
    };

    let input_id = unique_id("file-id");

    view! {
        <Panel title="Delete file" icon=AiDeleteOutlined>
            <FieldBlock
                label="File id"
                control_id=input_id.clone()
                help="Only the uploader can delete a file."
            >
                <Input id=input_id value=state.delete_id placeholder="q3Jz9xV0b1kQ…" />
            </FieldBlock>
            <div class="form-actions">
                <Action
                    tone=Tone::Danger
                    icon=AiDeleteOutlined
                    busy=busy
                    disabled_reason=disabled_reason
                    on_click=start
                >
                    "Delete file"
                </Action>
            </div>
            <Notice message=message title="Couldn't delete the file" />
            <Notice message=deleted success=true />
        </Panel>
    }
}
