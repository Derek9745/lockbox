use icondata_ai::AiDeleteOutlined;
use leptos::prelude::*;
use leptos::task::spawn_local;
use thaw::{Button, ButtonAppearance, Field, Input, MessageBar, MessageBarBody};

use crate::app::AppState;
use crate::flows::parse_file_id;
use crate::remote::RemoteServer;
use crate::ui::{Notice, Panel};

#[component]
pub fn DeleteScreen() -> impl IntoView {
    let state = expect_context::<AppState>();
    let busy = RwSignal::new(false);
    let message = RwSignal::new(String::new());
    let deleted = RwSignal::new(String::new());

    let start = move |_| {
        deleted.set(String::new());
        let Some(key) = state.identity.get_untracked() else {
            message.set("Load your private key first".to_owned());
            return;
        };
        let file_id = match parse_file_id(&state.delete_id.get_untracked()) {
            Ok(file_id) => file_id,
            Err(error) => {
                message.set(error.to_string());
                return;
            }
        };

        let server = RemoteServer::new(&state.server_url.get_untracked());
        busy.set(true);
        message.set(String::new());
        spawn_local(async move {
            match server.delete(&key, file_id).await {
                Ok(()) => {
                    state.uploads.update(|list| list.remove(file_id));
                    deleted.set(format!("Deleted {file_id}"));
                }
                Err(error) => message.set(error.to_string()),
            }
            busy.set(false);
        });
    };

    view! {
        <Panel
            title="Delete"
            description="Remove a file from the server right away."
            icon=AiDeleteOutlined
        >
            <MessageBar>
                <MessageBarBody>"Only the owner key can delete a file."</MessageBarBody>
            </MessageBar>
            <Field label="File id">
                <Input value=state.delete_id placeholder="Paste the file id" />
            </Field>
            <div>
                <Button
                    appearance=ButtonAppearance::Primary
                    icon=AiDeleteOutlined
                    loading=busy
                    on_click=start
                >
                    "Delete file"
                </Button>
            </div>
            <Notice message=message />
            <Notice message=deleted success=true />
        </Panel>
    }
}
