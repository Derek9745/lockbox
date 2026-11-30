use icondata_ai::AiCloudDownloadOutlined;
use leptos::prelude::*;
use leptos::task::spawn_local;
use thaw::{Button, ButtonAppearance, Field, Input};

use crate::app::AppState;
use crate::browser::download::Download;
use crate::flows::parse_file_id;
use crate::remote::RemoteServer;
use crate::ui::{Notice, Panel};

#[component]
pub fn FetchScreen() -> impl IntoView {
    let state = expect_context::<AppState>();
    let busy = RwSignal::new(false);
    let message = RwSignal::new(String::new());
    let saved = RwSignal::new(String::new());

    let start = move |_| {
        saved.set(String::new());
        let Some(key) = state.identity.get_untracked() else {
            message.set("Load your private key first".to_owned());
            return;
        };
        let file_id = match parse_file_id(&state.fetch_id.get_untracked()) {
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
            match server.fetch(&key, file_id).await {
                Ok(bytes) => {
                    let name = format!("lockbox-{file_id}");
                    match Download::save(&name, &bytes) {
                        Ok(()) => saved.set(format!("Saved {name}")),
                        Err(error) => message.set(error.to_string()),
                    }
                }
                Err(error) => message.set(error.to_string()),
            }
            busy.set(false);
        });
    };

    view! {
        <Panel
            title="Fetch"
            description="Download and decrypt a file that was shared with your key."
            icon=AiCloudDownloadOutlined
        >
            <Field label="File id">
                <Input value=state.fetch_id placeholder="Paste the file id" />
            </Field>
            <div>
                <Button
                    appearance=ButtonAppearance::Primary
                    icon=AiCloudDownloadOutlined
                    loading=busy
                    on_click=start
                >
                    "Fetch and decrypt"
                </Button>
            </div>
            <Notice message=message />
            <Notice message=saved success=true />
        </Panel>
    }
}
