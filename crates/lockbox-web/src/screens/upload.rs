use icondata_ai::{AiCheckCircleOutlined, AiCloudUploadOutlined, AiCopyOutlined, AiFileOutlined};
use leptos::prelude::*;
use leptos::task::spawn_local;
use lockbox_protocol::crypto::VerifyingKey;
use lockbox_protocol::crypto::keys::encode_public_key;
use thaw::{
    Button, ButtonAppearance, Checkbox, FileList, Flex, FlexAlign, FlexGap, Icon, Tag, TagSize,
    Text, TextTag, Upload, UploadDragger,
};

use crate::app::AppState;
use crate::browser::clipboard::Clipboard;
use crate::browser::files::PickedFile;
use crate::flows::ensure_fits;
use crate::remote::RemoteServer;
use crate::size::human_size;
use crate::ui::{Notice, Panel};
use crate::uploads::UploadEntry;

#[component]
pub fn UploadScreen() -> impl IntoView {
    let state = expect_context::<AppState>();
    let picked: RwSignal<Option<PickedFile>> = RwSignal::new(None);
    let selected: RwSignal<Vec<VerifyingKey>> = RwSignal::new(Vec::new());
    let generation = RwSignal::new(0u64);
    let include_me = RwSignal::new(true);
    let busy = RwSignal::new(false);
    let message = RwSignal::new(String::new());
    let copied = RwSignal::new(String::new());
    let finished: RwSignal<Option<UploadEntry>> = RwSignal::new(None);

    Effect::new(move |_| {
        state.identity.track();
        include_me.set(true);
    });

    let pick = move |files: FileList| {
        generation.update(|count| *count += 1);
        let this_pick = generation.get_untracked();
        picked.set(None);
        let Some(file) = files.get(0) else {
            return;
        };
        if let Err(error) = ensure_fits(file.size() as u64) {
            message.set(error.to_string());
            return;
        }
        message.set(String::new());
        spawn_local(async move {
            let read = PickedFile::read(&file).await;
            if generation.get_untracked() != this_pick {
                return;
            }
            match read {
                Ok(read) => picked.set(Some(read)),
                Err(error) => message.set(error.to_string()),
            }
        });
    };

    let start = move |_| {
        copied.set(String::new());
        let Some(identity) = state.identity.get_untracked() else {
            message.set("Load your private key first".to_owned());
            return;
        };
        let Some(file) = picked.get_untracked() else {
            message.set("Choose a file first".to_owned());
            return;
        };
        let contacts = state.contacts.get_untracked();
        let mut recipients: Vec<VerifyingKey> = selected
            .get_untracked()
            .into_iter()
            .filter(|key| {
                contacts
                    .contacts()
                    .iter()
                    .any(|contact| contact.key == *key)
            })
            .collect();
        if include_me.get_untracked() {
            recipients.push(identity.verifying_key());
        }
        if recipients.is_empty() {
            message.set("Choose at least one recipient".to_owned());
            return;
        }

        let server = RemoteServer::new(&state.server_url.get_untracked());
        busy.set(true);
        message.set(String::new());
        finished.set(None);
        spawn_local(async move {
            match server.upload(&identity, &file.bytes, &recipients).await {
                Ok(uploaded) => {
                    let entry = UploadEntry {
                        file_id: uploaded.file_id,
                        file_name: file.name,
                        expires_at: uploaded.expires_at,
                    };
                    state.uploads.update(|list| list.add(entry.clone()));
                    finished.set(Some(entry));
                }
                Err(error) => message.set(error.to_string()),
            }
            busy.set(false);
        });
    };

    let copy = move |_| {
        let Some(id) =
            finished.with_untracked(|entry| entry.as_ref().map(|e| e.file_id.to_string()))
        else {
            return;
        };
        spawn_local(async move {
            match Clipboard::copy(&id).await {
                Ok(()) => copied.set("Copied to the clipboard".to_owned()),
                Err(error) => message.set(error.to_string()),
            }
        });
    };

    let picked_label = move || {
        picked.with(|file| {
            file.as_ref()
                .map(|file| format!("{} ({})", file.name, human_size(file.bytes.len() as u64)))
        })
    };

    view! {
        <Panel
            title="Upload"
            description="Encrypt a file in your browser and share it with the keys you choose."
            icon=AiCloudUploadOutlined
        >
            <Upload custom_request=pick>
                <UploadDragger>
                    <div class="drop-zone">
                        <Icon icon=AiFileOutlined width="32px" height="32px" />
                        {move || match picked_label() {
                            Some(label) => {
                                view! { <Text class="drop-title">{label}</Text> }.into_any()
                            }
                            None => {
                                view! {
                                    <Text class="drop-title">"Drop a file here, or click to choose one"</Text>
                                }
                                    .into_any()
                            }
                        }}
                        <Text class="drop-hint">"Up to 64 MiB. Everything is encrypted before it leaves this page."</Text>
                    </div>
                </UploadDragger>
            </Upload>

            <div class="field-block">
                <Text tag=TextTag::H3 class="field-title">
                    "Recipients"
                </Text>
                <Flex gap=FlexGap::Medium class="recipient-list">
                    <Checkbox checked=include_me label="Me" />
                    <For
                        each=move || state.contacts.with(|book| book.contacts().to_vec())
                        key=|contact| encode_public_key(&contact.key)
                        children=move |contact| {
                            let key = contact.key;
                            let checked = RwSignal::new(selected.with_untracked(|keys| keys.contains(&key)));
                            Effect::new(move |_| {
                                let on = checked.get();
                                selected
                                    .update(|keys| {
                                        keys.retain(|existing| *existing != key);
                                        if on {
                                            keys.push(key);
                                        }
                                    });
                            });
                            view! { <Checkbox checked=checked label=contact.name.clone() /> }
                        }
                    />
                </Flex>
            </div>

            <div>
                <Button
                    appearance=ButtonAppearance::Primary
                    icon=AiCloudUploadOutlined
                    loading=busy
                    on_click=start
                >
                    "Encrypt and upload"
                </Button>
            </div>

            <Notice message=message />

            {move || {
                finished
                    .get()
                    .map(|entry| {
                        let id = entry.file_id.to_string();
                        let countdown = {
                            let entry = entry.clone();
                            move || entry.countdown(state.now.get())
                        };
                        view! {
                            <div class="result">
                                <Flex align=FlexAlign::Center gap=FlexGap::Small>
                                    <span class="result-icon">
                                        <Icon icon=AiCheckCircleOutlined width="22px" height="22px" />
                                    </span>
                                    <Text class="result-title">"Uploaded"</Text>
                                    <Tag size=TagSize::Small>"Expires in " {countdown}</Tag>
                                </Flex>
                                <Flex align=FlexAlign::Center gap=FlexGap::Small class="result-id">
                                    <Text>"File id"</Text>
                                    <code class="mono">{id}</code>
                                    <Button
                                        appearance=ButtonAppearance::Subtle
                                        icon=AiCopyOutlined
                                        on_click=copy
                                    >
                                        "Copy"
                                    </Button>
                                </Flex>
                                <Notice message=copied success=true />
                            </div>
                        }
                    })
            }}
        </Panel>
    }
}
