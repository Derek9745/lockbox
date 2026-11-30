use icondata_ai::{
    AiCheckCircleOutlined, AiCloudUploadOutlined, AiCopyOutlined, AiFileOutlined, AiPlusOutlined,
};
use leptos::ev::MouseEvent;
use leptos::prelude::*;
use leptos::task::spawn_local;
use lockbox_protocol::crypto::VerifyingKey;
use lockbox_protocol::crypto::keys::encode_public_key;
use thaw::{
    Checkbox, FileList, Flex, FlexAlign, FlexGap, Icon, Tag, TagSize, Text, Upload, UploadDragger,
};

use crate::app::AppState;
use crate::browser::clipboard::Clipboard;
use crate::browser::files::PickedFile;
use crate::flows::ensure_fits;
use crate::remote::RemoteServer;
use crate::screens::contact_form::ContactForm;
use crate::size::human_size;
use crate::ui::{Action, Notice, Panel, Tone};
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
    let finished: RwSignal<Option<UploadEntry>> = RwSignal::new(None);

    Effect::new(move |_| {
        state.identity.track();
        include_me.set(true);
    });

    let recipients = move || {
        let mut keys: Vec<VerifyingKey> = state.contacts.with(|book| {
            selected.with(|chosen| {
                chosen
                    .iter()
                    .filter(|key| book.contacts().iter().any(|contact| contact.key == **key))
                    .copied()
                    .collect()
            })
        });
        if include_me.get()
            && let Some(me) = state
                .identity
                .with(|key| key.as_ref().map(|key| key.verifying_key()))
        {
            keys.push(me);
        }
        keys
    };

    let disabled_reason = Signal::derive(move || {
        if busy.get() {
            return Some("Uploading the file.".to_owned());
        }
        if state.identity.with(Option::is_none) {
            return Some("Load your private key.".to_owned());
        }
        if picked.with(Option::is_none) {
            return Some("Choose a file.".to_owned());
        }
        if recipients().is_empty() {
            return Some("Choose at least one recipient.".to_owned());
        }
        None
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

    let start = move |_: MouseEvent| {
        let Some(identity) = state.identity.get_untracked() else {
            return;
        };
        let Some(file) = picked.get_untracked() else {
            return;
        };
        let recipients = untrack(recipients);
        if recipients.is_empty() {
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

    let picked_label = move || {
        picked.with(|file| {
            file.as_ref()
                .map(|file| format!("{} ({})", file.name, human_size(file.bytes.len() as u64)))
        })
    };

    view! {
        <Panel title="Upload file" icon=AiCloudUploadOutlined>
            <Upload custom_request=pick>
                <UploadDragger>
                    <div class="drop-zone">
                        <Icon icon=AiFileOutlined width="28px" height="28px" />
                        {move || match picked_label() {
                            Some(label) => {
                                view! {
                                    <Text class="drop-title">{label}</Text>
                                    <Text class="drop-hint">"Drop or click to replace."</Text>
                                }
                                    .into_any()
                            }
                            None => {
                                view! {
                                    <Text class="drop-title">"Drop a file or choose one"</Text>
                                    <Text class="drop-hint">"Up to 64 MiB."</Text>
                                }
                                    .into_any()
                            }
                        }}
                    </div>
                </UploadDragger>
            </Upload>

            <Recipients selected include_me />

            <div class="form-actions">
                <Action
                    tone=Tone::Solid
                    icon=AiCloudUploadOutlined
                    busy=busy
                    disabled_reason=disabled_reason
                    on_click=start
                >
                    "Upload file"
                </Action>
            </div>

            <Notice message=message title="Couldn't upload the file" />

            {move || finished.get().map(|entry| view! { <UploadResult entry /> })}
        </Panel>
    }
}

#[component]
fn Recipients(selected: RwSignal<Vec<VerifyingKey>>, include_me: RwSignal<bool>) -> impl IntoView {
    let state = expect_context::<AppState>();
    let adding = RwSignal::new(false);

    let added = move |key: VerifyingKey| {
        selected.update(|keys| {
            if !keys.contains(&key) {
                keys.push(key);
            }
        });
        adding.set(false);
    };

    view! {
        <div class="field">
            <span class="field-label">"Recipients"</span>
            <div class="recipient-list">
                <Checkbox checked=include_me label="Me" />
                <For
                    each=move || state.contacts.with(|book| book.contacts().to_vec())
                    key=|contact| encode_public_key(&contact.key)
                    children=move |contact| {
                        view! { <RecipientOption key=contact.key name=contact.name selected /> }
                    }
                />
            </div>
            <Show
                when=move || adding.get()
                fallback=move || {
                    view! {
                        <div>
                            <Action
                                tone=Tone::Ghost
                                small=true
                                icon=AiPlusOutlined
                                on_click=move |_: MouseEvent| adding.set(true)
                            >
                                "Add recipient"
                            </Action>
                        </div>
                    }
                }
            >
                <div class="inline-form">
                    <ContactForm
                        submit_label="Add recipient"
                        on_added=added
                        on_cancel=move |_| adding.set(false)
                    />
                    <span class="field-help">"Also added to Contacts."</span>
                </div>
            </Show>
        </div>
    }
}

#[component]
fn RecipientOption(
    key: VerifyingKey,
    name: String,
    selected: RwSignal<Vec<VerifyingKey>>,
) -> impl IntoView {
    let is_selected = move || selected.with(|keys| keys.contains(&key));
    let checked = RwSignal::new(untrack(is_selected));

    Effect::new(move |_| {
        let on = is_selected();
        if checked.get_untracked() != on {
            checked.set(on);
        }
    });
    Effect::new(move |_| {
        let on = checked.get();
        if untrack(is_selected) != on {
            selected.update(|keys| {
                keys.retain(|existing| *existing != key);
                if on {
                    keys.push(key);
                }
            });
        }
    });

    view! { <Checkbox checked label=name /> }
}

#[component]
fn UploadResult(entry: UploadEntry) -> impl IntoView {
    let state = expect_context::<AppState>();
    let copied = RwSignal::new(false);
    let copy_error = RwSignal::new(String::new());
    let id = entry.file_id.to_string();
    let countdown = {
        let entry = entry.clone();
        move || entry.countdown(state.now.get())
    };
    let copy = {
        let id = id.clone();
        move |_: MouseEvent| {
            let id = id.clone();
            spawn_local(async move {
                match Clipboard::copy(&id).await {
                    Ok(()) => copied.set(true),
                    Err(error) => copy_error.set(error.to_string()),
                }
            });
        }
    };

    view! {
        <div class="result">
            <Flex align=FlexAlign::Center gap=FlexGap::Small>
                <span class="result-icon">
                    <Icon icon=AiCheckCircleOutlined width="20px" height="20px" />
                </span>
                <Text class="result-title">"Uploaded " {entry.file_name.clone()}</Text>
                <Tag size=TagSize::Small>"Expires in " {countdown}</Tag>
            </Flex>
            <div class="result-id">
                <span class="field-label">"File id"</span>
                <code class="mono">{id}</code>
                <Action tone=Tone::Outline small=true icon=AiCopyOutlined on_click=copy>
                    {move || if copied.get() { "Copied" } else { "Copy file id" }}
                </Action>
            </div>
            <Notice message=copy_error title="Couldn't copy the id" />
        </div>
    }
}
