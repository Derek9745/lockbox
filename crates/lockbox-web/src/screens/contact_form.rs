use icondata_ai::{AiCloseOutlined, AiFileTextOutlined, AiFolderOpenOutlined, AiUserAddOutlined};
use leptos::ev::MouseEvent;
use leptos::prelude::*;
use leptos::task::spawn_local;
use lockbox_protocol::crypto::VerifyingKey;
use thaw::{FileList, Icon, Input, Textarea, Upload};

use crate::app::AppState;
use crate::browser::files::PickedFile;
use crate::contacts::ContactError;
use crate::ui::{Action, FieldBlock, Notice, Segmented, Tone, unique_id};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum KeySource {
    Paste,
    File,
}

#[derive(Clone)]
struct ImportedKey {
    file_name: String,
    text: String,
}

#[component]
pub fn ContactForm(
    submit_label: &'static str,
    #[prop(optional, into)] on_added: Option<Callback<VerifyingKey>>,
    #[prop(optional, into)] on_cancel: Option<Callback<()>>,
) -> impl IntoView {
    let state = expect_context::<AppState>();
    let name = RwSignal::new(String::new());
    let source = RwSignal::new(KeySource::Paste);
    let pasted = RwSignal::new(String::new());
    let imported: RwSignal<Option<ImportedKey>> = RwSignal::new(None);
    let read_error = RwSignal::new(String::new());

    let key_text = move || match source.get() {
        KeySource::Paste => pasted.get(),
        KeySource::File => imported
            .with(|key| key.as_ref().map(|key| key.text.clone()))
            .unwrap_or_default(),
    };

    let problem = Memo::new(move |_| {
        let text = key_text();
        state
            .contacts
            .with(|book| book.check(&name.get(), &text))
            .err()
            .map(|error| Problem::of(&error, source.get()))
    });

    let key_problem = Signal::derive(move || {
        problem
            .get()
            .filter(|problem| problem.about_key)
            .map(|problem| problem.reason.to_owned())
    });

    let disabled_reason =
        Signal::derive(move || problem.get().map(|problem| problem.reason.to_owned()));

    let add = move |_: MouseEvent| {
        let mut book = state.contacts.get_untracked();
        let Ok(key) = book.add(&name.get_untracked(), &key_text()) else {
            return;
        };
        state.contacts.set(book);
        name.set(String::new());
        pasted.set(String::new());
        imported.set(None);
        if let Some(on_added) = on_added {
            on_added.run(key);
        }
    };

    let name_id = unique_id("contact-name");
    let key_id = unique_id("contact-key");

    view! {
        <div class="contact-form">
            <FieldBlock label="Name" control_id=name_id.clone()>
                <Input id=name_id value=name placeholder="Alice" />
            </FieldBlock>
            <FieldBlock label="Public key" control_id=key_id.clone() problem=key_problem>
                <Segmented
                    value=source
                    label="Public key source"
                    options=vec![(KeySource::Paste, "Paste key"), (KeySource::File, "Import file")]
                />
                {move || match source.get() {
                    KeySource::Paste => {
                        view! {
                            <Textarea
                                id=key_id.clone()
                                value=pasted
                                class="mono-input"
                                placeholder="MCowBQYDK2VwAyEA…"
                            />
                        }
                            .into_any()
                    }
                    KeySource::File => view! { <KeyFilePicker imported read_error /> }.into_any(),
                }}
            </FieldBlock>
            <Notice message=read_error title="Couldn't read the file" />
            <div class="form-actions">
                <Action
                    tone=Tone::Solid
                    icon=AiUserAddOutlined
                    disabled_reason=disabled_reason
                    on_click=add
                >
                    {submit_label}
                </Action>
                {on_cancel
                    .map(|on_cancel| {
                        view! {
                            <Action
                                tone=Tone::Ghost
                                on_click=move |_: MouseEvent| on_cancel.run(())
                            >
                                "Cancel"
                            </Action>
                        }
                    })}
            </div>
        </div>
    }
}

#[derive(Clone, Copy, PartialEq)]
struct Problem {
    reason: &'static str,
    about_key: bool,
}

impl Problem {
    fn of(error: &ContactError, source: KeySource) -> Self {
        let (reason, about_key) = match (error, source) {
            (ContactError::EmptyName, _) => ("Enter a name.", false),
            (ContactError::EmptyKey, KeySource::Paste) => ("Paste a public key.", false),
            (ContactError::EmptyKey, KeySource::File) => ("Choose a key file.", false),
            (ContactError::InvalidKey(_), KeySource::Paste) => {
                ("This isn't a valid public key.", true)
            }
            (ContactError::InvalidKey(_), KeySource::File) => {
                ("This file isn't a public key.", true)
            }
            (ContactError::DuplicateKey, _) => ("A contact already has this key.", true),
            (ContactError::DuplicateName, _) => ("A contact already has this name.", false),
            (ContactError::UnknownContact, _) => ("Contact not found.", false),
        };
        Self { reason, about_key }
    }
}

#[component]
fn KeyFilePicker(
    imported: RwSignal<Option<ImportedKey>>,
    read_error: RwSignal<String>,
) -> impl IntoView {
    let pick = move |files: FileList| {
        let Some(file) = files.get(0) else {
            return;
        };
        spawn_local(async move {
            match PickedFile::read_text(&file).await {
                Ok(text) => {
                    imported.set(Some(ImportedKey {
                        file_name: file.name(),
                        text,
                    }));
                    read_error.set(String::new());
                }
                Err(error) => read_error.set(error.to_string()),
            }
        });
    };

    let chip = move || {
        imported.get().map(|key| {
            view! {
                <div class="file-chip">
                    <Icon icon=AiFileTextOutlined width="16px" height="16px" />
                    <span class="file-chip-name">{key.file_name}</span>
                    <Action
                        tone=Tone::Ghost
                        small=true
                        icon=AiCloseOutlined
                        on_click=move |_: MouseEvent| imported.set(None)
                    >
                        "Clear"
                    </Action>
                </div>
            }
        })
    };

    let label = move || {
        if imported.with(Option::is_some) {
            "Choose another file"
        } else {
            "Choose key file"
        }
    };

    view! {
        {chip}
        <Upload custom_request=pick>
            <Action icon=AiFolderOpenOutlined>{label}</Action>
        </Upload>
    }
}
