use icondata_ai::{AiFolderOpenOutlined, AiTeamOutlined, AiUserAddOutlined};
use leptos::ev::{FocusEvent, MouseEvent};
use leptos::prelude::*;
use leptos::task::spawn_local;
use lockbox_protocol::crypto::keys::encode_public_key;
use thaw::{
    Button, ButtonAppearance, ButtonSize, Field, FileList, Flex, FlexAlign, FlexGap, Icon, Input,
    Table, TableBody, TableCell, TableHeader, TableHeaderCell, TableRow, Text, Textarea, Upload,
};

use crate::app::AppState;
use crate::browser::files::PickedFile;
use crate::ui::{Notice, Panel};

#[component]
pub fn ContactsScreen() -> impl IntoView {
    let state = expect_context::<AppState>();
    let name = RwSignal::new(String::new());
    let key_text = RwSignal::new(String::new());
    let message = RwSignal::new(String::new());

    let import = move |files: FileList| {
        let Some(file) = files.get(0) else {
            return;
        };
        spawn_local(async move {
            match PickedFile::read_text(&file).await {
                Ok(text) => key_text.set(text),
                Err(error) => message.set(error.to_string()),
            }
        });
    };

    let add = move |_: MouseEvent| {
        let mut book = state.contacts.get_untracked();
        match book.add(&name.get_untracked(), &key_text.get_untracked()) {
            Ok(()) => {
                state.contacts.set(book);
                name.set(String::new());
                key_text.set(String::new());
                message.set(String::new());
            }
            Err(error) => message.set(error.to_string()),
        }
    };

    view! {
        <Panel
            title="Contacts"
            description="Save public keys here, then tick them as recipients when you upload."
            icon=AiTeamOutlined
        >
            <div class="form-grid">
                <Field label="Name">
                    <Input value=name placeholder="For example, Alice" />
                </Field>
                <Field label="Public key">
                    <Textarea value=key_text placeholder="Paste a public key, or import a key file" />
                </Field>
            </div>
            <Flex gap=FlexGap::Medium align=FlexAlign::Center>
                <Button appearance=ButtonAppearance::Primary icon=AiUserAddOutlined on_click=add>
                    "Add contact"
                </Button>
                <Upload custom_request=import>
                    <Button appearance=ButtonAppearance::Subtle icon=AiFolderOpenOutlined>
                        "Import a key file"
                    </Button>
                </Upload>
            </Flex>
            <Notice message=message />

            <Show
                when=move || state.contacts.with(|book| !book.contacts().is_empty())
                fallback=|| {
                    view! {
                        <div class="empty">
                            <Icon icon=AiTeamOutlined width="36px" height="36px" />
                            <Text class="empty-title">"No contacts yet"</Text>
                            <Text class="empty-hint">"Added contacts show up here."</Text>
                        </div>
                    }
                }
            >
                <div class="table-wrap">
                <Table>
                    <TableHeader>
                        <TableRow>
                            <TableHeaderCell>"Name"</TableHeaderCell>
                            <TableHeaderCell>"Public key"</TableHeaderCell>
                            <TableHeaderCell>"Actions"</TableHeaderCell>
                        </TableRow>
                    </TableHeader>
                    <TableBody>
                        <For
                            each=move || state.contacts.with(|book| book.contacts().to_vec())
                            key=|contact| encode_public_key(&contact.key)
                            children=move |contact| {
                                let key = contact.key;
                                let stored_name = move || {
                                    state
                                        .contacts
                                        .with(|book| {
                                            book.contacts()
                                                .iter()
                                                .find(|contact| contact.key == key)
                                                .map(|contact| contact.name.clone())
                                                .unwrap_or_default()
                                        })
                                };
                                let name_field = RwSignal::new(stored_name());
                                Effect::new(move |_| name_field.set(stored_name()));
                                let commit = move |_: FocusEvent| {
                                    let mut book = state.contacts.get_untracked();
                                    match book.rename(&key, &name_field.get_untracked()) {
                                        Ok(()) => {
                                            state.contacts.set(book);
                                            message.set(String::new());
                                        }
                                        Err(error) => {
                                            message.set(error.to_string());
                                            name_field.set(stored_name());
                                        }
                                    }
                                };
                                view! {
                                    <TableRow>
                                        <TableCell>
                                            <Input value=name_field on_blur=commit />
                                        </TableCell>
                                        <TableCell>
                                            <code class="mono">{encode_public_key(&key)}</code>
                                        </TableCell>
                                        <TableCell>
                                            <Button
                                                appearance=ButtonAppearance::Subtle
                                                size=ButtonSize::Small
                                                on_click=move |_: MouseEvent| {
                                                    state.contacts.update(|book| book.remove(&key))
                                                }
                                            >
                                                "Remove"
                                            </Button>
                                        </TableCell>
                                    </TableRow>
                                }
                            }
                        />
                    </TableBody>
                </Table>
                </div>
            </Show>
        </Panel>
    }
}
