use icondata_ai::{AiDeleteOutlined, AiTeamOutlined};
use leptos::ev::{FocusEvent, MouseEvent};
use leptos::prelude::*;
use lockbox_protocol::crypto::VerifyingKey;
use lockbox_protocol::crypto::keys::encode_public_key;
use thaw::{
    Icon, Input, Table, TableBody, TableCell, TableHeader, TableHeaderCell, TableRow, Text,
};

use crate::app::AppState;
use crate::screens::contact_form::ContactForm;
use crate::ui::{Action, Notice, Panel, Tone, unique_id};

#[component]
pub fn ContactsScreen() -> impl IntoView {
    let state = expect_context::<AppState>();
    let message = RwSignal::new(String::new());
    let title = Signal::derive(move || {
        format!(
            "Contacts ({})",
            state.contacts.with(|book| book.contacts().len())
        )
    });

    view! {
        <Panel title=title icon=AiTeamOutlined>
            <h3 class="section-title">"Add contact"</h3>
            <ContactForm submit_label="Add contact" />
            <Notice message=message title="Couldn't rename the contact" />

            <Show
                when=move || state.contacts.with(|book| !book.contacts().is_empty())
                fallback=|| {
                    view! {
                        <div class="empty">
                            <Icon icon=AiTeamOutlined width="36px" height="36px" />
                            <Text class="empty-title">"No contacts yet"</Text>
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
                                <TableHeaderCell>""</TableHeaderCell>
                            </TableRow>
                        </TableHeader>
                        <TableBody>
                            <For
                                each=move || state.contacts.with(|book| book.contacts().to_vec())
                                key=|contact| encode_public_key(&contact.key)
                                children=move |contact| {
                                    view! { <ContactRow key=contact.key message /> }
                                }
                            />
                        </TableBody>
                    </Table>
                </div>
            </Show>
        </Panel>
    }
}

#[component]
fn ContactRow(key: VerifyingKey, message: RwSignal<String>) -> impl IntoView {
    let state = expect_context::<AppState>();
    let input_id = unique_id("contact-rename");
    let stored_name = move || {
        state.contacts.with(|book| {
            book.contacts()
                .iter()
                .find(|contact| contact.key == key)
                .map(|contact| contact.name.clone())
                .unwrap_or_default()
        })
    };
    let name_field = RwSignal::new(untrack(stored_name));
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
                name_field.set(untrack(stored_name));
            }
        }
    };

    view! {
        <TableRow>
            <TableCell>
                <label class="sr-only" for=input_id.clone()>
                    "Name"
                </label>
                <Input id=input_id value=name_field on_blur=commit />
            </TableCell>
            <TableCell>
                <code class="mono">{encode_public_key(&key)}</code>
            </TableCell>
            <TableCell>
                <Action
                    tone=Tone::Ghost
                    small=true
                    icon=AiDeleteOutlined
                    on_click=move |_: MouseEvent| state.contacts.update(|book| book.remove(&key))
                >
                    "Remove"
                </Action>
            </TableCell>
        </TableRow>
    }
}
