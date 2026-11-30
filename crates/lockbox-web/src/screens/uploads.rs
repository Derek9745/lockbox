use icondata_ai::{
    AiClockCircleOutlined, AiCloudDownloadOutlined, AiCopyOutlined, AiDeleteOutlined,
    AiFileOutlined, AiUnorderedListOutlined,
};
use leptos::ev::MouseEvent;
use leptos::prelude::*;
use leptos::task::spawn_local;
use thaw::{
    Flex, FlexAlign, FlexGap, Icon, Table, TableBody, TableCell, TableHeader, TableHeaderCell,
    TableRow, Tag, Text,
};

use crate::app::{AppState, Section};
use crate::browser::clipboard::Clipboard;
use crate::ui::{Action, Notice, Panel, Tone};
use crate::uploads::UploadEntry;

#[component]
pub fn MyUploadsScreen() -> impl IntoView {
    let state = expect_context::<AppState>();
    let message = RwSignal::new(String::new());
    let title = Signal::derive(move || {
        format!(
            "My uploads ({})",
            state.uploads.with(|list| list.entries().len())
        )
    });

    view! {
        <Panel
            title=title
            description="Unexpired uploads from this browser."
            icon=AiUnorderedListOutlined
        >
            <Notice message=message title="Couldn't copy the id" />
            <Show
                when=move || state.uploads.with(|list| !list.entries().is_empty())
                fallback=|| {
                    view! {
                        <div class="empty">
                            <Icon icon=AiUnorderedListOutlined width="36px" height="36px" />
                            <Text class="empty-title">"No uploads yet"</Text>
                        </div>
                    }
                }
            >
                <div class="table-wrap">
                    <Table>
                        <TableHeader>
                            <TableRow>
                                <TableHeaderCell>"File"</TableHeaderCell>
                                <TableHeaderCell>"Id"</TableHeaderCell>
                                <TableHeaderCell>"Expires in"</TableHeaderCell>
                                <TableHeaderCell>""</TableHeaderCell>
                            </TableRow>
                        </TableHeader>
                        <TableBody>
                            <For
                                each=move || state.uploads.with(|list| list.entries().to_vec())
                                key=|entry| entry.file_id.to_string()
                                children=move |entry| view! { <UploadRow entry message /> }
                            />
                        </TableBody>
                    </Table>
                </div>
            </Show>
        </Panel>
    }
}

#[component]
fn UploadRow(entry: UploadEntry, message: RwSignal<String>) -> impl IntoView {
    let state = expect_context::<AppState>();
    let file_id = entry.file_id;
    let id_text = file_id.to_string();
    let countdown = {
        let entry = entry.clone();
        move || entry.countdown(state.now.get())
    };

    let copy = {
        let id_text = id_text.clone();
        move |_: MouseEvent| {
            let text = id_text.clone();
            spawn_local(async move {
                if let Err(error) = Clipboard::copy(&text).await {
                    message.set(error.to_string());
                }
            });
        }
    };
    let fetch = move |_: MouseEvent| {
        state.fetch_id.set(file_id.to_string());
        state.go(Section::Fetch);
    };
    let delete = move |_: MouseEvent| {
        state.delete_id.set(file_id.to_string());
        state.go(Section::Delete);
    };

    view! {
        <TableRow>
            <TableCell>
                <Flex align=FlexAlign::Center gap=FlexGap::Small>
                    <Icon icon=AiFileOutlined />
                    <Text>{entry.file_name}</Text>
                </Flex>
            </TableCell>
            <TableCell>
                <code class="mono">{id_text}</code>
            </TableCell>
            <TableCell>
                <Tag>
                    <Icon icon=AiClockCircleOutlined />
                    " "
                    {countdown}
                </Tag>
            </TableCell>
            <TableCell>
                <Flex gap=FlexGap::Small>
                    <Action tone=Tone::Ghost small=true icon=AiCopyOutlined on_click=copy>
                        "Copy id"
                    </Action>
                    <Action tone=Tone::Ghost small=true icon=AiCloudDownloadOutlined on_click=fetch>
                        "Fetch"
                    </Action>
                    <Action tone=Tone::Ghost small=true icon=AiDeleteOutlined on_click=delete>
                        "Delete"
                    </Action>
                    <Action
                        tone=Tone::Ghost
                        small=true
                        on_click=move |_: MouseEvent| {
                            state.uploads.update(|list| list.remove(file_id))
                        }
                    >
                        "Remove from list"
                    </Action>
                </Flex>
            </TableCell>
        </TableRow>
    }
}
