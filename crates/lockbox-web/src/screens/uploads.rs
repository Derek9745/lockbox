use icondata_ai::{
    AiClockCircleOutlined, AiCloudDownloadOutlined, AiCopyOutlined, AiDeleteOutlined,
    AiFileOutlined, AiUnorderedListOutlined,
};
use leptos::ev::MouseEvent;
use leptos::prelude::*;
use leptos::task::spawn_local;
use thaw::{
    Button, ButtonAppearance, ButtonSize, Flex, FlexAlign, FlexGap, Icon, Table, TableBody,
    TableCell, TableHeader, TableHeaderCell, TableRow, Tag, Text,
};

use crate::app::{AppState, Section};
use crate::browser::clipboard::Clipboard;
use crate::ui::{Notice, Panel};

#[component]
pub fn MyUploadsScreen() -> impl IntoView {
    let state = expect_context::<AppState>();
    let message = RwSignal::new(String::new());

    view! {
        <Panel
            title="My uploads"
            description="A local copy of what you uploaded from this browser, so you never have to remember an id. A row disappears when its file expires."
            icon=AiUnorderedListOutlined
        >
            <Notice message=message />
            <Show
                when=move || state.uploads.with(|list| !list.entries().is_empty())
                fallback=|| {
                    view! {
                        <div class="empty">
                            <Icon icon=AiUnorderedListOutlined width="36px" height="36px" />
                            <Text class="empty-title">"No uploads yet"</Text>
                            <Text class="empty-hint">"Files you upload will be listed here until they expire."</Text>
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
                            <TableHeaderCell>"Actions"</TableHeaderCell>
                        </TableRow>
                    </TableHeader>
                    <TableBody>
                        <For
                            each=move || state.uploads.with(|list| list.entries().to_vec())
                            key=|entry| entry.file_id.to_string()
                            children=move |entry| {
                                let file_id = entry.file_id;
                                let id_text = file_id.to_string();
                                let copy_text = id_text.clone();
                                let countdown = {
                                    let entry = entry.clone();
                                    move || entry.countdown(state.now.get())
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
                                                <Button
                                                    appearance=ButtonAppearance::Subtle
                                                    size=ButtonSize::Small
                                                    icon=AiCopyOutlined
                                                    on_click=move |_: MouseEvent| {
                                                        let text = copy_text.clone();
                                                        spawn_local(async move {
                                                            if let Err(error) = Clipboard::copy(&text).await {
                                                                message.set(error.to_string());
                                                            }
                                                        });
                                                    }
                                                >
                                                    "Copy"
                                                </Button>
                                                <Button
                                                    appearance=ButtonAppearance::Subtle
                                                    size=ButtonSize::Small
                                                    icon=AiCloudDownloadOutlined
                                                    on_click=move |_: MouseEvent| {
                                                        state.fetch_id.set(file_id.to_string());
                                                        state.go(Section::Fetch);
                                                    }
                                                >
                                                    "Fetch"
                                                </Button>
                                                <Button
                                                    appearance=ButtonAppearance::Subtle
                                                    size=ButtonSize::Small
                                                    icon=AiDeleteOutlined
                                                    on_click=move |_: MouseEvent| {
                                                        state.delete_id.set(file_id.to_string());
                                                        state.go(Section::Delete);
                                                    }
                                                >
                                                    "Delete"
                                                </Button>
                                                <Button
                                                    appearance=ButtonAppearance::Transparent
                                                    size=ButtonSize::Small
                                                    on_click=move |_: MouseEvent| {
                                                        state.uploads.update(|list| list.remove(file_id))
                                                    }
                                                >
                                                    "Remove"
                                                </Button>
                                            </Flex>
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
