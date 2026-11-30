use gloo_timers::callback::Interval;
use icondata_ai::{
    AiCloudDownloadOutlined, AiCloudUploadOutlined, AiDeleteOutlined, AiFolderOpenOutlined,
    AiKeyOutlined, AiLockFilled, AiSafetyCertificateOutlined, AiTeamOutlined,
    AiUnorderedListOutlined,
};
use icondata_core::Icon as IconData;
use leptos::prelude::*;
use leptos::task::spawn_local;
use lockbox_protocol::crypto::SigningKey;
use lockbox_protocol::crypto::keys::encode_public_key;
use thaw::{
    ConfigProvider, FileList, Flex, FlexAlign, FlexGap, Icon, Input, Switch, Tab, TabList, Tag,
    TagSize, Text, TextTag, Upload,
};
use wasm_bindgen::JsCast;
use wasm_bindgen::prelude::Closure;
use web_sys::StorageEvent;
use zeroize::Zeroizing;

use crate::browser::clock::now_secs;
use crate::browser::files::PickedFile;
use crate::browser::focus::Focus;
use crate::browser::scheme::ColorScheme;
use crate::browser::storage::LocalStore;
use crate::contacts::ContactBook;
use crate::keys::load_identity;
use crate::screens::contacts::ContactsScreen;
use crate::screens::delete::DeleteScreen;
use crate::screens::fetch::FetchScreen;
use crate::screens::keygen::KeygenScreen;
use crate::screens::upload::UploadScreen;
use crate::screens::uploads::MyUploadsScreen;
use crate::theme::Brand;
use crate::ui::{Action, Notice, Tone};
use crate::uploads::UploadList;

const SERVER_KEY: &str = "lockbox.server_url";
const CONTACTS_KEY: &str = "lockbox.contacts";
const UPLOADS_KEY: &str = "lockbox.uploads";
const THEME_KEY: &str = "lockbox.theme";
const DEFAULT_SERVER: &str = match option_env!("LOCKBOX_SERVER_URL") {
    Some(url) => url,
    None => "ws://127.0.0.1:5626",
};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Section {
    Upload,
    Fetch,
    Delete,
    MyUploads,
    Contacts,
    Keygen,
}

impl Section {
    pub const ALL: [Section; 6] = [
        Section::Upload,
        Section::Fetch,
        Section::Delete,
        Section::MyUploads,
        Section::Contacts,
        Section::Keygen,
    ];

    pub fn label(self) -> &'static str {
        match self {
            Section::Upload => "Upload",
            Section::Fetch => "Fetch",
            Section::Delete => "Delete",
            Section::MyUploads => "My uploads",
            Section::Contacts => "Contacts",
            Section::Keygen => "Keys",
        }
    }

    pub fn icon(self) -> IconData {
        match self {
            Section::Upload => AiCloudUploadOutlined,
            Section::Fetch => AiCloudDownloadOutlined,
            Section::Delete => AiDeleteOutlined,
            Section::MyUploads => AiUnorderedListOutlined,
            Section::Contacts => AiTeamOutlined,
            Section::Keygen => AiSafetyCertificateOutlined,
        }
    }

    pub fn from_label(label: &str) -> Option<Self> {
        Self::ALL
            .into_iter()
            .find(|section| section.label() == label)
    }
}

#[derive(Clone, Copy)]
pub struct AppState {
    pub identity: RwSignal<Option<SigningKey>>,
    pub server_url: RwSignal<String>,
    pub contacts: RwSignal<ContactBook>,
    pub uploads: RwSignal<UploadList>,
    pub now: RwSignal<u64>,
    pub section: RwSignal<Section>,
    pub fetch_id: RwSignal<String>,
    pub delete_id: RwSignal<String>,
    pub dark: RwSignal<bool>,
}

impl AppState {
    fn load() -> Self {
        let now = now_secs();
        let stored = |key: &str| LocalStore::read(key).ok().flatten().unwrap_or_default();
        let server_url = LocalStore::read(SERVER_KEY)
            .ok()
            .flatten()
            .unwrap_or_else(|| DEFAULT_SERVER.to_owned());
        let dark = match stored(THEME_KEY).as_str() {
            "dark" => true,
            "light" => false,
            _ => ColorScheme::prefers_dark(),
        };

        Self {
            identity: RwSignal::new(None),
            server_url: RwSignal::new(server_url),
            contacts: RwSignal::new(ContactBook::from_json(&stored(CONTACTS_KEY))),
            uploads: RwSignal::new(UploadList::from_json(&stored(UPLOADS_KEY), now)),
            now: RwSignal::new(now),
            section: RwSignal::new(Section::Upload),
            fetch_id: RwSignal::new(String::new()),
            delete_id: RwSignal::new(String::new()),
            dark: RwSignal::new(dark),
        }
    }

    pub fn go(self, section: Section) {
        Focus::release();
        self.section.set(section);
    }

    fn persist(self) {
        Effect::new(move |_| {
            let _ = LocalStore::write(SERVER_KEY, &self.server_url.get());
        });
        Effect::new(move |_| {
            let _ = LocalStore::write(CONTACTS_KEY, &self.contacts.with(ContactBook::to_json));
        });
        Effect::new(move |_| {
            let _ = LocalStore::write(UPLOADS_KEY, &self.uploads.with(UploadList::to_json));
        });
        Effect::new(move |_| {
            let theme = if self.dark.get() { "dark" } else { "light" };
            let _ = LocalStore::write(THEME_KEY, theme);
        });
    }

    fn follow_other_tabs(self) {
        let Some(window) = web_sys::window() else {
            return;
        };
        let handler = Closure::<dyn FnMut(StorageEvent)>::new(move |event: StorageEvent| {
            let value = event.new_value().unwrap_or_default();
            match event.key().as_deref() {
                Some(CONTACTS_KEY) => self.contacts.set(ContactBook::from_json(&value)),
                Some(UPLOADS_KEY) => self.uploads.set(UploadList::from_json(&value, now_secs())),
                _ => {}
            }
        });
        let _ =
            window.add_event_listener_with_callback("storage", handler.as_ref().unchecked_ref());
        handler.forget();
    }

    fn start_clock(self) {
        Interval::new(1000, move || {
            let now = now_secs();
            self.now.set(now);
            let mut list = self.uploads.get_untracked();
            if list.prune(now) {
                self.uploads.set(list);
            }
        })
        .forget();
    }
}

#[component]
fn Header() -> impl IntoView {
    let state = expect_context::<AppState>();

    view! {
        <header class="topbar">
            <div class="brand">
                <span class="brand-mark">
                    <Icon icon=AiLockFilled width="26px" height="26px" />
                </span>
                <div>
                    <Text tag=TextTag::H1 class="brand-name">
                        "Lockbox"
                    </Text>
                    <Text tag=TextTag::P class="brand-tagline">
                        "Encrypted file drop"
                    </Text>
                </div>
            </div>
            <Flex gap=FlexGap::Large align=FlexAlign::Center class="topbar-tools">
                <label class="server-field">
                    <span class="server-label">"Server"</span>
                    <Input value=state.server_url placeholder=DEFAULT_SERVER />
                </label>
                <Switch checked=state.dark label="Dark mode" />
            </Flex>
        </header>
    }
}

#[component]
fn KeyPanel() -> impl IntoView {
    let state = expect_context::<AppState>();
    let error = RwSignal::new(String::new());

    let on_pick = move |files: FileList| {
        let Some(file) = files.get(0) else {
            return;
        };
        spawn_local(async move {
            let loaded = match PickedFile::read_text(&file).await {
                Ok(text) => load_identity(&Zeroizing::new(text)).map_err(|error| error.to_string()),
                Err(error) => Err(error.to_string()),
            };
            match loaded {
                Ok(key) => {
                    state.identity.set(Some(key));
                    error.set(String::new());
                }
                Err(message) => {
                    state.identity.set(None);
                    error.set(message);
                }
            }
        });
    };

    let public_key = move || {
        state.identity.with(|key| {
            key.as_ref()
                .map(|key| encode_public_key(&key.verifying_key()))
        })
    };

    let loaded = move || public_key().is_some();

    view! {
        <section class="key-panel">
            <div class="key-row">
                <span class="key-icon" class:key-icon-on=loaded aria-hidden="true">
                    <Icon icon=AiKeyOutlined width="20px" height="20px" />
                </span>
                <div class="key-text">
                    {move || match public_key() {
                        Some(public) => {
                            view! {
                                <Flex align=FlexAlign::Center gap=FlexGap::Small>
                                    <Text class="key-title">"Private key"</Text>
                                    <Tag size=TagSize::ExtraSmall>"Loaded"</Tag>
                                </Flex>
                                <span class="key-hint">"Your public key"</span>
                                <code class="mono key-public">{public}</code>
                            }
                                .into_any()
                        }
                        None => {
                            view! {
                                <Text class="key-title">"Private key"</Text>
                                <Text tag=TextTag::P class="key-hint">
                                    "Required to upload, fetch or delete files."
                                </Text>
                            }
                                .into_any()
                        }
                    }}
                </div>
                <Upload custom_request=on_pick>
                    <Action
                        tone=Signal::derive(move || {
                            if loaded() { Tone::Outline } else { Tone::Solid }
                        })
                        icon=AiFolderOpenOutlined
                    >
                        {move || if loaded() { "Load another key" } else { "Load private key" }}
                    </Action>
                </Upload>
            </div>
            <Notice message=error title="Couldn't load the key" />
        </section>
    }
}

#[component]
fn SectionTabs() -> impl IntoView {
    let state = expect_context::<AppState>();
    let selected = RwSignal::new(state.section.get_untracked().label().to_owned());

    Effect::new(move |_| {
        let label = state.section.get().label();
        if selected.get_untracked() != label {
            selected.set(label.to_owned());
        }
    });
    Effect::new(move |_| {
        let label = selected.get();
        if let Some(section) = Section::from_label(&label)
            && state.section.get_untracked() != section
        {
            state.go(section);
        }
    });

    view! {
        <TabList selected_value=selected class="section-tabs">
            {Section::ALL
                .into_iter()
                .map(|section| {
                    view! {
                        <Tab value=section.label().to_owned()>
                            <span class="tab-label">
                                <Icon icon=section.icon() />
                                {section.label()}
                            </span>
                        </Tab>
                    }
                })
                .collect_view()}
        </TabList>
    }
}

#[component]
pub fn App() -> impl IntoView {
    let state = AppState::load();
    provide_context(state);
    state.persist();
    state.follow_other_tabs();
    state.start_clock();

    let theme = RwSignal::new(if state.dark.get_untracked() {
        Brand::dark()
    } else {
        Brand::light()
    });
    Effect::new(move |_| {
        theme.set(if state.dark.get() {
            Brand::dark()
        } else {
            Brand::light()
        });
    });

    view! {
        <ConfigProvider theme class="app">
            <Header />
            <main class="shell">
                <KeyPanel />
                <SectionTabs />
                <div class="screen">
                    {move || match state.section.get() {
                        Section::Upload => view! { <UploadScreen /> }.into_any(),
                        Section::Fetch => view! { <FetchScreen /> }.into_any(),
                        Section::Delete => view! { <DeleteScreen /> }.into_any(),
                        Section::MyUploads => view! { <MyUploadsScreen /> }.into_any(),
                        Section::Contacts => view! { <ContactsScreen /> }.into_any(),
                        Section::Keygen => view! { <KeygenScreen /> }.into_any(),
                    }}
                </div>
            </main>
        </ConfigProvider>
    }
}
