use std::str::FromStr;

use lockbox_protocol::{FileId, ProtocolError};
use serde::{Deserialize, Serialize};

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UploadEntry {
    pub file_id: FileId,
    pub file_name: String,
    pub expires_at: u64,
}

impl UploadEntry {
    pub fn remaining_secs(&self, now: u64) -> u64 {
        self.expires_at.saturating_sub(now)
    }

    pub fn countdown(&self, now: u64) -> String {
        let remaining = self.remaining_secs(now);
        format!("{}:{:02}", remaining / 60, remaining % 60)
    }

    fn is_live_at(&self, now: u64) -> bool {
        self.expires_at > now
    }
}

#[derive(Serialize, Deserialize)]
struct StoredUpload {
    file_id: String,
    file_name: String,
    expires_at: u64,
}

impl From<&UploadEntry> for StoredUpload {
    fn from(entry: &UploadEntry) -> Self {
        Self {
            file_id: entry.file_id.to_string(),
            file_name: entry.file_name.clone(),
            expires_at: entry.expires_at,
        }
    }
}

impl TryFrom<StoredUpload> for UploadEntry {
    type Error = ProtocolError;

    fn try_from(stored: StoredUpload) -> Result<Self, Self::Error> {
        Ok(Self {
            file_id: FileId::from_str(&stored.file_id)?,
            file_name: stored.file_name,
            expires_at: stored.expires_at,
        })
    }
}

#[derive(Clone, Debug, Default)]
pub struct UploadList {
    entries: Vec<UploadEntry>,
}

impl UploadList {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn from_json(text: &str, now: u64) -> Self {
        let entries = serde_json::from_str::<Vec<StoredUpload>>(text)
            .ok()
            .and_then(|stored| {
                stored
                    .into_iter()
                    .map(UploadEntry::try_from)
                    .collect::<Result<Vec<_>, _>>()
                    .ok()
            })
            .unwrap_or_default();
        let mut list = Self { entries };
        list.prune(now);
        list
    }

    pub fn to_json(&self) -> String {
        let stored: Vec<StoredUpload> = self.entries.iter().map(StoredUpload::from).collect();
        serde_json::to_string(&stored).unwrap_or_default()
    }

    pub fn entries(&self) -> &[UploadEntry] {
        &self.entries
    }

    pub fn add(&mut self, entry: UploadEntry) {
        self.entries.insert(0, entry);
    }

    pub fn remove(&mut self, file_id: FileId) {
        self.entries.retain(|entry| entry.file_id != file_id);
    }

    pub fn prune(&mut self, now: u64) -> bool {
        let before = self.entries.len();
        self.entries.retain(|entry| entry.is_live_at(now));
        self.entries.len() != before
    }
}
