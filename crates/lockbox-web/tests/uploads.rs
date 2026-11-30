use lockbox_protocol::FileId;
use lockbox_web::uploads::{UploadEntry, UploadList};

fn entry(name: &str, expires_at: u64) -> UploadEntry {
    UploadEntry {
        file_id: FileId::random(),
        file_name: name.to_owned(),
        expires_at,
    }
}

fn names(list: &UploadList) -> Vec<&str> {
    list.entries()
        .iter()
        .map(|entry| entry.file_name.as_str())
        .collect()
}

#[test]
fn newest_entry_comes_first() {
    let mut list = UploadList::new();

    list.add(entry("first", 100));
    list.add(entry("second", 100));

    assert_eq!(names(&list), ["second", "first"]);
}

#[test]
fn prune_removes_entries_at_or_past_expiry_and_reports_it() {
    let mut list = UploadList::new();
    list.add(entry("late", 200));
    list.add(entry("early", 100));

    assert!(list.prune(100));

    assert_eq!(names(&list), ["late"]);
}

#[test]
fn prune_keeps_live_entries_and_reports_false() {
    let mut list = UploadList::new();
    list.add(entry("live", 200));

    assert!(!list.prune(199));

    assert_eq!(names(&list), ["live"]);
}

#[test]
fn countdown_is_minutes_and_two_digit_seconds() {
    let upload = entry("file", 1000);

    assert_eq!(upload.countdown(700), "5:00");
    assert_eq!(upload.countdown(728), "4:32");
    assert_eq!(upload.countdown(941), "0:59");
    assert_eq!(upload.countdown(1000), "0:00");
    assert_eq!(upload.countdown(5000), "0:00");
}

#[test]
fn remaining_is_computed_from_the_stored_expiry() {
    let upload = entry("file", 1000);

    assert_eq!(upload.remaining_secs(900), 100);
    assert_eq!(upload.remaining_secs(999), 1);
    assert_eq!(upload.remaining_secs(1000), 0);
    assert_eq!(upload.remaining_secs(1100), 0);
}

#[test]
fn loading_after_expiry_drops_the_entry() {
    let mut list = UploadList::new();
    list.add(entry("gone", 900));
    list.add(entry("kept", 1500));

    let loaded = UploadList::from_json(&list.to_json(), 1000);

    assert_eq!(names(&loaded), ["kept"]);
}

#[test]
fn corrupt_json_gives_an_empty_list() {
    for text in [
        "",
        "{",
        "[1, 2]",
        r#"[{"file_id": "x", "file_name": "a", "expires_at": 5000}]"#,
        r#"[{"file_name": "a", "expires_at": 5000}]"#,
    ] {
        assert!(
            UploadList::from_json(text, 0).entries().is_empty(),
            "{text}"
        );
    }
}

#[test]
fn remove_drops_one_entry() {
    let mut list = UploadList::new();
    let removed = entry("removed", 100);
    let id = removed.file_id;
    list.add(entry("kept", 100));
    list.add(removed);

    list.remove(id);

    assert_eq!(names(&list), ["kept"]);
}

#[test]
fn json_round_trip() {
    let mut list = UploadList::new();
    list.add(entry("a.txt", 5000));
    list.add(entry("b file with spaces.pdf", 6000));

    let loaded = UploadList::from_json(&list.to_json(), 0);

    assert_eq!(loaded.entries(), list.entries());
}
