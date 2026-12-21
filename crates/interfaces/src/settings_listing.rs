use std::fmt::Write as _;

use serde_json::{Map, Value, json};

use crate::effective_settings::{EffectiveSetting, EffectiveSettings};
use crate::setting_values::WrittenValue;
use crate::settings_table::{Applies, Bound, PerRequest, Setting};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Listing {
    Values,
    Described,
}

#[must_use]
pub fn settings_listing(effective: &EffectiveSettings, listing: Listing) -> String {
    let mut text = String::new();
    for entry in effective.settings() {
        if listing == Listing::Described {
            text.push_str(&description(entry));
        }
        let _ = writeln!(
            text,
            "{} = {} # {}",
            entry.setting.name(),
            entry.setting.kind.written(entry.value.clone()),
            entry.source
        );
        if listing == Listing::Described {
            text.push('\n');
        }
    }
    text
}

fn description(entry: &EffectiveSetting) -> String {
    let setting = &entry.setting;
    let kind = setting.kind;
    let guidance = setting.guidance();
    let mut text = String::new();
    let _ = writeln!(text, "# {}", setting.name());
    let _ = writeln!(text, "#   does: {}", setting.does);
    let _ = writeln!(text, "#   when to change: {}", guidance.when_to_change);
    let _ = writeln!(text, "#   how to size: {}", guidance.how_to_size);
    let _ = writeln!(text, "#   type: {}", kind.type_name());
    let _ = writeln!(text, "#   unit: {}", kind.unit());
    let _ = writeln!(text, "#   takes: {}", kind.takes());
    let _ = writeln!(text, "#   default: {}", kind.written(kind.default_value()));
    let _ = writeln!(text, "#   environment: {}", setting.environment_variable());
    match setting.bound {
        Bound::Ceiling { bounds, sizing } => {
            let _ = writeln!(text, "#   bounds: {bounds}");
            let _ = writeln!(text, "#   sizing: {sizing}");
        }
        Bound::Grant { grants } => {
            let _ = writeln!(text, "#   grants: {grants}");
        }
        Bound::NotABound => {}
    }
    let _ = writeln!(text, "#   per-request: {}", per_request_word(setting));
    let _ = writeln!(text, "#   applies: {}", applies_text(setting));
    text
}

const fn per_request_word(setting: &Setting) -> &'static str {
    match setting.per_request {
        PerRequest::Allowed => "yes",
        PerRequest::NotAllowed => "no",
    }
}

const fn applies_text(setting: &Setting) -> &'static str {
    match setting.applies {
        Applies::Live => "live",
        Applies::AtRestart => "at restart",
    }
}

const fn applies_word(setting: &Setting) -> &'static str {
    match setting.applies {
        Applies::Live => "live",
        Applies::AtRestart => "at-restart",
    }
}

#[must_use]
pub fn settings_json(effective: &EffectiveSettings, listing: Listing) -> String {
    let settings: Vec<Value> = effective
        .settings()
        .iter()
        .map(|entry| setting_record(entry, listing))
        .collect();
    let mut document = json!({ "settings": settings }).to_string();
    document.push('\n');
    document
}

fn setting_record(entry: &EffectiveSetting, listing: Listing) -> Value {
    let setting = &entry.setting;
    let kind = setting.kind;
    let mut record = Map::new();
    record.insert("name".to_owned(), json!(setting.name()));
    record.insert(
        "value".to_owned(),
        written_json(&kind.written(entry.value.clone())),
    );
    record.insert("source".to_owned(), json!(entry.source.to_string()));
    if listing == Listing::Described {
        let guidance = setting.guidance();
        record.insert("scope".to_owned(), json!(setting.scope.name()));
        record.insert("setting".to_owned(), json!(setting.setting));
        record.insert("does".to_owned(), json!(setting.does));
        record.insert("when_to_change".to_owned(), json!(guidance.when_to_change));
        record.insert("how_to_size".to_owned(), json!(guidance.how_to_size));
        record.insert("type".to_owned(), json!(kind.type_name()));
        record.insert("unit".to_owned(), json!(kind.unit()));
        record.insert("takes".to_owned(), json!(kind.takes()));
        record.insert(
            "default".to_owned(),
            written_json(&kind.written(kind.default_value())),
        );
        record.insert(
            "environment".to_owned(),
            json!(setting.environment_variable()),
        );
        match setting.bound {
            Bound::Ceiling { bounds, sizing } => {
                record.insert("bounds".to_owned(), json!(bounds));
                record.insert("sizing".to_owned(), json!(sizing));
            }
            Bound::Grant { grants } => {
                record.insert("grants".to_owned(), json!(grants));
            }
            Bound::NotABound => {}
        }
        record.insert(
            "per_request".to_owned(),
            json!(setting.per_request == PerRequest::Allowed),
        );
        record.insert("applies".to_owned(), json!(applies_word(setting)));
        record.insert(
            "changes_results".to_owned(),
            json!(setting.changes_results()),
        );
    }
    Value::Object(record)
}

fn written_json(written: &WrittenValue) -> Value {
    match written {
        WrittenValue::Text(text) => json!(text),
        WrittenValue::Number(number) => json!(number),
        WrittenValue::Switch(on) => json!(on),
    }
}
