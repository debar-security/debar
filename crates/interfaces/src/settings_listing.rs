use std::fmt::Write as _;

use crate::effective_settings::{EffectiveSetting, EffectiveSettings};
use crate::settings_table::{Applies, Bound, PerRequest};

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
        let _ = write!(
            text,
            "{} = {} # {}",
            entry.setting.name(),
            entry.setting.kind.written(entry.value.clone()),
            entry.source
        );
        if let Some(resolved) = entry.resolved() {
            let _ = write!(text, "; {resolved}");
        }
        text.push('\n');
        if listing == Listing::Described {
            text.push('\n');
        }
    }
    text
}

fn description(entry: &EffectiveSetting) -> String {
    let setting = &entry.setting;
    let kind = setting.kind;
    let mut text = String::new();
    let _ = writeln!(text, "# {}", setting.name());
    let _ = writeln!(text, "#   does: {}", setting.does);
    let _ = writeln!(text, "#   type: {}", kind.type_name());
    let _ = writeln!(text, "#   unit: {}", kind.unit());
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
    let per_request = match setting.per_request {
        PerRequest::Allowed => "yes",
        PerRequest::NotAllowed => "no",
    };
    let _ = writeln!(text, "#   per-request: {per_request}");
    let applies = match setting.applies {
        Applies::Live => "live",
        Applies::AtRestart => "at restart",
    };
    let _ = writeln!(text, "#   applies: {applies}");
    text
}
