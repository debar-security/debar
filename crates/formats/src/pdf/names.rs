use crate::pdf::document_flags::{DocumentFlag, DocumentFlags};
use crate::pdf::objects::{Filter, Mark, Marks, PdfObject};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NameState {
    None,
    S,
    Filter,
    JavaScript,
    OpenAction,
    Linearized,
    LaunchAction,
    Contents,
    Uri,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum After {
    State(NameState),
    Any,
}

struct NameAction {
    name: &'static [u8],
    marks: Option<Mark>,
    after: After,
    leads_to: NameState,
    common: bool,
}

const fn action(
    name: &'static [u8],
    marks: Option<Mark>,
    after: After,
    leads_to: NameState,
    common: bool,
) -> NameAction {
    NameAction {
        name,
        marks,
        after,
        leads_to,
        common,
    }
}

const IN_FILTER: After = After::State(NameState::Filter);
const IN_NONE: After = After::State(NameState::None);
const FILTER: NameState = NameState::Filter;
const NONE: NameState = NameState::None;

const NAME_ACTIONS: [NameAction; 47] = [
    action(b"R", Some(Mark::Signed), After::Any, NONE, true),
    action(b"S", None, IN_NONE, NameState::S, true),
    action(b"V", Some(Mark::Signed), After::Any, NONE, true),
    action(b"Fl", Some(Mark::Flate), IN_FILTER, FILTER, true),
    action(b"RL", Some(Mark::RunLength), IN_FILTER, FILTER, true),
    action(b"A85", Some(Mark::Ascii85), IN_FILTER, FILTER, true),
    action(b"AHx", Some(Mark::AsciiHex), IN_FILTER, FILTER, true),
    action(b"CCF", Some(Mark::Fax), IN_FILTER, FILTER, true),
    action(b"DCT", Some(Mark::Dct), IN_FILTER, FILTER, true),
    action(b"LZW", Some(Mark::Lzw), IN_FILTER, FILTER, true),
    action(b"Sig", Some(Mark::Signed), After::Any, NONE, true),
    action(b"URI", None, IN_NONE, NameState::Uri, false),
    action(b"XFA", None, IN_NONE, NONE, false),
    action(b"Page", Some(Mark::Page), IN_NONE, NONE, true),
    action(b"Type", None, IN_NONE, NONE, true),
    action(b"Crypt", Some(Mark::Crypt), IN_FILTER, NONE, true),
    action(b"Image", Some(Mark::Image), IN_NONE, NONE, true),
    action(b"Pages", None, IN_NONE, NONE, false),
    action(b"Title", None, IN_NONE, NONE, false),
    action(b"Author", None, IN_NONE, NONE, false),
    action(b"Colors", None, IN_NONE, NONE, false),
    action(b"Filter", Some(Mark::HasFilters), After::Any, FILTER, true),
    action(
        b"Launch",
        Some(Mark::LaunchAction),
        After::Any,
        NameState::LaunchAction,
        true,
    ),
    action(b"Length", None, IN_FILTER, NONE, true),
    action(b"Creator", None, IN_NONE, NONE, false),
    action(b"ModDate", None, IN_NONE, NONE, false),
    action(b"Subject", None, IN_NONE, NONE, false),
    action(b"AcroForm", None, IN_NONE, NONE, false),
    action(
        b"Contents",
        Some(Mark::Contents),
        IN_NONE,
        NameState::Contents,
        true,
    ),
    action(b"Keywords", None, IN_NONE, NONE, false),
    action(b"Producer", None, IN_NONE, NONE, false),
    action(b"Standard", Some(Mark::Standard), IN_FILTER, FILTER, true),
    action(b"DCTDecode", Some(Mark::Dct), IN_FILTER, FILTER, true),
    action(b"JPXDecode", Some(Mark::Jpx), IN_FILTER, FILTER, true),
    action(b"LZWDecode", Some(Mark::Lzw), IN_FILTER, FILTER, true),
    action(b"RichMedia", None, IN_NONE, NONE, false),
    action(
        b"JavaScript",
        Some(Mark::JavaScript),
        After::Any,
        NameState::JavaScript,
        true,
    ),
    action(b"Linearized", None, IN_NONE, NameState::Linearized, true),
    action(
        b"OpenAction",
        Some(Mark::OpenAction),
        After::Any,
        NameState::OpenAction,
        true,
    ),
    action(b"FlateDecode", Some(Mark::Flate), IN_FILTER, FILTER, true),
    action(b"JBIG2Decode", Some(Mark::Dct), IN_FILTER, FILTER, true),
    action(b"CreationDate", None, IN_NONE, NONE, false),
    action(
        b"EmbeddedFile",
        Some(Mark::EmbeddedFile),
        IN_NONE,
        NONE,
        true,
    ),
    action(
        b"ASCII85Decode",
        Some(Mark::Ascii85),
        IN_FILTER,
        FILTER,
        true,
    ),
    action(
        b"ASCIIHexDecode",
        Some(Mark::AsciiHex),
        IN_FILTER,
        FILTER,
        true,
    ),
    action(b"CCITTFaxDecode", Some(Mark::Fax), IN_FILTER, FILTER, true),
    action(
        b"RunLengthDecode",
        Some(Mark::RunLength),
        IN_FILTER,
        FILTER,
        true,
    ),
];

const LEAVES_NO_FILTER_UNKNOWN: [Mark; 10] = [
    Mark::Signed,
    Mark::AsciiHex,
    Mark::Ascii85,
    Mark::Flate,
    Mark::Lzw,
    Mark::RunLength,
    Mark::Fax,
    Mark::Dct,
    Mark::Jpx,
    Mark::Crypt,
];

const MOST_NAMES_OF_FEW_FILTERS: usize = 2;
const NAMES_OF_EACH_FILTER: [(Mark, usize); 8] = [
    (Mark::AsciiHex, 2),
    (Mark::Ascii85, 2),
    (Mark::Flate, 2),
    (Mark::Lzw, 2),
    (Mark::RunLength, 2),
    (Mark::Fax, 2),
    (Mark::Dct, 3),
    (Mark::Jpx, 1),
];

const _: () = assert!(names_strictly_ascending_shortest_first(&NAME_ACTIONS));

const fn names_strictly_ascending_shortest_first(mut actions: &[NameAction]) -> bool {
    while let [earlier, rest @ ..] = actions {
        if let [later, ..] = rest
            && !(earlier.name.len() < later.name.len()
                || (earlier.name.len() == later.name.len()
                    && strictly_before(earlier.name, later.name)))
        {
            return false;
        }
        actions = rest;
    }
    true
}

const fn strictly_before(mut first: &[u8], mut second: &[u8]) -> bool {
    loop {
        match (first, second) {
            ([first_byte, first_rest @ ..], [second_byte, second_rest @ ..]) => {
                if *first_byte != *second_byte {
                    return *first_byte < *second_byte;
                }
                first = first_rest;
                second = second_rest;
            }
            ([], [_, ..]) => return true,
            (_, []) => return false,
        }
    }
}

fn shortest_first(name: &[u8]) -> (usize, &[u8]) {
    (name.len(), name)
}

pub fn name_read(
    name: &[u8],
    escaped: bool,
    state: &mut NameState,
    object: &mut PdfObject,
    flags: &mut DocumentFlags,
) {
    let name = name.split(|byte| *byte == 0).next().unwrap_or_default();
    if name == b"URI" && *state == NameState::S {
        *state = NameState::None;
        return;
    }
    let looked_up: &[u8] = if object.marks.has(Mark::Uri) {
        b"URI"
    } else {
        name
    };
    let Ok(found) = NAME_ACTIONS
        .binary_search_by(|action| shortest_first(action.name).cmp(&shortest_first(looked_up)))
    else {
        if *state == NameState::Filter && !object.marks.any_of(&LEAVES_NO_FILTER_UNKNOWN) {
            object.marks.set(Mark::UnknownFilter);
        }
        return;
    };
    let Some(action) = NAME_ACTIONS.get(found) else {
        return;
    };
    if *state == NameState::Filter
        && let Some(filter) = action.marks.and_then(Filter::recorded_for)
    {
        object.filters.add_unless_full(filter);
    }
    if action.marks == Some(Mark::HasFilters) {
        object.filter_key_read();
    }
    if action.common && escaped {
        flags.set(DocumentFlag::CommonNameEscaped);
    }
    if action.after == After::Any || action.after == After::State(*state) {
        *state = action.leads_to;
        if let Some(mark) = action.marks {
            if *state == NameState::Filter && object.marks.has(mark) {
                flags.set(DocumentFlag::FilterRepeated);
            }
            object.marks.set(mark);
        }
    } else if *state == NameState::S {
        *state = NameState::None;
    }
}

pub fn every_name_read(marks: &mut Marks, flags: &mut DocumentFlags) {
    if names_many_filters(*marks) {
        flags.set(DocumentFlag::FiltersMany);
    }
    if marks.any_of(&LEAVES_NO_FILTER_UNKNOWN) {
        marks.clear(Mark::UnknownFilter);
    }
    if marks.has(Mark::UnknownFilter) {
        flags.set(DocumentFlag::FilterUnknown);
    }
}

fn names_many_filters(marks: Marks) -> bool {
    let names: usize = NAMES_OF_EACH_FILTER
        .iter()
        .filter(|(mark, _)| marks.has(*mark))
        .map(|(_, names)| names)
        .sum();
    names > MOST_NAMES_OF_FEW_FILTERS
}

pub const fn mark_for_reference(state: NameState) -> Option<Mark> {
    match state {
        NameState::JavaScript => Some(Mark::JavaScript),
        NameState::OpenAction => Some(Mark::OpenAction),
        NameState::Contents => Some(Mark::Contents),
        NameState::Uri => Some(Mark::Uri),
        NameState::None
        | NameState::S
        | NameState::Filter
        | NameState::Linearized
        | NameState::LaunchAction => None,
    }
}

#[cfg(test)]
mod tests {
    use super::{After, NAME_ACTIONS, NAMES_OF_EACH_FILTER, NameState};

    #[test]
    fn as_many_names_of_each_filter_are_counted_as_the_table_of_names_gives_it() {
        for (mark, names) in NAMES_OF_EACH_FILTER {
            let of_the_table = NAME_ACTIONS
                .iter()
                .filter(|action| {
                    action.marks == Some(mark)
                        && action.after == After::State(NameState::Filter)
                        && action.leads_to == NameState::Filter
                })
                .count();
            assert_eq!(names, of_the_table, "{mark:?}");
        }
    }
}
