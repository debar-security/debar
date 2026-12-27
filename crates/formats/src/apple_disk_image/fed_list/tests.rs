#![allow(clippy::unwrap_used)]

use debar_matching::WorkMeter;

use crate::apple_disk_image::fed_list::EndOfTheReading::{
    self, AtItsEnd, ForWantOfRoom, IllFormed,
};
use crate::apple_disk_image::fed_list::read_by_the_reference;
use crate::held_bytes::BoundedMemory;
use crate::object::Object;

const LISTS: &str = include_str!("lists_and_how_far_they_are_read.txt");

fn unescaped(text: &str) -> Vec<u8> {
    let mut bytes = Vec::new();
    let mut rest = text.chars();
    while let Some(shown) = rest.next() {
        bytes.push(match shown {
            '\\' => match rest.next().unwrap() {
                't' => b'\t',
                'n' => b'\n',
                'r' => b'\r',
                'x' => {
                    let digits: String = rest.by_ref().take(2).collect();
                    u8::from_str_radix(&digits, 16).unwrap()
                }
                other => u8::try_from(other).unwrap(),
            },
            shown => u8::try_from(shown).unwrap(),
        });
    }
    bytes
}

fn are_read(group: &str) {
    let title = format!("[{group}]");
    let lines = LISTS.lines().skip_while(|line| *line != title).skip(1);
    let mut any = false;
    for line in lines.take_while(|line| !line.starts_with('[')) {
        let mut fields = line.split('\t');
        let ended = if fields.next() == Some("whole") {
            AtItsEnd
        } else {
            IllFormed
        };
        let starts = fields.next().unwrap().parse().unwrap();
        let mut list = Vec::new();
        for part in fields {
            let (count, text) = part.split_once('*').unwrap();
            list.extend(unescaped(text).repeat(count.parse().unwrap()));
        }
        let list = Object::held(list, WorkMeter::unlimited());
        let found = read_by_the_reference(&list, &BoundedMemory::bounded_by(Some(1 << 26)));
        let found = found.unwrap();
        assert_eq!(
            (found.starts_with_a_node_behind, found.ended),
            (starts, ended),
            "{line}"
        );
        any = true;
    }
    assert!(any);
}

fn charged_and_ended(list: &str, most_bytes: u64) -> (u64, EndOfTheReading) {
    let work = WorkMeter::unlimited();
    let list = Object::held(list.as_bytes().to_vec(), work.clone());
    let read = read_by_the_reference(&list, &BoundedMemory::bounded_by(Some(most_bytes))).unwrap();
    (work.spent(), read.ended)
}

#[test]
fn a_list_that_needs_more_room_than_there_is_ends_for_want_of_it() {
    let tag = format!("<a {}/>", "b".repeat(100_000));
    let entity = format!("<!DOCTYPE a [<!ENTITY c \"{}\">]><a/>", "b".repeat(20_000));
    let names = "<b>".repeat(200) + "<a>";
    for list in [&tag, &entity, &names] {
        assert_eq!(charged_and_ended(list, 1000).1, ForWantOfRoom);
    }
    let content = format!("<a>{}</a>", "<b>c</b>".repeat(20_000));
    assert_eq!(charged_and_ended(&content, 1 << 16).1, AtItsEnd);
}

#[test]
fn a_section_is_read_for_work_in_proportion_to_its_length() {
    let of = |ahead: &str, repeated: &str, length: usize| {
        let list = format!("<a><![CDATA[{ahead}{}]]></a>", repeated.repeat(length));
        charged_and_ended(&list, 1 << 22).0
    };
    let refused_behind_its_first_part = "x".repeat(300) + "\u{1}";
    for (ahead, repeated) in [(refused_behind_its_first_part.as_str(), ">"), ("", "]>")] {
        let once = of(ahead, repeated, 1 << 18);
        let twice = of(ahead, repeated, 1 << 19);
        assert!(twice <= once * 21 / 10, "{twice} for twice {once}");
    }
}

#[test]
fn what_is_met_while_much_waits_is_charged_as_far_as_it_is_looked_at() {
    for repeated in ["<!--x-->", "<?x?>", "&amp;", "<![CDATA[x]]>"] {
        let of = |times: usize| {
            let list = format!(
                "<!DOCTYPE a [<?a ' ?>]><a>{}']></a>",
                repeated.repeat(times)
            );
            let (charged, ended) = charged_and_ended(&list, 1 << 22);
            assert_eq!(ended, AtItsEnd, "{repeated} {times}");
            charged
        };
        let once = of(1 << 14);
        let twice = of(1 << 15);
        assert!(
            twice <= once * 21 / 10,
            "{repeated}: {twice} for twice {once}"
        );
    }
}

#[test]
fn what_an_entity_stands_for_is_charged_each_time_it_is_read_again() {
    let of = |times: usize| {
        let list = format!(
            "<!DOCTYPE a [<!ENTITY % p \"{}\">{}]><a/>",
            " ".repeat(1000),
            "%p;".repeat(times)
        );
        charged_and_ended(&list, 1 << 20)
    };
    let (once, many) = (of(1), of(101));
    assert_eq!((once.1, many.1), (AtItsEnd, AtItsEnd));
    assert!(many.0 - once.0 >= 100_000);
}

#[test]
fn markup_is_read_until_what_is_wrong_in_it() {
    are_read("markup_is_read_until_what_is_wrong_in_it");
}

#[test]
fn references_are_read_as_far_as_their_meaning_is_known() {
    are_read("references_are_read_as_far_as_their_meaning_is_known");
}

#[test]
fn entities_mean_what_the_document_type_says() {
    are_read("entities_mean_what_the_document_type_says");
}

#[test]
fn entities_may_not_grow_without_end() {
    are_read("entities_may_not_grow_without_end");
}

#[test]
fn elements_and_attributes_are_declared_as_the_format_allows() {
    are_read("elements_and_attributes_are_declared_as_the_format_allows");
}

#[test]
fn notations_and_entities_are_declared_as_the_format_allows() {
    are_read("notations_and_entities_are_declared_as_the_format_allows");
}

#[test]
fn an_entity_elsewhere_may_not_name_a_part_of_it() {
    are_read("an_entity_elsewhere_may_not_name_a_part_of_it");
}

#[test]
fn parameters_stand_for_their_text_among_the_declarations() {
    are_read("parameters_stand_for_their_text_among_the_declarations");
}

#[test]
fn a_document_type_is_named_once_before_the_root() {
    are_read("a_document_type_is_named_once_before_the_root");
}

#[test]
fn a_list_says_how_it_is_written() {
    are_read("a_list_says_how_it_is_written");
}

#[test]
fn a_list_is_read_in_pieces() {
    are_read("a_list_is_read_in_pieces");
}

#[test]
fn what_was_read_before_does_not_matter() {
    are_read("what_was_read_before_does_not_matter");
}

#[test]
fn chains_of_entities_end() {
    are_read("chains_of_entities_end");
}

#[test]
fn what_may_grow_ends_where_the_reference_ends_it() {
    are_read("what_may_grow_ends_where_the_reference_ends_it");
}

#[test]
fn every_encoding_is_read_as_the_list_says_it_is_written() {
    are_read("every_encoding_is_read_as_the_list_says_it_is_written");
}
