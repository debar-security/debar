use std::ops::Range;

use acceptance::tnef_file::{
    BODY, EMBEDDED_MESSAGE, OBJECT_VALUE, SIGNATURE, TEXT_VALUE, attachment_properties, data,
    message_properties, message_text, packed_rich_text, property, property_list,
    rich_text_property, title, tnef_file, version,
};

use super::{
    BEHIND_OTHER_BYTES_AFTER_AN_END, BesideOthers, Format, Marks, Planted, WhatFollows,
    text_starting_with,
};

pub const FORMAT: Format = Format {
    name: "tnef",
    samples: |marks| vec![planted_tnef_file(marks)],
    holding: |file| tnef_file(&[version(), title(b"held"), data(file)]),
    holds_multiples_of: 1,
    names_what_it_holds: false,
    beside_others: BesideOthers {
        what_follows: WhatFollows::ReadOrNamed,
        unread_behind_another: Some(BEHIND_OTHER_BYTES_AFTER_AN_END),
        read_only_at_the_end: None,
        pairs: &[],
    },
};

pub fn planted_tnef_file(marks: &Marks) -> Planted {
    let [first, second, third, fourth, fifth] = *marks;
    let texts = [
        text_starting_with(first, 200),
        text_starting_with(second, 90),
        text_starting_with(third, 61),
        text_starting_with(fifth, 80),
    ];
    let [attached, body, value, inside] = &texts;
    let embedded = tnef_file(&[version(), title(b"inner"), data(inside)]);
    let object = [EMBEDDED_MESSAGE.as_slice(), &embedded].concat();
    let file = tnef_file(&[
        version(),
        message_text(BODY, body),
        message_properties(&property_list(&[
            property(TEXT_VALUE, 0x1000, &[value]),
            rich_text_property(&packed_rich_text(&text_starting_with(fourth, 300))),
        ])),
        title(b"a.txt"),
        data(attached),
        attachment_properties(&property_list(&[property(
            OBJECT_VALUE,
            0x3701,
            &[&object],
        )])),
    ]);
    let mut texts_at: Vec<Range<usize>> = texts
        .iter()
        .map(|text| {
            let at = file
                .windows(text.len())
                .position(|window| window == text)
                .unwrap();
            at..at + text.len()
        })
        .collect();
    texts_at.sort_by_key(|range| range.start);
    let ends = texts_at.iter().map(|range| range.start).chain([file.len()]);
    let starts = std::iter::once(SIGNATURE.len()).chain(texts_at.iter().map(|range| range.end));
    Planted {
        name: "tnef".to_owned(),
        markers: marks.len(),
        structure: starts.zip(ends).map(|(start, end)| start..end).collect(),
        file,
        fields_at_every_value: Vec::new(),
        where_bytes_come_and_go: Vec::new(),
        resealed: |_| {},
    }
}
