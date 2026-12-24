#![allow(clippy::arithmetic_side_effects)]

use crate::onenote_file::{
    ENCRYPTION_KEY, FILE_DATA_HEADER, FILE_DATA_REFERENCE, Id, Object, Package, Property,
    ROOT_ROLE, Stream, Value, attachment, author, file_data_object, group_of, id, list_fragment,
    node, outline, outline_element, packaged, page, property_sets, section_of, section_on_disk,
    section_on_disk_with, text,
};

const FIRST: usize = 0x20_0000;
const OBJECT: u32 = 0x0a4;

fn repeated(piece: &[u8], size: usize) -> Vec<u8> {
    piece.repeat(size.div_ceil(piece.len()))
}

fn on_disk(bytes: &[u8]) -> Vec<u8> {
    let mut section = section_on_disk(&[b"attached"]).bytes;
    section.extend_from_slice(bytes);
    section
}

fn on_disk_with_nodes(nodes: &[u8]) -> Vec<u8> {
    section_on_disk_with(&[b"attached"], &[], nodes).bytes
}

fn chain_of_fragments(size: usize) -> Vec<u8> {
    let start = 4096;
    let one = 36;
    let mut section = on_disk_with_nodes(&node(0x10, 2, start, one, &[]));
    section.resize(start, 0);
    let count = size / one;
    for number in 0..count {
        let next = start + one * (number + 1);
        section.extend(list_fragment(
            0x999,
            0,
            &[],
            (number + 1 < count).then_some((next, one)),
        ));
    }
    section
}

fn many_lists(size: usize) -> Vec<u8> {
    let start = 1 << 24;
    let nodes: Vec<u8> = (0..size / 12)
        .flat_map(|number| node(0x10, 2, start + 64 * number, 64, &[]))
        .collect();
    on_disk_with_nodes(&nodes)
}

fn named_within_one_another(
    size: usize,
    header: impl Fn(usize) -> Vec<u8>,
    end: &[u8],
    name: impl Fn(usize, usize) -> Vec<u8>,
) -> Vec<u8> {
    let count = size / 64;
    let apart = header(0).len();
    let filled = (size / 2).next_multiple_of(8);
    let length = apart * count + filled + end.len();
    let start = (4096 + 32 * count).next_multiple_of(8);
    let nodes: Vec<u8> = (0..count)
        .flat_map(|number| name(start + apart * number, length - apart * number))
        .collect();
    let mut section = on_disk_with_nodes(&nodes);
    section.resize(start, 0);
    for number in 0..count {
        section.extend(header(length - apart * (number + 1) - end.len()));
    }
    section.resize(section.len() + filled, b'x');
    section.extend_from_slice(end);
    section
}

fn files_within_files(size: usize) -> Vec<u8> {
    let whole = file_data_object(&[]);
    let (start, end) = whole.split_at(whole.len() - 16);
    named_within_one_another(
        size,
        |after| {
            let mut header = start.to_vec();
            header.resize(40, 0);
            if let Some(declared) = header.get_mut(16..24) {
                declared.copy_from_slice(&u64::try_from(after + 4).unwrap_or(0).to_le_bytes());
            }
            header
        },
        end,
        |start, length| node(FILE_DATA_REFERENCE, 1, start, length, &[]),
    )
}

fn lists_within_lists(size: usize) -> Vec<u8> {
    let whole = list_fragment(0x999, 0, &[], None);
    let (start, end) = whole.split_at(16);
    named_within_one_another(
        size,
        |_| start.to_vec(),
        end,
        |start, length| node(0x10, 2, start, length, &[]),
    )
}

fn many_references(size: usize, apart: usize) -> Vec<u8> {
    many_references_of(FILE_DATA_REFERENCE, size, apart, 60)
}

fn many_references_of(kind: u32, size: usize, apart: usize, length: usize) -> Vec<u8> {
    let nodes: Vec<u8> = (0..size / 12)
        .flat_map(|number| node(kind, 1, 1024 + apart * number, length, &[]))
        .collect();
    on_disk_with_nodes(&nodes)
}

fn many_objects(size: usize, properties: &[Property]) -> Vec<u8> {
    let (held, _) = property_sets(properties);
    let length = held.len().next_multiple_of(4);
    let count = size / (16 + length);
    let start = 2048 + 16 * count;
    let nodes: Vec<u8> = (0..count)
        .flat_map(|number| node(OBJECT, 1, start + length * number, held.len(), &[]))
        .collect();
    let mut section = on_disk_with_nodes(&nodes);
    section.resize(start, 0);
    for number in 1..=count {
        section.extend_from_slice(&held);
        section.resize(start + length * number, 0);
    }
    section
}

fn one_page(objects: Vec<Object>, contents: Vec<Id>) -> Package {
    section_of(vec![page(0, contents, objects)])
}

fn one_element(contents: Vec<Id>, mut objects: Vec<Object>) -> Package {
    let first = 0x100;
    objects.extend([
        outline(first, vec![id(first + 1)]),
        outline_element(first + 1, contents, Vec::new()),
        author(first + 2),
    ]);
    one_page(objects, vec![id(first)])
}

fn style(this: usize, more: Vec<Property>) -> Object {
    Object::new(id(this), 0x0012_004d, more)
}

fn rich_text(this: usize, more: Vec<Property>) -> Object {
    let mut properties = vec![(0x1d7a, Value::U32(1)), (0x342c, Value::Object(id(FIRST)))];
    properties.extend(more);
    Object::new(id(this), 0x0006_000e, properties)
}

fn text_with(more: Vec<Property>) -> Vec<u8> {
    one_element(
        vec![id(0x200)],
        vec![rich_text(0x200, more), style(FIRST, Vec::new())],
    )
    .bytes()
}

fn nested_sets(depth: usize) -> Vec<Property> {
    (0..depth).fold(Vec::new(), |inside, _| {
        vec![(0x3002, Value::Sets(0x4400_0811, vec![inside]))]
    })
}

fn pages_sharing_their_objects(pages: usize, objects: usize) -> Vec<u8> {
    let shared: Vec<Object> = (0..objects)
        .map(|number| Object::new(id(FIRST + number), 0x0012_0001, Vec::new()))
        .collect();
    let mut package = section_of(vec![page(0, Vec::new(), shared)]);
    let mut index = Stream::default();
    for number in 0..pages {
        let mut entry = Stream::default();
        entry.id(id(1));
        entry.id(id(FIRST + number));
        entry.id(id(0x1000 + 8 + 4));
        entry.0.push(0);
        index.sized(0x0e, false, &entry.0);
    }
    package.more_mappings = index.0;
    package.bytes()
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum BuiltOn {
    Nothing,
    TheNext,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Named {
    ByNoPage,
    AsPages,
}

fn cells_of_their_own_revisions(
    cells: usize,
    objects: usize,
    built_on: BuiltOn,
    named: Named,
    attached: &[u8],
) -> Vec<u8> {
    const GROUP_OF_THE_PAGE: usize = 0x100f;
    const ROOT: usize = 0x10_000;
    let mut shared: Vec<Object> = (0..objects)
        .map(|number| Object::new(id(FIRST + number), 0x0012_0001, Vec::new()))
        .collect();
    shared.extend(attachment(0x100, "a", attached));
    shared.extend([
        outline(0x110, vec![id(0x120)]),
        outline_element(0x120, vec![id(0x100)], Vec::new()),
        author(0x121),
    ]);
    let mut package = section_of(vec![page(0, vec![id(0x110)], shared)]);
    let [cell, manifest, revision, revision_at] = [1, 2, 3, 4].map(|part| FIRST * (part + 1));
    let mut elements = Stream::default();
    let mut index = Stream::default();
    let mut spaces = Vec::new();
    for number in 0..cells {
        let mut current = Stream::default();
        current.id(id(revision + number));
        let mut body = Stream::default();
        body.sized(0x0b, false, &current.0);
        elements.element(id(manifest + number), 3, &body.0);

        let mut ids = Stream::default();
        ids.id(id(revision + number));
        ids.id(if built_on == BuiltOn::TheNext && number + 1 < cells {
            id(revision + number + 1)
        } else {
            Id::default()
        });
        let mut body = Stream::default();
        body.sized(0x1a, false, &ids.0);
        for role in [1, 2] {
            let mut root = Stream::default();
            root.id(Id(ROOT_ROLE, role));
            root.id(id(ROOT + usize::from(role == 2)));
            body.sized(0x0a, false, &root.0);
        }
        let mut group = Stream::default();
        group.id(id(GROUP_OF_THE_PAGE));
        body.sized(0x19, false, &group.0);
        elements.element(id(revision_at + number), 4, &body.0);

        let of_the_cell = (id(1), id(cell + number));
        spaces.push(of_the_cell);
        for (kind, ids) in [
            (0x0e, vec![id(1), id(cell + number), id(manifest + number)]),
            (0x0d, vec![id(revision + number), id(revision_at + number)]),
        ] {
            let mut entry = Stream::default();
            for named in ids {
                entry.id(named);
            }
            entry.0.push(0);
            index.sized(kind, false, &entry.0);
        }
    }
    if named == Named::AsPages
        && let Some((_, Value::Spaces(pages))) = package
            .section
            .objects
            .last_mut()
            .and_then(|series| series.properties.last_mut())
    {
        pages.extend(spaces);
    }
    package.elements_beside = elements.0;
    package.more_mappings = index.0;
    package.bytes()
}

#[must_use]
pub fn revisions_sharing_a_page(revisions: usize, objects: usize, attached: &[u8]) -> Vec<u8> {
    cells_of_their_own_revisions(
        revisions,
        objects,
        BuiltOn::Nothing,
        Named::ByNoPage,
        attached,
    )
}

#[must_use]
pub fn pages_sharing_a_page(pages: usize, objects: usize, attached: &[u8]) -> Vec<u8> {
    cells_of_their_own_revisions(pages, objects, BuiltOn::Nothing, Named::AsPages, attached)
}

fn chain_of_elements(count: usize) -> Vec<u8> {
    let first = FIRST;
    let mut objects: Vec<Object> = (0..count)
        .map(|number| {
            let children = if number + 1 < count {
                vec![id(first + 2 * (number + 1))]
            } else {
                Vec::new()
            };
            let mut element = outline_element(first + 2 * number, Vec::new(), children);
            for (_, value) in &mut element.properties {
                if let Value::Object(author) = value {
                    *author = id(0x102);
                }
            }
            element
        })
        .collect();
    objects.extend([outline(0x100, vec![id(first)]), author(0x102)]);
    one_page(objects, vec![id(0x100)]).bytes()
}

#[must_use]
pub fn hostile_sections_on_disk(size: usize) -> Vec<(&'static str, Vec<u8>)> {
    let mark_of_too_much = [
        FILE_DATA_HEADER.as_slice(),
        &u64::MAX.to_le_bytes(),
        &[0; 12],
    ]
    .concat();
    let empty = file_data_object(&[]);
    vec![
        ("zeros after its end", on_disk(&vec![0; size])),
        ("text after its end", on_disk(&vec![b'x'; size])),
        ("empty file data", on_disk(&repeated(&empty, size))),
        (
            "small file data",
            on_disk(&repeated(&file_data_object(b"attached"), size)),
        ),
        ("bare marks", on_disk(&repeated(&FILE_DATA_HEADER, size))),
        (
            "file data without an end",
            on_disk(&repeated(&mark_of_too_much, size)),
        ),
        (
            "starts of marks",
            on_disk(&repeated(
                FILE_DATA_HEADER.first_chunk::<15>().unwrap_or(&[0; 15]),
                size,
            )),
        ),
        ("a chain of fragments", chain_of_fragments(size)),
        ("many lists", many_lists(size)),
        ("files within files", files_within_files(size)),
        ("lists within lists", lists_within_lists(size)),
        ("many references to one place", many_references(size, 0)),
        ("many references", many_references(size, 60)),
        (
            "many objects over one another",
            many_references_of(OBJECT, size, 8, size),
        ),
        ("many objects of nothing", many_objects(size, &[])),
        (
            "many objects",
            many_objects(size, &[(0x2222, Value::Bytes(vec![b'x'; 64]))]),
        ),
        (
            "many small nodes",
            on_disk_with_nodes(&repeated(
                &(0x001u32 | 4 << 10 | 1 << 31).to_le_bytes(),
                size,
            )),
        ),
        (
            "many keys",
            on_disk_with_nodes(&repeated(&node(ENCRYPTION_KEY, 1, 0, 0, &[]), size)),
        ),
    ]
}

fn elements_of(size: usize, one: impl Fn(&mut Stream, usize)) -> Vec<u8> {
    let mut elements = Stream::default();
    let mut number = 0;
    while elements.0.len() < size {
        one(&mut elements, number);
        number += 1;
    }
    elements.0
}

fn packages_of_many_elements(size: usize) -> Vec<(&'static str, Vec<u8>)> {
    let alike = elements_of(size, |elements, _| {
        elements.element(Id::default(), 1, &[]);
    });
    let numbered = elements_of(size, |elements, number| {
        elements.element(id(size - number), 1, &[]);
    });
    let groups = elements_of(size, |elements, number| {
        elements.element(id(number), 5, &group_of(&[], |id| id));
    });
    let fragments = elements_of(size, |elements, number| {
        let mut body = Stream::default();
        body.start(0x6a, true, 0);
        body.id(id(number));
        for value in [8, 0, 8] {
            body.compact(value);
        }
        body.0.extend_from_slice(b"attached");
        elements.element(id(number), 6, &body.0);
    });
    let blobs = elements_of(size, |elements, number| {
        let mut body = Stream::default();
        body.start(0x02, false, 9);
        body.item(b"attached");
        elements.element(id(number), 0x0a, &body.0);
    });
    let mut cut_short = packaged(&alike, &[]);
    cut_short.truncate(size / 2);
    let mut filled_up = one_page(Vec::new(), Vec::new());
    filled_up.after = vec![0; size];
    vec![
        ("empty elements", packaged(&alike, &[])),
        ("numbered elements", packaged(&numbered, &[])),
        ("empty groups", packaged(&groups, &[])),
        ("fragments of a file", packaged(&fragments, &[])),
        ("blobs no object names", packaged(&blobs, &[])),
        ("cut short", cut_short),
        ("zeros after its end", filled_up.bytes()),
        (
            "pages sharing their objects",
            pages_sharing_their_objects(size / 60, (size.isqrt() * 2).min(size / 100)),
        ),
        (
            "revisions sharing a group",
            revisions_sharing_a_page(size / 600, size / 300, b"attached"),
        ),
        (
            "a chain of revisions",
            cells_of_their_own_revisions(
                size / 400,
                1,
                BuiltOn::TheNext,
                Named::ByNoPage,
                b"attached",
            ),
        ),
        (
            "pages sharing a group",
            pages_sharing_a_page(size / 600, size / 300, b"attached"),
        ),
        (
            "pages in a chain of revisions",
            cells_of_their_own_revisions(
                size / 400,
                1,
                BuiltOn::TheNext,
                Named::AsPages,
                b"attached",
            ),
        ),
        ("a chain of outline elements", chain_of_elements(size / 330)),
    ]
}

fn many_properties(value: &Value, count: usize) -> Vec<Property> {
    (0..count.min(65_535))
        .map(|number| {
            let named = u32::try_from(count - number).unwrap_or(0) * 7 % 0x10_0000;
            (0x2000 + named, value.clone())
        })
        .collect()
}

fn packages_of_many_properties(size: usize) -> Vec<(&'static str, Vec<u8>)> {
    let sets = |set: Vec<Property>, bytes: usize| Value::Sets(0, vec![set; size / bytes]);
    let tag = vec![(0x346e, Value::U32(1)), (0x3470, Value::U16(1))];
    let one = vec![(1, Value::Nothing)];
    let runs = size / 40;
    vec![
        (
            "empty properties",
            many_properties(&Value::Nothing, size / 4),
        ),
        ("numbers", many_properties(&Value::U8(1), size / 5)),
        ("one long text", vec![(0x1c22, text(&"x".repeat(size / 2)))]),
        (
            "one long array",
            vec![(0x2222, Value::Bytes(vec![1; size]))],
        ),
        ("empty sets", vec![(0x2222, sets(Vec::new(), 2))]),
        ("sets of one property", vec![(0x2222, sets(one, 6))]),
        ("sets in sets", nested_sets((size / 14).min(2_000))),
        ("tags", vec![(0x3489, sets(tag, 16))]),
        (
            "runs",
            vec![
                (0x1e13, Value::Objects(vec![id(FIRST); runs])),
                (0x3499, Value::Sets(0, vec![Vec::new(); runs])),
            ],
        ),
        (
            "references to nothing named",
            vec![(0x2222, Value::Objects(vec![Id::default(); size / 5]))],
        ),
    ]
    .into_iter()
    .map(|(shape, properties)| (shape, text_with(properties)))
    .collect()
}

fn packages_of_attached_files(size: usize) -> Vec<(&'static str, Vec<u8>)> {
    let many: Vec<Object> = (0..size / 220)
        .flat_map(|number| attachment(FIRST + 2 * number, "a", b"attached"))
        .collect();
    let named = many.iter().step_by(2).map(|file| file.id).collect();
    let one = attachment(FIRST, "a", b"attached").to_vec();
    vec![
        ("many attached files", one_element(named, many).bytes()),
        (
            "one file attached many times",
            one_element(vec![id(FIRST); size / 21], one).bytes(),
        ),
    ]
}

#[must_use]
pub fn hostile_packages(size: usize) -> Vec<(&'static str, Vec<u8>)> {
    [
        packages_of_many_elements(size),
        packages_of_many_properties(size),
        packages_of_attached_files(size),
    ]
    .concat()
}
