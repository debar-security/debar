#![forbid(unsafe_code)]
#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]

use acceptance::seven_zip_archive::{Archive, Method, seven_zip_archive};
use work_cost::{Shape, each_costs_what_it_is_charged};

#[path = "builders/work_cost.rs"]
#[allow(dead_code)]
mod work_cost;

const FILE_TYPES: &str = "0:0:377abcaf271c:7zip:CL_TYPE_ANY:CL_TYPE_7Z\n";

const END: u8 = 0x00;
const HEADER: u8 = 0x01;
const ARCHIVE_PROPERTIES: u8 = 0x02;
const MAIN_STREAMS_INFO: u8 = 0x04;
const FILES_INFO: u8 = 0x05;
const PACK_INFO: u8 = 0x06;
const UNPACK_INFO: u8 = 0x07;
const SUBSTREAMS_INFO: u8 = 0x08;
const SIZE: u8 = 0x09;
const CHECK: u8 = 0x0a;
const FOLDER: u8 = 0x0b;
const CODERS_UNPACK_SIZE: u8 = 0x0c;
const UNPACK_STREAM_COUNTS: u8 = 0x0d;
const EMPTY_STREAM: u8 = 0x0e;
const EMPTY_FILE: u8 = 0x0f;
const NAME: u8 = 0x11;
const TIMES_OF_CREATION: u8 = 0x12;
const ATTRIBUTES: u8 = 0x15;
const PADDING: u8 = 0x19;
const EVERY_ONE: u8 = 1;
const ONLY_THOSE_FLAGGED: u8 = 0;
const COPYING_FOLDER: [u8; 3] = [1, 1, 0];
const ROOM_FOR_A_FOLDER_IN_MEMORY: usize = 40;
const ROOM_FOR_A_STREAM_IN_MEMORY: usize = 4;
const FOLDERS_WALKED_AGAIN: usize = 2_000;
const FILES_FLAGGED_AGAIN: usize = 1 << 14;
const MOST_CODERS: usize = 32;
const MOST_STREAMS_OF_A_CODER: usize = 32;

fn number(value: usize) -> Vec<u8> {
    let mut number = vec![0xff];
    number.extend_from_slice(&u64::try_from(value).unwrap().to_le_bytes());
    number
}

fn stream_number(value: usize) -> [u8; 2] {
    let [low, high] = u16::try_from(value).unwrap().to_le_bytes();
    [0x80 | high, low]
}

fn joined(parts: &[&[u8]]) -> Vec<u8> {
    parts.concat()
}

fn property(name: u8, data: &[u8]) -> Vec<u8> {
    joined(&[&[name], &number(data.len()), data])
}

fn padded(bytes: usize) -> Vec<u8> {
    joined(&[
        &[ARCHIVE_PROPERTIES],
        &property(PADDING, &vec![0; bytes]),
        &[END],
    ])
}

fn files(count: usize, properties: &[u8]) -> Vec<u8> {
    joined(&[&[FILES_INFO], &number(count), properties, &[END]])
}

fn flagged_every_one(count: usize) -> Vec<u8> {
    vec![0xff; count.div_ceil(8)]
}

fn files_without_content(count: usize, properties: &[u8]) -> Vec<u8> {
    let flags = property(EMPTY_STREAM, &flagged_every_one(count));
    files(count, &joined(&[&flags, properties]))
}

fn files_named(count: usize, name: &[u8]) -> Vec<u8> {
    let names = joined(&[&[0], &name.repeat(count)]);
    files_without_content(count, &property(NAME, &names))
}

fn folders(count: usize, one: &[u8], sizes: &[u8], more: &[u8]) -> Vec<u8> {
    joined(&[
        &[UNPACK_INFO, FOLDER],
        &number(count),
        &[0],
        &one.repeat(count),
        &[CODERS_UNPACK_SIZE],
        &sizes.repeat(count),
        more,
        &[END],
    ])
}

fn copying_folders(count: usize, more: &[u8]) -> Vec<u8> {
    folders(count, &COPYING_FOLDER, &[1], more)
}

fn streams_beside_no_file(folders: usize, streams: &[u8]) -> Vec<u8> {
    joined(&[
        &padded(folders * ROOM_FOR_A_FOLDER_IN_MEMORY),
        &[MAIN_STREAMS_INFO],
        streams,
        &[END],
        &files(0, &[]),
    ])
}

fn folder_of_the_most_streams() -> Vec<u8> {
    let streams = MOST_CODERS * MOST_STREAMS_OF_A_CODER;
    let most = u8::try_from(MOST_STREAMS_OF_A_CODER).unwrap();
    let bound = (1..streams)
        .rev()
        .flat_map(|stream| [stream_number(stream), stream_number(streams - 1 - stream)])
        .flatten()
        .collect::<Vec<_>>();
    joined(&[
        &[u8::try_from(MOST_CODERS).unwrap()],
        &[0x11, 0, most, most].repeat(MOST_CODERS),
        &bound,
    ])
}

fn folders_that_hold_no_file(count: usize, more: &[u8]) -> Vec<u8> {
    joined(&[
        &copying_folders(count, &[]),
        &[SUBSTREAMS_INFO, UNPACK_STREAM_COUNTS],
        &vec![0; count],
        more,
        &[END],
    ])
}

fn streams_of_one_folder(count: usize) -> Vec<u8> {
    let of_the_folder = joined(&[
        &[PACK_INFO, 0, 1, SIZE, 0, END],
        &folders(1, &COPYING_FOLDER, &[0], &[]),
        &[SUBSTREAMS_INFO, UNPACK_STREAM_COUNTS],
        &number(count),
        &[SIZE],
        &vec![0; count - 1],
        &[CHECK, EVERY_ONE],
        &vec![0; count * 4],
        &[END],
    ]);
    joined(&[
        &padded(count * ROOM_FOR_A_STREAM_IN_MEMORY),
        &[MAIN_STREAMS_INFO],
        &of_the_folder,
        &[END],
        &files(count, &[]),
    ])
}

fn packed(header: &[u8]) -> Vec<u8> {
    let header = joined(&[&[HEADER], header, &[END]]);
    let archive = Archive::new(&[], Vec::new())
        .with_the_header(header)
        .with_an_encoded_header(Method::Lzma);
    seven_zip_archive(&archive).unwrap().bytes
}

fn of_a_packed_header(
    named: &'static str,
    size: usize,
    header: impl Fn(usize) -> Vec<u8> + Send + Sync + 'static,
) -> Shape {
    Shape::new(named, size, move |size| packed(&header(size)))
}

fn shapes_whose_files_dominate() -> Vec<Shape> {
    vec![
        of_a_packed_header("folders named by a flag alone", 1 << 19, |files| {
            files_without_content(files, &[])
        }),
        Shape::new(
            "folders named by a flag alone in a header left unpacked",
            1 << 19,
            |files| {
                let header = files_without_content(files, &[]);
                let header = joined(&[&[HEADER], &header, &[END]]);
                let archive = Archive::new(&[], Vec::new()).with_the_header(header);
                seven_zip_archive(&archive).unwrap().bytes
            },
        ),
        of_a_packed_header("empty files", 1 << 12, |files| {
            files_without_content(files, &property(EMPTY_FILE, &flagged_every_one(files)))
        }),
        of_a_packed_header(
            "files of nothing in one folder",
            1 << 14,
            streams_of_one_folder,
        ),
    ]
}

fn shapes_whose_names_dominate() -> Vec<Shape> {
    vec![
        of_a_packed_header("names of no letter", 1 << 17, |files| {
            files_named(files, &[0, 0])
        }),
        of_a_packed_header("names of one letter", 1 << 17, |files| {
            files_named(files, b"a\0\0\0")
        }),
        of_a_packed_header("names of five hundred letters", 1 << 10, |files| {
            files_named(files, &joined(&[&b"a\0".repeat(500), &[0, 0]]))
        }),
    ]
}

fn shapes_whose_folders_dominate() -> Vec<Shape> {
    vec![
        of_a_packed_header("folders of one coder", 1 << 13, |count| {
            streams_beside_no_file(count, &copying_folders(count, &[]))
        }),
        of_a_packed_header("folders that hold no file", 1 << 12, |count| {
            streams_beside_no_file(count, &folders_that_hold_no_file(count, &[]))
        }),
        of_a_packed_header("folders of the most streams", 1 << 4, |count| {
            let streams = MOST_CODERS * MOST_STREAMS_OF_A_CODER;
            let sizes = vec![1; streams];
            let folders = folders(count, &folder_of_the_most_streams(), &sizes, &[]);
            streams_beside_no_file(count * MOST_CODERS * MOST_CODERS, &folders)
        }),
    ]
}

fn shapes_whose_walks_over_the_same_folders_dominate() -> Vec<Shape> {
    vec![
        of_a_packed_header("checks of no stream given again", 1 << 10, |times| {
            let checks = joined(&[&[SIZE], &[CHECK, EVERY_ONE].repeat(times)]);
            let folders = folders_that_hold_no_file(FOLDERS_WALKED_AGAIN, &checks);
            streams_beside_no_file(FOLDERS_WALKED_AGAIN, &folders)
        }),
        of_a_packed_header("checks of folders given again", 1 << 10, |times| {
            let flagged_none = vec![0; FOLDERS_WALKED_AGAIN.div_ceil(8)];
            let checks = joined(&[&[CHECK, ONLY_THOSE_FLAGGED], &flagged_none]).repeat(times);
            let folders = copying_folders(FOLDERS_WALKED_AGAIN, &checks);
            streams_beside_no_file(FOLDERS_WALKED_AGAIN, &folders)
        }),
        of_a_packed_header("counts of streams given again", 1 << 8, |times| {
            let counts = joined(&[&[UNPACK_STREAM_COUNTS], &vec![0; FOLDERS_WALKED_AGAIN]]);
            let folders = folders_that_hold_no_file(FOLDERS_WALKED_AGAIN, &counts.repeat(times));
            streams_beside_no_file(FOLDERS_WALKED_AGAIN, &folders)
        }),
    ]
}

fn streams_of_no_folder(streams: &[u8]) -> Vec<u8> {
    joined(&[&[MAIN_STREAMS_INFO], streams, &[END], &files(0, &[])])
}

fn shapes_whose_walks_over_no_folder_dominate() -> Vec<Shape> {
    vec![
        of_a_packed_header("streams of no folder given again", 1 << 16, |times| {
            streams_of_no_folder(&[SUBSTREAMS_INFO, END].repeat(times))
        }),
        of_a_packed_header(
            "streams of no folder counted and given again",
            1 << 16,
            |times| {
                let counted = [SUBSTREAMS_INFO, UNPACK_STREAM_COUNTS, END];
                streams_of_no_folder(&counted.repeat(times))
            },
        ),
        of_a_packed_header(
            "streams of no folder checked and given again",
            1 << 16,
            |times| {
                let checked = [SUBSTREAMS_INFO, CHECK, EVERY_ONE, END];
                streams_of_no_folder(&checked.repeat(times))
            },
        ),
        of_a_packed_header(
            "checks of the streams of no folder given again",
            1 << 16,
            |times| {
                let checks = [CHECK, EVERY_ONE].repeat(times);
                streams_of_no_folder(&joined(&[&[SUBSTREAMS_INFO], &checks, &[END]]))
            },
        ),
    ]
}

fn values_that_no_file_has(name: u8, times: usize) -> Vec<u8> {
    let flagged_none = vec![0; FILES_FLAGGED_AGAIN.div_ceil(8)];
    let of_no_file = joined(&[&[ONLY_THOSE_FLAGGED], &flagged_none, &[0]]);
    let given_again = property(name, &of_no_file).repeat(times);
    files_without_content(FILES_FLAGGED_AGAIN, &given_again)
}

fn shapes_whose_flags_dominate() -> Vec<Shape> {
    vec![
        of_a_packed_header(
            "attributes that no file has given again",
            1 << 10,
            |times| values_that_no_file_has(ATTRIBUTES, times),
        ),
        of_a_packed_header("times that no file has given again", 1 << 10, |times| {
            values_that_no_file_has(TIMES_OF_CREATION, times)
        }),
    ]
}

fn shapes_whose_fields_dominate() -> Vec<Shape> {
    vec![
        of_a_packed_header("properties that hold nothing", 1 << 18, |count| {
            joined(&[
                &[ARCHIVE_PROPERTIES],
                &[PADDING, 0].repeat(count),
                &[END],
                &files(0, &[]),
            ])
        }),
        of_a_packed_header("sizes of packed streams", 1 << 18, |count| {
            joined(&[
                &[MAIN_STREAMS_INFO, PACK_INFO, 0],
                &number(count),
                &[SIZE],
                &vec![0; count],
                &[END, END],
                &files(0, &[]),
            ])
        }),
        of_a_packed_header("bytes after the list", 1 << 21, |bytes| {
            joined(&[&files(0, &[]), &vec![0; bytes]])
        }),
    ]
}

#[test]
fn no_header_of_a_seven_zip_archive_costs_more_than_twice_what_it_is_charged() {
    let shapes: Vec<Shape> = shapes_whose_files_dominate()
        .into_iter()
        .chain(shapes_whose_names_dominate())
        .chain(shapes_whose_folders_dominate())
        .chain(shapes_whose_walks_over_the_same_folders_dominate())
        .chain(shapes_whose_walks_over_no_folder_dominate())
        .chain(shapes_whose_flags_dominate())
        .chain(shapes_whose_fields_dominate())
        .collect();
    each_costs_what_it_is_charged("seven-zip-header-cost", FILE_TYPES, &shapes);
}
