#![forbid(unsafe_code)]
#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects,
    clippy::as_conversions,
    clippy::cast_possible_truncation,
    clippy::too_many_lines
)]

#[path = "builders/aspack_packed.rs"]
#[allow(dead_code)]
mod aspack_packed;
#[path = "builders/fsg_packed.rs"]
#[allow(dead_code)]
mod fsg_packed;
#[path = "builders/lzma_symbols.rs"]
#[allow(dead_code)]
mod lzma_symbols;
#[path = "builders/mew_packed.rs"]
#[allow(dead_code)]
mod mew_packed;
#[path = "builders/nspack_packed.rs"]
#[allow(dead_code)]
mod nspack_packed;
#[path = "builders/pespin_packed.rs"]
#[allow(dead_code)]
mod pespin_packed;
#[path = "builders/petite_packed.rs"]
#[allow(dead_code)]
mod petite_packed;
#[path = "builders/upack_packed.rs"]
#[allow(dead_code)]
mod upack_packed;
#[path = "builders/upx_packed.rs"]
#[allow(dead_code)]
mod upx_packed;
#[path = "builders/work_cost.rs"]
#[allow(dead_code)]
mod work_cost;
#[path = "builders/wwpack_packed.rs"]
#[allow(dead_code)]
mod wwpack_packed;
#[path = "builders/yc_packed.rs"]
#[allow(dead_code)]
mod yc_packed;

use aspack_packed::Encoder;
use fsg_packed::Fsg20;
use mew_packed::{Mew, Variant};
use nspack_packed::Nspack;
use petite_packed::Petite;
use upack_packed::ThreeSections;
use upx_packed::{Decompressor, NrvStream, UpxPacked};
use work_cost::Shape;

const FILE_TYPES: &str = "0:0:4d5a:DOS executable:CL_TYPE_ANY:CL_TYPE_MSEXE\n";
const STEPS: usize = 24_000;
const ROOM_NO_STREAM_FILLS: u32 = 0x10_0000;
const FSG_LIST_AT: usize = 0x200;
const FIRST_ADDRESS_IN_THE_LIST_OF_133: usize = 12;
const SECTION_DATA_AT: usize = 0x400;
const SECTION_COUNT_AT: usize = 0x86;
const FIRST_SECTION_ENTRY_AT: usize = 0x178;
const SECTION_ENTRY_BYTES: usize = 40;
const FILE_OFFSET_IN_A_SECTION_ENTRY: usize = 20;

fn noise(count: usize) -> Vec<u8> {
    let mut state = 0x9e37_79b9_u32;
    (0..count)
        .map(|_| {
            state ^= state << 13;
            state ^= state >> 17;
            state ^= state << 5;
            state.to_le_bytes()[3]
        })
        .collect()
}

fn noise_of_few_values(count: usize) -> Vec<u8> {
    noise(count).iter().map(|byte| byte & 3).collect()
}

fn fsg(tokens: &[fsg_packed::Token]) -> Vec<u8> {
    let mut packed = Fsg20::of(fsg_packed::encoded(0x41, tokens));
    packed.first_memory = ROOM_NO_STREAM_FILLS;
    packed.bytes()
}

fn fsg_list_of_many_addresses(count: usize) -> Vec<u8> {
    let address = (fsg_packed::IMAGE_BASE + 0x2000 + 1).to_le_bytes();
    with_an_fsg_list_of(
        fsg_packed::Fsg133::of(&fsg_packed::parts(2)).bytes(),
        FSG_LIST_AT + FIRST_ADDRESS_IN_THE_LIST_OF_133,
        &address.repeat(count),
    )
}

fn fsg_list_of_many_words(count: usize) -> Vec<u8> {
    let page = u16::try_from(((fsg_packed::IMAGE_BASE + 0x2000) >> 12) + 2).unwrap();
    with_an_fsg_list_of(
        fsg_packed::Fsg131::of(&fsg_packed::parts(2)).bytes(),
        FSG_LIST_AT,
        &page.to_le_bytes().repeat(count),
    )
}

fn with_an_fsg_list_of(mut file: Vec<u8>, at: usize, entries: &[u8]) -> Vec<u8> {
    let room = entries.len().next_multiple_of(0x200);
    file.splice(SECTION_DATA_AT..SECTION_DATA_AT, vec![0; room]);
    file[at..at + entries.len()].copy_from_slice(entries);
    for section in 0..usize::from(file[SECTION_COUNT_AT]) {
        let field =
            FIRST_SECTION_ENTRY_AT + SECTION_ENTRY_BYTES * section + FILE_OFFSET_IN_A_SECTION_ENTRY;
        let offset = u32::from_le_bytes(file[field..field + 4].try_into().unwrap());
        if offset != 0 {
            file[field..field + 4]
                .copy_from_slice(&(offset + u32::try_from(room).unwrap()).to_le_bytes());
        }
    }
    file
}

fn mew(tokens: &[fsg_packed::Token]) -> Vec<u8> {
    let mut packed = Mew::of_streams(vec![(0x1000, fsg_packed::encoded(0x41, tokens))]);
    packed.unpacked_length = ROOM_NO_STREAM_FILLS;
    packed.packed_room = ROOM_NO_STREAM_FILLS;
    packed.bytes()
}

fn mew_with_a_coded_block(literals: usize) -> Vec<u8> {
    let data = noise(literals);
    let stream = mew_packed::lzma_symbols(|symbols| symbols.literals(&data));
    let block = mew_packed::block(u32::try_from(literals).unwrap(), 0, &stream, None);
    let mut packed = Mew::lzma_with(
        &[block],
        Variant::Normal,
        ROOM_NO_STREAM_FILLS,
        i64::from(ROOM_NO_STREAM_FILLS) + 0x1_0000,
        ROOM_NO_STREAM_FILLS,
    );
    packed.packed_room = 2 * ROOM_NO_STREAM_FILLS;
    packed.bytes()
}

fn aspack(tokens: &[aspack_packed::Token], unpacked: usize) -> Vec<u8> {
    let stream = Encoder::default().encode(tokens, false);
    let room = ROOM_NO_STREAM_FILLS;
    let mut packed = aspack_packed::Packed::of(
        vec![aspack_packed::section(b".text", 0x1000, room, Some(stream))],
        &[(0x1000, u32::try_from(unpacked).unwrap())],
    );
    packed.packer_address = 0x1000 + room;
    packed.bytes()
}

fn nspack(script: impl FnOnce(&mut lzma_symbols::LzmaSymbols)) -> Vec<u8> {
    Nspack::of_coded(nspack_packed::symbols_of(script), ROOM_NO_STREAM_FILLS).bytes()
}

fn upack(tokens: Vec<upack_packed::Token>) -> Vec<u8> {
    let (mut packed, _) = ThreeSections::of(&[], 3);
    packed.tokens = tokens;
    packed.first_room = ROOM_NO_STREAM_FILLS;
    packed.bytes(0)
}

fn petite(stream: &[u8]) -> Vec<u8> {
    let room = ROOM_NO_STREAM_FILLS;
    let mut packed = Petite::of(vec![petite_packed::stream(
        stream,
        0x1000,
        usize::try_from(room).unwrap(),
    )]);
    packed.targets = vec![petite_packed::Target::of(
        b".text",
        0x1000,
        room,
        vec![0; 0x200],
    )];
    packed.bytes()
}

fn petite_literals(count: usize) -> Vec<u8> {
    let mut writer = petite_packed::Writer::new();
    writer.byte(0x41);
    for byte in noise(count) {
        writer.bit(0);
        writer.byte(byte);
    }
    petite(&writer.out)
}

fn petite_copies_of_one_byte(count: usize) -> Vec<u8> {
    let mut writer = petite_packed::Writer::new();
    writer.byte(0x41);
    for _ in 0..count {
        writer.bit(1);
        writer.gamma(3);
        writer.bits(&[0; 8]);
        writer.bits(&[0, 1]);
    }
    petite(&writer.out)
}

fn upx(stream: NrvStream, plain: &[u8]) -> Vec<u8> {
    UpxPacked {
        packed: upx_packed::nrv_compressed(stream, plain),
        decompressor: Decompressor::Named(stream),
        room_in_memory: ROOM_NO_STREAM_FILLS,
        packed_room_in_memory: None,
        wide: false,
        bytes_after_the_entry_point: None,
        skew: 0,
        import_pointer: None,
        packed_address: None,
        file_alignment: None,
        packed_bytes_in_the_file: None,
        entry_point_address: None,
        image_base: None,
    }
    .bytes()
}

fn wwpack(tokens: &[wwpack_packed::Token]) -> Vec<u8> {
    let mut stream = wwpack_packed::encoded(tokens);
    stream.resize(stream.len().next_multiple_of(4), 0);
    wwpack_packed::Standard {
        stream: Some(stream),
        data_room: ROOM_NO_STREAM_FILLS,
        ..wwpack_packed::Standard::default()
    }
    .bytes()
}

fn wwpack_copies(count: usize) -> Vec<wwpack_packed::Token> {
    let mut tokens = vec![wwpack_packed::Token::Literal(0x41)];
    tokens.extend(vec![wwpack_packed::Token::Word(1); count]);
    tokens
}

fn aspack_literals(count: usize) -> Vec<aspack_packed::Token> {
    noise(count)
        .into_iter()
        .map(aspack_packed::Token::Literal)
        .collect()
}

#[test]
fn a_program_a_packer_wrote_is_unpacked_for_what_it_costs() {
    use fsg_packed::Token as TagToken;
    let shapes = [
        Shape::new("fsg copies of one byte", STEPS, |count| {
            fsg(&vec![TagToken::Near(1); count])
        }),
        Shape::new("fsg literals", STEPS, |count| {
            fsg(&noise(count)
                .into_iter()
                .map(TagToken::Literal)
                .collect::<Vec<_>>())
        }),
        Shape::new("fsg copies of two bytes", STEPS, |count| {
            fsg(&vec![
                TagToken::Short {
                    distance: 1,
                    length: 2
                };
                count
            ])
        }),
        Shape::new("fsg addresses listed", 1 << 18, fsg_list_of_many_addresses),
        Shape::new("fsg pages listed", 1 << 18, fsg_list_of_many_words),
        Shape::new("mew copies of one byte", STEPS, |count| {
            mew(&vec![TagToken::Near(1); count])
        }),
        Shape::new("mew coded literals", STEPS, mew_with_a_coded_block),
        Shape::new("aspack literals", STEPS, |count| {
            aspack(&aspack_literals(count), count)
        }),
        Shape::new("aspack copies of three bytes", STEPS, |count| {
            let mut tokens = vec![aspack_packed::Token::Literal(0x41)];
            let copy = aspack_packed::Token::Match {
                distance: 1,
                length: 3,
            };
            tokens.extend(vec![copy; count]);
            aspack(&tokens, 1 + 3 * count)
        }),
        Shape::new("aspack codes read again", STEPS / 100, |count| {
            let each = [
                aspack_packed::Token::Literal(0x41),
                aspack_packed::Token::Rebuild { keep: false },
            ];
            aspack(&each.repeat(count), count)
        }),
        Shape::new("nspack literals", STEPS, |count| {
            nspack(|symbols| symbols.literals(&noise(count)))
        }),
        Shape::new("nspack copies of one byte", STEPS, |count| {
            nspack(|symbols| {
                symbols.literals(&[0x41]);
                (0..count).for_each(|_| symbols.copied_short_rep());
            })
        }),
        Shape::new("nspack copies of two bytes", STEPS, |count| {
            nspack(|symbols| {
                symbols.literals(&[0x41]);
                (0..count).for_each(|_| symbols.copied_match(0, 2));
            })
        }),
        Shape::new("upack literals", STEPS, |count| {
            upack(upack_packed::literals(&noise(count)))
        }),
        Shape::new("upack copies of two bytes", STEPS, |count| {
            let mut tokens = upack_packed::literals(&[0x41]);
            let copy = upack_packed::Token::Match {
                distance: 1,
                length: 2,
            };
            tokens.extend(vec![copy; count]);
            upack(tokens)
        }),
        Shape::new("petite literals", STEPS, petite_literals),
        Shape::new("petite copies", STEPS, petite_copies_of_one_byte),
        Shape::new("petite imports", 1 << 13, petite_packed::import_walk_over),
        Shape::new(
            "petite moves",
            1 << 13,
            petite_packed::moves_over_half_the_section,
        ),
        Shape::new("pespin keyed sections", 1 << 18, |bytes| {
            let sections = vec![pespin_packed::SpinSection::keyed(&noise(bytes))];
            pespin_packed::Spin::of(sections).bytes()
        }),
        Shape::new("pespin programmed sections", 1 << 14, |bytes| {
            pespin_packed::sections_programmed_over_the_whole_file(bytes).bytes()
        }),
        Shape::new("upx literals of the first stream", STEPS / 2, |count| {
            upx(NrvStream::TwoB, &noise(count))
        }),
        Shape::new("upx copies of the first stream", STEPS / 2, |count| {
            upx(NrvStream::TwoB, &noise_of_few_values(count))
        }),
        Shape::new("upx copies of the second stream", STEPS / 2, |count| {
            upx(NrvStream::TwoD, &noise_of_few_values(count))
        }),
        Shape::new("upx copies of the third stream", STEPS / 2, |count| {
            upx(NrvStream::TwoE, &noise_of_few_values(count))
        }),
        Shape::new("wwpack literals", STEPS, |count| {
            let tokens = noise(count).into_iter().map(wwpack_packed::Token::Literal);
            wwpack(&tokens.collect::<Vec<_>>())
        }),
        Shape::new("wwpack copies of two bytes", STEPS, |count| {
            wwpack(&wwpack_copies(count))
        }),
        Shape::new("yc steps of every kind", 1 << 15, |bytes| {
            yc_packed::sections_over_the_same_bytes(bytes, 4, yc_packed::every_opcode())
        }),
        Shape::new("yc steps of no operation", 1 << 15, |bytes| {
            yc_packed::sections_over_the_same_bytes(bytes, 4, yc_packed::no_operations())
        }),
        Shape::new("yc windows ended at once", 1 << 15, |bytes| {
            yc_packed::sections_over_the_same_bytes(
                bytes,
                4,
                yc_packed::ending_the_window_at_once(),
            )
        }),
    ];
    work_cost::each_costs_what_it_is_charged("packed-executables-cost", FILE_TYPES, &shapes);
}
