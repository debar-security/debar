#![forbid(unsafe_code)]
#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects,
    clippy::panic
)]

#[path = "../../../acceptance/src/lzfse_stream.rs"]
mod lzfse_stream;

use debar_formats::{DecoderMemory, Decoding, Limit, Lzfse, Object};
use debar_matching::WorkMeter;
use debar_platform::input::InputError;
use lzfse_stream::{
    BlockKind, Command, FARTHEST_LZFSE_DISTANCE, FARTHEST_LZVN_DISTANCE, MatchBlock, bare_lzvn,
    lzfse_stream, lzvn_block, stored_block,
};

const HISTORY_ALLOWED: u64 = 1 << 20;
const ONE_LARGE_FILL: usize = 1 << 20;
const EVERY_KIND: [BlockKind; 4] = [
    BlockKind::PackedWeights,
    BlockKind::Lzvn,
    BlockKind::PlainWeights,
    BlockKind::Stored,
];
const LZVN_END: [u8; 8] = [6, 0, 0, 0, 0, 0, 0, 0];
const LITERAL_COUNT_AT: usize = 8;
const MATCH_COUNT_AT: usize = 13;
const HEADER_BYTES_AT: usize = 24;

#[derive(Debug, Clone, Copy)]
enum Framing {
    Blocks,
    BareLzvn,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct Decoded {
    bytes: Vec<u8>,
    ending: Decoding,
    taken: u64,
}

impl Decoded {
    fn whole(contents: &[u8], stream: &[u8]) -> Self {
        Self {
            bytes: contents.to_vec(),
            ending: Decoding::Ended,
            taken: u64::try_from(stream.len()).unwrap(),
        }
    }
}

fn decoder(framing: Framing, stream: &[u8], work: WorkMeter) -> Lzfse<'static> {
    let compressed = Object::held(stream.to_vec(), work);
    let memory = DecoderMemory::of_its_own(HISTORY_ALLOWED);
    match framing {
        Framing::Blocks => Lzfse::new(compressed, &memory),
        Framing::BareLzvn => Lzfse::bare_lzvn(compressed, &memory),
    }
    .unwrap()
}

fn decoded_by(framing: Framing, stream: &[u8], fill: usize) -> Decoded {
    let mut decoder = decoder(framing, stream, WorkMeter::unlimited());
    let mut room = vec![0u8; fill];
    let mut bytes = Vec::new();
    loop {
        let filled = decoder.fill(&mut room).unwrap();
        bytes.extend_from_slice(&room[..filled.written]);
        if filled.decoding != Decoding::Going {
            assert_eq!(
                decoder.fill(&mut room).unwrap().decoding,
                filled.decoding,
                "an ended stream says so again"
            );
            return Decoded {
                bytes,
                ending: filled.decoding,
                taken: decoder.bytes_taken(),
            };
        }
        assert_eq!(filled.written, fill, "a decoder still going fills its room");
    }
}

fn decoded(framing: Framing, stream: &[u8]) -> Decoded {
    let whole = decoded_by(framing, stream, ONE_LARGE_FILL);
    for fill in [1, 7, 4096] {
        let in_pieces = decoded_by(framing, stream, fill);
        assert!(
            in_pieces == whole,
            "fills of {fill} bytes gave {} bytes {:?}, one large fill gave {} {:?}",
            in_pieces.bytes.len(),
            in_pieces.ending,
            whole.bytes.len(),
            whole.ending
        );
    }
    whole
}

struct Noise(u64);

impl Noise {
    fn next(&mut self) -> u64 {
        self.0 = self
            .0
            .wrapping_mul(6_364_136_223_846_793_005)
            .wrapping_add(1_442_695_040_888_963_407);
        self.0 >> 33
    }

    fn below(&mut self, bound: usize) -> usize {
        usize::try_from(self.next()).unwrap() % bound
    }

    fn bytes(&mut self, count: usize) -> Vec<u8> {
        (0..count).map(|_| self.next().to_le_bytes()[0]).collect()
    }
}

fn text(noise: &mut Noise, length: usize) -> Vec<u8> {
    const WORDS: [&str; 12] = [
        "volume",
        "catalog",
        "the ",
        "extent",
        "of ",
        "a ",
        "resource ",
        "fork, ",
        "node",
        "\n",
        "key ",
        "record",
    ];
    let mut text = Vec::new();
    while text.len() < length {
        text.extend_from_slice(WORDS[noise.below(WORDS.len())].as_bytes());
        if noise.below(9) == 0 {
            text.extend_from_slice(noise.next().to_string().as_bytes());
        }
    }
    text.truncate(length);
    text
}

fn varied_contents() -> Vec<(&'static str, Vec<u8>)> {
    let mut noise = Noise(20_261_223);
    let far = noise.bytes(FARTHEST_LZFSE_DISTANCE);
    let period = noise.bytes(1000);
    vec![
        ("one byte", vec![7]),
        ("three bytes", b"abc".to_vec()),
        ("noise", noise.bytes(90_000)),
        ("text", text(&mut noise, 300_000)),
        ("short text", text(&mut noise, 600)),
        ("zeros", vec![0; 200_000]),
        ("a long period", period.repeat(150)),
        ("a period of three", b"xyz".repeat(5000)),
        (
            "a repeat at the farthest distance",
            [&far[..], &far[..5000]].concat(),
        ),
        (
            "bytes of few values",
            (0..120_000)
                .map(|_| noise.next().to_le_bytes()[0] & 3)
                .collect(),
        ),
    ]
}

#[test]
fn every_kind_of_block_round_trips_whatever_the_room_a_fill_is_given() {
    for (name, contents) in varied_contents() {
        for kind in EVERY_KIND {
            let stream = lzfse_stream(&contents, &[kind], 1 << 18);
            assert!(
                decoded(Framing::Blocks, &stream) == Decoded::whole(&contents, &stream),
                "{name} in {kind:?} blocks"
            );
        }
        let stream = lzfse_stream(&contents, &EVERY_KIND, 20_000);
        assert!(
            decoded(Framing::Blocks, &stream) == Decoded::whole(&contents, &stream),
            "{name} in blocks of every kind"
        );
        let stream = bare_lzvn(&contents);
        assert!(
            decoded(Framing::BareLzvn, &stream) == Decoded::whole(&contents, &stream),
            "{name} as LZVN without a header"
        );
    }
}

#[test]
fn an_end_of_stream_alone_decodes_to_nothing() {
    assert_eq!(
        decoded(Framing::Blocks, b"bvx$"),
        Decoded::whole(b"", b"bvx$")
    );
    assert_eq!(
        decoded(Framing::BareLzvn, &LZVN_END),
        Decoded::whole(b"", &LZVN_END)
    );
}

#[test]
fn a_stored_block_gives_its_bytes() {
    let stream = b"bvx-\x03\0\0\0abcbvx-\0\0\0\0bvx$";
    assert_eq!(
        decoded(Framing::Blocks, stream),
        Decoded::whole(b"abc", stream)
    );
}

#[test]
fn every_lzvn_opcode_decodes_as_the_format_defines_it() {
    let steps: [(&[u8], &[u8]); 12] = [
        (b"\xe4abcd", b"abcd"),
        (b"\x40\x03x", b"xcdx"),
        (b"\x4ey", b"ydxyd"),
        (b"\xa8\x15\x00z", b"zdxyd"),
        (b"\x87\x02\x00pq", b"pqpqp"),
        (b"\x0e", b""),
        (b"\xf3", b"qpq"),
        (b"\x16", b""),
        (b"\xe0\x01ABCDEFGHIJKLMNOPQ", b"ABCDEFGHIJKLMNOPQ"),
        (b"\xf0\x01", b"PQPQPQPQPQPQPQPQP"),
        (b"\x08\x01", b"PPPP"),
        (b"\x1f\x01\x00", b"PPPPPP"),
    ];
    let mut stream = Vec::new();
    let mut contents = Vec::new();
    for (opcode, output) in steps {
        stream.extend_from_slice(opcode);
        contents.extend_from_slice(output);
        let ended = [&stream[..], &LZVN_END].concat();
        assert_eq!(
            decoded(Framing::BareLzvn, &ended),
            Decoded::whole(&contents, &ended),
            "after {opcode:02x?}"
        );
    }
    let framed = [
        &lzvn_block(contents.len(), &[&stream[..], &LZVN_END].concat())[..],
        b"bvx$",
    ]
    .concat();
    assert_eq!(
        decoded(Framing::Blocks, &framed),
        Decoded::whole(&contents, &framed)
    );
}

#[test]
fn an_undefined_lzvn_opcode_fails_after_the_bytes_before_it() {
    let undefined = [0x1e, 0x26, 0x2e, 0x36, 0x3e]
        .into_iter()
        .chain(0x70..=0x7f)
        .chain(0xd0..=0xdf);
    for opcode in undefined {
        let stream = [&b"\xe2ab"[..], &[opcode], &[1; 16], &LZVN_END].concat();
        let decoded = decoded(Framing::BareLzvn, &stream);
        assert_eq!(decoded.bytes, b"ab", "{opcode:02x}");
        assert_eq!(decoded.ending, Decoding::Failed, "{opcode:02x}");
    }
}

fn sixteen_of_one_byte() -> MatchBlock {
    MatchBlock {
        raw_bytes: 16,
        literals: b"aaaa".to_vec(),
        commands: vec![Command {
            literals: 4,
            matched: 12,
            distance: 1,
        }],
    }
}

fn followed_by_the_end(block: &[u8]) -> Vec<u8> {
    [block, b"bvx$"].concat()
}

#[test]
fn a_block_of_one_literal_value_and_one_match_is_spelled_out() {
    let mut spelled = b"bvx2\x10\0\0\0".to_vec();
    spelled.extend([0x04, 0, 0, 0, 0, 0x01, 0, 0x70]);
    spelled.extend([0, 0, 0, 0, 0, 0x08, 0, 0x70]);
    spelled.extend([0x80, 0, 0, 0, 0, 0, 0, 0]);
    let mut weights = [0u8; 96];
    weights[1..3].copy_from_slice(&[0x8f, 0x02]);
    weights[9..11].copy_from_slice(&[0xf0, 0x28]);
    weights[13..15].copy_from_slice(&[0x3c, 0x3a]);
    weights[54..57].copy_from_slice(&[0xc0, 0xa3, 0x0f]);
    spelled.extend(weights);
    spelled.extend([0; 8]);
    spelled.extend(b"bvx$");
    let encoded = followed_by_the_end(&sixteen_of_one_byte().with_packed_weights());
    assert_eq!(encoded, spelled);
    assert_eq!(
        decoded(Framing::Blocks, &spelled),
        Decoded::whole(&[b'a'; 16], &spelled)
    );
}

#[test]
fn nothing_after_the_first_end_of_stream_is_taken() {
    let stream = lzfse_stream(b"abcabcabc", &[BlockKind::Stored], 9);
    let repeated = [&stream[..], b"bvx$bvx$", &stream[..]].concat();
    assert_eq!(
        decoded(Framing::Blocks, &repeated),
        Decoded::whole(b"abcabcabc", &stream)
    );
    let bare = bare_lzvn(b"abcabcabc");
    let repeated = [&bare[..], &bare[..]].concat();
    assert_eq!(
        decoded(Framing::BareLzvn, &repeated),
        Decoded::whole(b"abcabcabc", &bare)
    );
}

#[test]
fn a_final_state_other_than_zero_changes_no_byte_and_is_accepted() {
    let mut stream = followed_by_the_end(&sixteen_of_one_byte().with_packed_weights());
    stream[16] = 0x21;
    stream[28] = 0x15;
    assert_eq!(
        decoded(Framing::Blocks, &stream),
        Decoded::whole(&[b'a'; 16], &stream)
    );
}

fn far_match(distance: usize, output_before: usize) -> (Vec<u8>, Vec<u8>) {
    let mut contents = Noise(99).bytes(output_before);
    let block = MatchBlock {
        raw_bytes: 100,
        literals: Vec::new(),
        commands: vec![Command {
            literals: 0,
            matched: 100,
            distance,
        }],
    };
    let stream = [
        stored_block(&contents),
        block.with_packed_weights(),
        b"bvx$".to_vec(),
    ]
    .concat();
    if (1..=output_before).contains(&distance) {
        contents.extend_from_within(output_before - distance..output_before - distance + 100);
    }
    (stream, contents)
}

#[test]
fn a_match_reaches_as_far_back_as_the_format_can_say() {
    for output_before in [FARTHEST_LZFSE_DISTANCE, 700_000] {
        let (stream, contents) = far_match(FARTHEST_LZFSE_DISTANCE, output_before);
        assert!(
            decoded(Framing::Blocks, &stream) == Decoded::whole(&contents, &stream),
            "the match gave other bytes"
        );
    }
    let start = Noise(5).bytes(200_000);
    let distance = u16::try_from(FARTHEST_LZVN_DISTANCE).unwrap().to_le_bytes();
    let opcodes = [&[0x07, distance[0], distance[1]][..], &LZVN_END].concat();
    let stream = [
        stored_block(&start),
        lzvn_block(3, &opcodes),
        b"bvx$".to_vec(),
    ]
    .concat();
    let from = start.len() - FARTHEST_LZVN_DISTANCE;
    let contents = [&start[..], &start[from..from + 3]].concat();
    assert!(
        decoded(Framing::Blocks, &stream) == Decoded::whole(&contents, &stream),
        "the match gave other bytes"
    );
}

#[test]
fn a_match_from_before_the_output_or_without_a_distance_fails() {
    for (distance, output_before) in [(301, 300), (0, 300)] {
        let (stream, contents) = far_match(distance, output_before);
        let decoded = decoded(Framing::Blocks, &stream);
        assert_eq!(decoded.ending, Decoding::Failed, "distance {distance}");
        assert_eq!(decoded.bytes, contents, "distance {distance}");
    }
    for match_without_a_distance in [&b"\xe2ab\xf3"[..], b"\xe2ab\x06", b"\xe2ab\x00\x00"] {
        let stream = [match_without_a_distance, &LZVN_END].concat();
        let decoded = decoded(Framing::BareLzvn, &stream);
        assert_eq!(decoded.bytes, b"ab");
        if match_without_a_distance != b"\xe2ab\x06" {
            assert_eq!(decoded.ending, Decoding::Failed);
        }
    }
}

#[test]
fn a_block_that_gives_other_than_its_declared_bytes_fails_at_the_difference() {
    let contents = text(&mut Noise(3), 5000);
    for kind in [
        BlockKind::PackedWeights,
        BlockKind::PlainWeights,
        BlockKind::Lzvn,
    ] {
        for declared in [4999u32, 5001, 0, 1, u32::MAX] {
            let mut stream = lzfse_stream(&contents, &[kind], contents.len());
            stream[4..8].copy_from_slice(&declared.to_le_bytes());
            let decoded = decoded(Framing::Blocks, &stream);
            let most = usize::try_from(declared).unwrap().min(contents.len());
            assert_eq!(decoded.ending, Decoding::Failed, "{kind:?} {declared}");
            assert!(decoded.bytes == contents[..most], "{kind:?} {declared}");
        }
    }
}

#[test]
fn an_lzvn_payload_that_ends_elsewhere_than_its_last_opcode_fails() {
    let opcodes = bare_lzvn(b"abcabcabcabc");
    for (payload_bytes, given) in [
        (opcodes.len() + 1, 12),
        (opcodes.len() - 1, 12),
        (4, 1),
        (0, 0),
    ] {
        let mut stream = followed_by_the_end(&lzvn_block(12, &opcodes));
        stream[8..12].copy_from_slice(&u32::try_from(payload_bytes).unwrap().to_le_bytes());
        let decoded = decoded(Framing::Blocks, &stream);
        assert_eq!(decoded.ending, Decoding::Failed, "{payload_bytes}");
        assert_eq!(decoded.bytes, b"abcabcabcabc"[..given], "{payload_bytes}");
    }
}

#[test]
fn a_header_the_format_does_not_allow_fails_before_its_block_gives_a_byte() {
    let block = sixteen_of_one_byte().with_packed_weights();
    let set = |at: usize, bytes: &[u8]| {
        let mut changed = followed_by_the_end(&block);
        changed[at..at + bytes.len()].copy_from_slice(bytes);
        changed
    };
    let more_literals_than_a_block_holds = set(LITERAL_COUNT_AT, &[0x44, 0x9c]);
    let more_matches_than_a_block_holds = set(MATCH_COUNT_AT, &[0x11, 0x27]);
    let a_header_shorter_than_its_fields = set(HEADER_BYTES_AT, &[31, 0, 0, 0]);
    let a_header_longer_than_any_weights = set(HEADER_BYTES_AT, &[0, 0, 0, 1]);
    let weights_ending_early = set(HEADER_BYTES_AT, &[0x7f]);
    let weights_ending_late = set(HEADER_BYTES_AT, &[0x81]);
    let no_weights = set(HEADER_BYTES_AT, &[0x20]);
    let weights_summing_to_too_few = set(33, &[0x7f]);
    for changed in [
        more_literals_than_a_block_holds,
        more_matches_than_a_block_holds,
        a_header_shorter_than_its_fields,
        a_header_longer_than_any_weights,
        weights_ending_early,
        weights_ending_late,
        no_weights,
        weights_summing_to_too_few,
        b"bvx3bvx$".to_vec(),
        b"abcd".to_vec(),
    ] {
        let decoded = decoded(Framing::Blocks, &changed);
        assert_eq!(decoded.ending, Decoding::Failed, "{changed:02x?}");
        assert_eq!(decoded.bytes, b"", "{changed:02x?}");
    }
}

#[test]
fn more_literals_wanted_than_the_block_holds_fails_after_those_it_holds() {
    let mut block = sixteen_of_one_byte();
    block.commands[0].literals = 9;
    block.raw_bytes = 21;
    let stream = followed_by_the_end(&block.with_plain_weights());
    let decoded = decoded(Framing::Blocks, &stream);
    assert_eq!(decoded.ending, Decoding::Failed);
    assert_eq!(decoded.bytes, b"aaaa");
}

#[test]
fn a_payload_with_more_bytes_than_its_codes_can_use_decodes_from_its_end() {
    let stream = sixteen_of_one_byte().with_plain_weights();
    let (header, payload) = stream.split_at(772);
    let mut header = header.to_vec();
    header[24..28].copy_from_slice(&300_008u32.to_le_bytes());
    let stream = [&header[..], &vec![0xaa; 300_000], payload, b"bvx$"].concat();
    assert_eq!(
        decoded(Framing::Blocks, &stream),
        Decoded::whole(&[b'a'; 16], &stream)
    );
}

fn small_streams() -> Vec<(Framing, Vec<u8>, Vec<u8>)> {
    let contents = text(&mut Noise(11), 700);
    let mut streams: Vec<_> = EVERY_KIND
        .into_iter()
        .map(|kind| {
            (
                Framing::Blocks,
                lzfse_stream(&contents, &[kind], contents.len()),
                contents.clone(),
            )
        })
        .collect();
    streams.push((
        Framing::Blocks,
        lzfse_stream(&contents, &EVERY_KIND, 200),
        contents.clone(),
    ));
    streams.push((Framing::BareLzvn, bare_lzvn(&contents), contents));
    streams
}

#[test]
fn every_cut_gives_a_start_of_the_contents_and_is_said_to_be_cut_short() {
    for (framing, stream, contents) in small_streams() {
        for end in 0..stream.len() {
            let decoded = decoded(framing, &stream[..end]);
            assert_eq!(
                decoded.ending,
                Decoding::CutShort,
                "{framing:?} cut at {end}"
            );
            assert!(
                contents.starts_with(&decoded.bytes),
                "{framing:?} cut at {end}"
            );
        }
    }
}

#[test]
fn every_change_of_one_byte_ends_and_ends_alike_however_it_is_filled() {
    for (framing, stream, _) in small_streams() {
        for at in 0..stream.len() {
            for change in [0x01, 0x80, 0xff] {
                let mut changed = stream.clone();
                changed[at] ^= change;
                let one = decoded_by(framing, &changed, ONE_LARGE_FILL);
                assert!(
                    one == decoded_by(framing, &changed, 7),
                    "{framing:?} byte {at} changed by {change:02x}"
                );
                assert!(one.taken <= u64::try_from(changed.len()).unwrap());
            }
        }
    }
}

#[test]
fn a_decoder_is_refused_when_its_memory_does_not_fit_the_allowance() {
    let stream = || Object::held(b"bvx$".to_vec(), WorkMeter::unlimited());
    for allowed in [0, 1000, 262_144] {
        let memory = DecoderMemory::of_its_own(allowed);
        assert_eq!(
            Lzfse::new(stream(), &memory).err(),
            Some(Limit::LargestDecoderHistory)
        );
    }
    assert!(Lzfse::new(stream(), &DecoderMemory::of_its_own(400_000)).is_ok());
    assert_eq!(
        Lzfse::bare_lzvn(stream(), &DecoderMemory::of_its_own(65_535)).err(),
        Some(Limit::LargestDecoderHistory)
    );
    assert!(Lzfse::bare_lzvn(stream(), &DecoderMemory::of_its_own(65_536)).is_ok());
}

#[test]
fn memory_is_charged_for_as_long_as_the_decoder_is_held() {
    let memory = DecoderMemory::of_its_own(400_000);
    let stream = || Object::held(b"bvx$".to_vec(), WorkMeter::unlimited());
    let first = Lzfse::new(stream(), &memory);
    assert!(first.is_ok());
    assert!(Lzfse::new(stream(), &memory).is_err());
    drop(first);
    assert!(Lzfse::new(stream(), &memory).is_ok());
}

#[test]
fn a_decoder_stops_when_the_work_allowed_is_spent() {
    let contents = vec![0u8; 1 << 20];
    for (framing, stream) in [
        (
            Framing::Blocks,
            lzfse_stream(&contents, &[BlockKind::PackedWeights], 1 << 20),
        ),
        (Framing::BareLzvn, bare_lzvn(&contents)),
    ] {
        let mut decoder = decoder(framing, &stream, WorkMeter::allowing(1000));
        let mut room = vec![0u8; ONE_LARGE_FILL];
        for _ in 0..2 {
            assert!(matches!(
                decoder.fill(&mut room),
                Err(InputError::WorkSpent)
            ));
        }
    }
}
