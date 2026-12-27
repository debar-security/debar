use std::io::Write;

use debar_image::{HostCall, PipeCall, StreamCall};
use lzma_rust2::{LzmaOptions, LzmaWriter};

use super::loops_over_pipes::{Given, LoopOverPipes, Step, looped, pipe};

const LZMA_HEADER_BYTES: u32 = 13;
const MOST_LITERAL_AND_POSITION_BITS: u8 = 224;
const OFFERED: u32 = 8_192;
const LONG: usize = 1 << 20;
const ROOM_FOR_A_WHOLE_STREAM: u32 = 1 << 20;

fn stream(call: StreamCall, given: &[Given]) -> Step {
    Step::Asks(HostCall::OnStreams(call), given.to_vec(), 8)
}

fn bytes(length: usize) -> u32 {
    u32::try_from(length).unwrap_or(u32::MAX)
}

fn unlike_one_another(length: usize, of: u32) -> Vec<u8> {
    let mut state = 7u32;
    std::iter::repeat_with(|| {
        state = state.wrapping_mul(1_103_515_245).wrapping_add(12_345);
        u8::try_from((state >> 16).checked_rem(of).unwrap_or(0) & 0xff).unwrap_or(0)
    })
    .take(length)
    .collect()
}

fn lzma_of(body: &[u8], literal_bits: (u32, u32)) -> Option<Vec<u8>> {
    let mut options = LzmaOptions::with_preset(1);
    (options.lc, options.lp) = literal_bits;
    options.dict_size = 4_096;
    let mut writer = LzmaWriter::new_no_header(Vec::new(), &options, true).ok()?;
    writer.write_all(body).ok()?;
    let mut whole = vec![writer.props()];
    whole.extend(options.dict_size.to_le_bytes());
    whole.extend([u8::MAX; 8]);
    whole.extend(writer.finish().ok()?);
    Some(whole)
}

struct Kind {
    open: Step,
    decode: StreamCall,
    close: StreamCall,
}

const LZMA: fn() -> Kind = || Kind {
    open: stream(StreamCall::OpenLzma, &[Given::Word(0), Given::Word(1)]),
    decode: StreamCall::DecodeLzma,
    close: StreamCall::CloseLzma,
};

const NO_WRAPPING: u32 = (-15i32).cast_unsigned();

const INFLATE: fn() -> Kind = || Kind {
    open: stream(
        StreamCall::OpenInflate,
        &[Given::Word(0), Given::Word(1), Given::Word(NO_WRAPPING)],
    ),
    decode: StreamCall::DecodeInflate,
    close: StreamCall::CloseInflate,
};

const BZIP2: fn() -> Kind = || Kind {
    open: stream(StreamCall::OpenBzip2, &[Given::Word(0), Given::Word(1)]),
    decode: StreamCall::DecodeBzip2,
    close: StreamCall::CloseBzip2,
};

pub fn decoding(kind: &str, packed: Vec<u8>) -> Option<LoopOverPipes> {
    match kind {
        "inflate" => Some(whole_streams(&INFLATE(), packed, ROOM_FOR_A_WHOLE_STREAM)),
        "inflate-one-byte-out" => Some(whole_streams(&INFLATE(), packed, 1)),
        "inflate-one-byte-in-one-out" => Some(byte_by_byte(&INFLATE(), 0, packed, 1)),
        "inflate-one-byte-in" => Some(byte_by_byte(&INFLATE(), 0, packed, 300)),
        "bzip2" => Some(whole_streams(&BZIP2(), packed, ROOM_FOR_A_WHOLE_STREAM)),
        "bzip2-one-byte-out" => Some(whole_streams(&BZIP2(), packed, 1)),
        "bzip2-one-byte-in-one-out" => Some(byte_by_byte(&BZIP2(), 0, packed, 1)),
        "bzip2-one-byte-in" => Some(byte_by_byte(&BZIP2(), 0, packed, 300)),
        _ => None,
    }
}

fn whole_streams(kind: &Kind, object: Vec<u8>, room: u32) -> LoopOverPipes {
    let before = [
        pipe(PipeCall::MakePipeOverInput, &[Given::Word(0)]),
        pipe(PipeCall::MakePipe, &[Given::Word(room)]),
    ];
    let mut repeated = vec![kind.open.clone()];
    let length = bytes(object.len());
    for _ in 0..length
        .div_ceil(OFFERED)
        .saturating_add(1)
        .max(2_000_u32.checked_div(room).unwrap_or(0))
    {
        repeated.push(stream(kind.decode, &[Given::TurnPlus(0)]));
        repeated.push(pipe(
            PipeCall::BytesWereRead,
            &[Given::Word(1), Given::Word(room)],
        ));
    }
    repeated.push(stream(kind.close, &[Given::TurnPlus(0)]));
    repeated.push(pipe(
        PipeCall::BytesWereRead,
        &[Given::Word(0), Given::Word(0u32.wrapping_sub(length))],
    ));
    LoopOverPipes {
        program: looped(&before, &repeated),
        object,
    }
}

fn byte_by_byte(kind: &Kind, header: u32, object: Vec<u8>, room: u32) -> LoopOverPipes {
    let length = bytes(object.len());
    let of_the_source = |call, by: u32| pipe(call, &[Given::Word(0), Given::Word(by)]);
    let before = [
        pipe(PipeCall::MakePipe, &[Given::Word(length)]),
        pipe(PipeCall::MakePipe, &[Given::Word(room)]),
        of_the_source(PipeCall::PointToRoom, length),
        Step::Asks(
            HostCall::ReadObject,
            vec![Given::Pointer, Given::Word(length)],
            8,
        ),
        of_the_source(PipeCall::BytesWereWritten, header),
        kind.open.clone(),
    ];
    let repeated = [
        of_the_source(PipeCall::BytesWereWritten, 1),
        stream(kind.decode, &[Given::Word(0)]),
        pipe(
            PipeCall::BytesWereRead,
            &[Given::Word(1), Given::Word(room)],
        ),
    ];
    LoopOverPipes {
        program: looped(&before, &repeated),
        object,
    }
}

pub fn named(kind: &str) -> Option<LoopOverPipes> {
    let usual = (3, 0);
    let most = (4, 0);
    match kind {
        "lzma-literals" => Some(whole_streams(
            &LZMA(),
            lzma_of(&unlike_one_another(100_000, 256), usual)?,
            60_000,
        )),
        "lzma-copies" => Some(whole_streams(
            &LZMA(),
            lzma_of(&unlike_one_another(200_000, 2), usual)?,
            200_000,
        )),
        "lzma-streams-opened" => Some(whole_streams(&LZMA(), lzma_of(b"body", usual)?, 100)),
        "lzma-streams-opened-with-more-literal-bits" => {
            Some(whole_streams(&LZMA(), lzma_of(b"body", most)?, 100))
        }
        "lzma-streams-opened-with-most-literal-bits" => {
            let mut widest = vec![MOST_LITERAL_AND_POSITION_BITS, 0, 16, 0, 0];
            widest.extend([u8::MAX; 8]);
            widest.extend([0; 40]);
            Some(whole_streams(&LZMA(), widest, 100))
        }
        "lzma-one-byte-out" => Some(whole_streams(&LZMA(), lzma_of(&[0; 5_000], usual)?, 1)),
        "lzma-one-byte-in-one-out" => Some(byte_by_byte(
            &LZMA(),
            LZMA_HEADER_BYTES,
            lzma_of(&unlike_one_another(LONG, 256), usual)?,
            1,
        )),
        "lzma-one-byte-in" => Some(byte_by_byte(
            &LZMA(),
            LZMA_HEADER_BYTES,
            lzma_of(&unlike_one_another(LONG, 2), usual)?,
            300,
        )),
        _ => None,
    }
}
