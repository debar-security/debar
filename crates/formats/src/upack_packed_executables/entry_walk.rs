use crate::upack_packed_executables::decoder::{DecoderStart, decoded};
use crate::upack_packed_executables::locations::{
    Location, UpackImage, before_in_memory, cut_to_32_bits, widened, widened_signed,
    wrapped_to_the_address_space,
};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ThreeSectionVersion {
    LoadsItsTableWord,
    PushesItsTableWord,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Form {
    ThreeSections(ThreeSectionVersion),
    TwoSections039,
    TwoSections11,
}

pub struct EntryCode {
    pub table_address: u32,
    pub vma: u32,
    pub entry_point: u32,
    pub image_base: u32,
}

pub struct Walked {
    pub out: Location,
    pub end: Location,
    pub calls: u32,
    pub marker_at: Location,
    pub entry_point: u32,
}

const SHORT_JUMP: u8 = 0xeb;
const NEAR_JUMP: u8 = 0xe9;
const LOADS_A_COUNT: u8 = 0xb5;
const JUMPS_IF_NO_COUNT: u8 = 0xe3;
const SHIFT_RIGHT: [u8; 2] = [0xc1, 0xed];
const LOADS_THE_SOURCE: u8 = 0xbe;
const LOADS_THE_DESTINATION: u8 = 0xbf;
const COUNT_UNIT: u32 = 0x100;
const FEWEST_CONTEXT_SHIFT: u32 = 2;
const MOST_CONTEXT_SHIFT: u32 = 8;
const INITIAL_RANGE: u32 = u32::MAX;
const INITIAL_REPEAT: u32 = 1;
const INITIAL_PROBABILITY: u32 = 0x400;
const PROBABILITIES_PAST_THE_STATE: Location = 0x18;
const STATE_WORDS: u32 = 6;

struct ThreeSectionCode {
    stub: Location,
    count_at: Location,
    count_jump_past: Location,
    head_added: Location,
}

pub fn walked_and_decoded(
    image: &mut UpackImage<'_, '_>,
    form: Form,
    entry: &EntryCode,
) -> Option<Walked> {
    match form {
        Form::ThreeSections(version) => three_sections(image, version, entry),
        Form::TwoSections039 => two_sections_039(image, entry),
        Form::TwoSections11 => two_sections_11(image, entry),
    }
}

fn three_sections(
    image: &mut UpackImage<'_, '_>,
    version: ThreeSectionVersion,
    entry: &EntryCode,
) -> Option<Walked> {
    let pushes = version == ThreeSectionVersion::PushesItsTableWord;
    let vma = entry.vma;
    let block = widened(entry.table_address.wrapping_sub(vma));
    image.contained(block, 12)?;
    let entry_point = image.word(block)?.wrapping_sub(vma);
    let at = widened(entry.entry_point);
    let (code, loaded_table_to) = if pushes {
        (pushed_table_code(image, at)?, None)
    } else {
        let table_to = widened(image.word(block.wrapping_add(8))?.wrapping_sub(vma));
        (loaded_table_code(image, at)?, Some(table_to))
    };
    opcode_at(image, code.count_at, 2, LOADS_A_COUNT)?;
    let count_byte = image.byte(code.count_at.wrapping_add(1))?;
    let jump_at = code
        .count_at
        .wrapping_add(1)
        .wrapping_add(code.count_jump_past);
    image.contained(
        code.count_at.wrapping_add(1),
        cut_to_u64(code.count_jump_past.wrapping_add(5))?,
    )?;
    if image.byte(jump_at)? != NEAR_JUMP {
        return None;
    }
    let head = widened(cut_to_32_bits(
        widened(image.word(jump_at.wrapping_add(1))?)
            .wrapping_add(code.stub)
            .wrapping_add(code.head_added),
    ));
    let (jecxz_at, after_jecxz, shift_at): (Location, u32, Location) =
        if opcode_at(image, head.wrapping_add(42), 2, JUMPS_IF_NO_COUNT).is_some() {
            (head.wrapping_add(42), 8, 24)
        } else {
            opcode_at(image, head.wrapping_add(45), 2, JUMPS_IF_NO_COUNT)?;
            (head.wrapping_add(45), 7, 26)
        };
    let past_jecxz = jecxz_at.wrapping_add(1);
    let jumped_to = past_jecxz
        .wrapping_add(widened(u32::from(image.byte(past_jecxz)?)))
        .wrapping_add(1);
    image.contained(jumped_to, u64::from(after_jecxz.wrapping_add(5)))?;
    let near_at = jumped_to.wrapping_add(widened(after_jecxz));
    if image.byte(near_at)? != NEAR_JUMP {
        return None;
    }
    let marker_step = image
        .word(near_at.wrapping_add(1))?
        .wrapping_add(after_jecxz)
        .wrapping_add(32);
    let marker_at = jumped_to
        .wrapping_add(widened(marker_step))
        .wrapping_add(if pushes { 2 } else { 0 });
    let shift = context_shift(image, head.wrapping_add(shift_at))?;
    let count = u32::from(count_byte).wrapping_mul(COUNT_UNIT);
    let Table {
        from: table_from,
        to: table_to,
        words,
    } = table(image, &code, entry, loaded_table_to, count)?;
    let (past_the_table, probabilities) = table_copied(image, table_from, table_to, words)?;
    let mut calls = image.word(past_the_table.wrapping_add(4))?;
    let input = widened(image.word(probabilities.wrapping_sub(4))?).wrapping_sub(widened(vma));
    probabilities_set(image, probabilities, count)?;
    let tabled = |offset: Location| past_the_table.wrapping_add(offset);
    let (out, end) = if pushes {
        let end = widened_signed(image.signed_word(tabled(0x64))?).wrapping_sub(widened(vma));
        calls = image.word(tabled(0x40))?;
        (widened(vma).wrapping_sub(widened(entry.image_base)), end)
    } else {
        (
            widened_signed(image.signed_word(tabled(0xc))?).wrapping_sub(widened(vma)),
            widened_signed(image.signed_word(tabled(0x34))?).wrapping_sub(widened(vma)),
        )
    };
    if out > end {
        return None;
    }
    decoded(
        image,
        &DecoderStart {
            probabilities,
            out,
            end,
            shift,
            input,
        },
    )?;
    Some(Walked {
        out,
        end,
        calls,
        marker_at,
        entry_point,
    })
}

struct Table {
    from: Location,
    to: Location,
    words: u32,
}

fn table(
    image: &mut UpackImage<'_, '_>,
    code: &ThreeSectionCode,
    entry: &EntryCode,
    loaded_table_to: Option<Location>,
    count: u32,
) -> Option<Table> {
    let (table_from, table_to, words, from_needed): (Location, Location, u32, u64) =
        match loaded_table_to {
            None => {
                opcode_at(image, code.stub.wrapping_add(6), 10, LOADS_THE_SOURCE)?;
                if image.byte(code.stub.wrapping_add(11))? != LOADS_THE_DESTINATION {
                    return None;
                }
                let source = image.word(code.stub.wrapping_add(7))?;
                if source < entry.image_base || source > entry.vma {
                    return None;
                }
                let table_to = widened(
                    image
                        .word(code.stub.wrapping_add(12))?
                        .wrapping_sub(entry.vma),
                );
                (
                    widened(source.wrapping_sub(entry.image_base)),
                    table_to,
                    0x16,
                    0x68,
                )
            }
            Some(table_to) => {
                opcode_at(image, code.stub.wrapping_add(7), 5, LOADS_THE_SOURCE)?;
                let table_from = widened(
                    image
                        .word(code.stub.wrapping_add(8))?
                        .wrapping_sub(entry.vma),
                );
                (table_from, table_to, 0x27, 0x38)
            }
        };
    let table_bytes = u64::from(words).wrapping_mul(4);
    image.contained(
        table_to,
        table_bytes
            .wrapping_add(u64::from(STATE_WORDS).wrapping_mul(4))
            .wrapping_add(u64::from(count).wrapping_mul(4)),
    )?;
    image.contained(table_from, table_bytes.wrapping_add(from_needed))?;
    Some(Table {
        from: table_from,
        to: table_to,
        words,
    })
}

fn loaded_table_code(image: &mut UpackImage<'_, '_>, entry: Location) -> Option<ThreeSectionCode> {
    let jump_at = entry.wrapping_add(0xa);
    opcode_at(image, jump_at, 2, SHORT_JUMP)?;
    let stub = widened_signed(i32::from(jump_displacement(
        image.byte(jump_at.wrapping_add(1))?,
    )))
    .wrapping_add(entry)
    .wrapping_add(0xc);
    let stub_jump_at = stub.wrapping_add(0x1a);
    opcode_at(image, stub_jump_at, 2, SHORT_JUMP)?;
    let stub_jump = image.byte(stub_jump_at.wrapping_add(1))?;
    Some(ThreeSectionCode {
        stub,
        count_at: stub_jump_at
            .wrapping_add(1)
            .wrapping_add(widened(u32::from(stub_jump)))
            .wrapping_add(1)
            .wrapping_add(0xa),
        count_jump_past: 8,
        head_added: widened_signed(i32::from(jump_displacement(stub_jump))).wrapping_add(0x34),
    })
}

fn pushed_table_code(image: &mut UpackImage<'_, '_>, entry: Location) -> Option<ThreeSectionCode> {
    let jump_at = entry.wrapping_add(7);
    opcode_at(image, jump_at, 5, NEAR_JUMP)?;
    let stub = widened_signed(image.signed_word(jump_at.wrapping_add(1))?)
        .wrapping_add(entry)
        .wrapping_add(0xc);
    Some(ThreeSectionCode {
        stub,
        count_at: stub.wrapping_add(0x25),
        count_jump_past: 10,
        head_added: 0x35,
    })
}

fn two_sections_039(image: &mut UpackImage<'_, '_>, entry: &EntryCode) -> Option<Walked> {
    let base = widened(entry.image_base);
    let code = widened(entry.vma).wrapping_add(widened(entry.entry_point));
    image.contained(code, 0x21b)?;
    let entry_point = cut_to_32_bits(
        code.wrapping_add(0x21b)
            .wrapping_add(widened_signed(image.signed_word(code.wrapping_add(0x217))?)),
    );
    let count_byte = image.byte(code.wrapping_add(0x3a))?;
    let shift = shift_left_by(image.byte(code.wrapping_add(0x5f))?)?;
    let count = u32::from(count_byte).wrapping_mul(COUNT_UNIT);
    let back_at = code.wrapping_add(6);
    let back = image.word(back_at)?;
    image.put_word(back_at, 0)?;
    if back == 0 {
        return None;
    }
    let block = code
        .wrapping_add(4)
        .wrapping_sub(widened(back.wrapping_sub(2)));
    image.contained(block, 12)?;
    let step = cut_to_32_bits(
        block.wrapping_sub(widened_signed(image.signed_word(block)?).wrapping_sub(base)),
    );
    let words_to = widened_signed(image.signed_word(block.wrapping_add(4))?).wrapping_sub(base);
    let word_count = image.signed_word(block.wrapping_add(8))?;
    if word_count < 0 {
        return None;
    }
    let words_from = block.wrapping_add(12);
    if (widened(count).wrapping_add(widened_signed(word_count))).wrapping_mul(4) > widened(u32::MAX)
    {
        return None;
    }
    image.contained(words_from, positive_length(word_count.wrapping_mul(4))?)?;
    image.contained(
        words_to,
        positive_length(word_count.wrapping_add(count.cast_signed()).wrapping_mul(4))?,
    )?;
    let (_, mut filled_to) =
        table_copied(image, words_from, words_to, u32::try_from(word_count).ok()?)?;
    image.contained(words_to, 8)?;
    let loops = image.word(words_to)?;
    let out_word_at = words_to.wrapping_add(4);
    let rounds = if loops == 0 { 1 << 32 } else { widened(loops) };
    let fill_at = Location::from(wrapped_to_the_address_space(
        out_word_at.wrapping_add(rounds.wrapping_mul(widened(step).wrapping_add(4))),
    ));
    let fill = image.word(fill_at)?;
    for _ in 0..count {
        image.put_word(filled_to, fill)?;
        filled_to = filled_to.wrapping_add(4);
        image.charge(4)?;
    }
    let moved_at = fill_at.wrapping_add(0x14);
    let moved = image.word(moved_at)?;
    image.put_word(moved_at, moved.wrapping_add(step))?;
    let probabilities = fill_at.wrapping_add(0x18);
    let out = widened(image.word(out_word_at)?).wrapping_sub(base);
    let words = out_word_at.wrapping_add(4);
    image.contained(probabilities.wrapping_sub(4), 28)?;
    image.contained(words.wrapping_add(0x24), 4)?;
    image.contained(words.wrapping_add(0x40), 4)?;
    let input =
        widened_signed(image.signed_word(probabilities.wrapping_sub(4))?).wrapping_sub(base);
    let end = widened_signed(image.signed_word(words.wrapping_add(0x24))?).wrapping_sub(base);
    let range = image.word(probabilities)?;
    let low = image.word(probabilities.wrapping_add(4))?;
    image.put_word(probabilities, low)?;
    image.put_word(probabilities.wrapping_add(4), range)?;
    two_sections_decoded(
        image,
        DecoderStart {
            probabilities,
            out,
            end,
            shift,
            input,
        },
        words.wrapping_add(0x40),
        code.wrapping_add(0x1c1),
        entry_point,
    )
}

fn two_sections_11(image: &mut UpackImage<'_, '_>, entry: &EntryCode) -> Option<Walked> {
    let base = widened(entry.image_base);
    let code = widened(entry.vma).wrapping_add(widened(entry.entry_point));
    image.contained(code, 0x1a8)?;
    let entry_point = cut_to_32_bits(
        code.wrapping_add(0x1a8)
            .wrapping_add(widened_signed(image.signed_word(code.wrapping_add(0x1a4))?)),
    );
    let count_byte = image.byte(code.wrapping_add(0x1b))?;
    let shift = shift_left_by(image.byte(code.wrapping_add(0x41))?)?;
    let count = u32::from(count_byte).wrapping_mul(COUNT_UNIT);
    let probabilities = widened_signed(image.signed_word(0x148)?)
        .wrapping_sub(base)
        .wrapping_add(4);
    let input = widened(image.word(0x14c)?).wrapping_sub(base);
    image.contained(
        probabilities,
        u64::from(STATE_WORDS.wrapping_add(count)).wrapping_mul(4),
    )?;
    probabilities_set(image, probabilities, count)?;
    let out = widened_signed(image.signed_word(0x150)?).wrapping_sub(base);
    let end = widened_signed(image.signed_word(0x130)?).wrapping_sub(base);
    two_sections_decoded(
        image,
        DecoderStart {
            probabilities,
            out,
            end,
            shift,
            input,
        },
        code.wrapping_add(0x174),
        code.wrapping_add(0x184),
        entry_point,
    )
}

fn two_sections_decoded(
    image: &mut UpackImage<'_, '_>,
    start: DecoderStart,
    calls_at: Location,
    marker_at: Location,
    entry_point: u32,
) -> Option<Walked> {
    if before_in_memory(start.end, start.out) {
        return None;
    }
    decoded(image, &start)?;
    Some(Walked {
        out: start.out,
        end: start.end,
        calls: image.word(calls_at)?,
        marker_at,
        entry_point,
    })
}

fn opcode_at(
    image: &mut UpackImage<'_, '_>,
    at: Location,
    contained: u64,
    opcode: u8,
) -> Option<()> {
    image.contained(at, contained)?;
    (image.byte(at)? == opcode).then_some(())
}

fn context_shift(image: &mut UpackImage<'_, '_>, at: Location) -> Option<u32> {
    image.contained(at, 3)?;
    if [image.byte(at)?, image.byte(at.wrapping_add(1))?] != SHIFT_RIGHT {
        return None;
    }
    let shift = u32::from(image.byte(at.wrapping_add(2))?);
    (FEWEST_CONTEXT_SHIFT..=MOST_CONTEXT_SHIFT)
        .contains(&shift)
        .then_some(shift)
}

fn shift_left_by(literal_context_bits: u8) -> Option<u32> {
    let shift = MOST_CONTEXT_SHIFT.wrapping_sub(u32::from(literal_context_bits));
    (FEWEST_CONTEXT_SHIFT..=MOST_CONTEXT_SHIFT)
        .contains(&shift)
        .then_some(shift)
}

const fn jump_displacement(byte: u8) -> i8 {
    byte.cast_signed()
}

fn positive_length(length: i32) -> Option<u64> {
    u64::try_from(length).ok().filter(|length| *length > 0)
}

fn cut_to_u64(value: Location) -> Option<u64> {
    u64::try_from(value).ok()
}

fn table_copied(
    image: &mut UpackImage<'_, '_>,
    from: Location,
    to: Location,
    words: u32,
) -> Option<(Location, Location)> {
    let (mut from, mut to) = (from, to);
    for _ in 0..words {
        let word = image.word(from)?;
        image.put_word(to, word)?;
        image.charge(4)?;
        from = from.wrapping_add(4);
        to = to.wrapping_add(4);
    }
    Some((from, to))
}

fn probabilities_set(
    image: &mut UpackImage<'_, '_>,
    probabilities: Location,
    count: u32,
) -> Option<()> {
    image.put_word(probabilities, INITIAL_RANGE)?;
    image.put_word(probabilities.wrapping_add(4), 0)?;
    for word in 2..STATE_WORDS {
        image.put_word(
            probabilities.wrapping_add(widened(word.wrapping_mul(4))),
            INITIAL_REPEAT,
        )?;
    }
    let mut at = probabilities.wrapping_add(PROBABILITIES_PAST_THE_STATE);
    for _ in 0..count {
        image.put_word(at, INITIAL_PROBABILITY)?;
        image.charge(4)?;
        at = at.wrapping_add(4);
    }
    Some(())
}
