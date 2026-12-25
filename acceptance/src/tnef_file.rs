use flate2::Crc;

pub const MESSAGE: u8 = 1;
pub const ATTACHMENT: u8 = 2;
pub const SIGNATURE: [u8; 4] = [0x78, 0x9f, 0x3e, 0x22];
pub const HEADER_BYTES: usize = 6;
pub const ATTRIBUTE_HEADER_BYTES: usize = 9;
pub const CHECKSUM_BYTES: usize = 2;

pub const TITLE: u16 = 0x8010;
pub const DATA: u16 = 0x800f;
pub const BODY: u16 = 0x800c;
pub const RENDERING: u16 = 0x9002;
pub const MESSAGE_PROPERTIES: u16 = 0x9003;
pub const RECIPIENTS: u16 = 0x9004;
pub const ATTACHMENT_PROPERTIES: u16 = 0x9005;
pub const VERSION: u16 = 0x9006;

pub const TEXT_VALUE: u16 = 0x001e;
pub const WIDE_TEXT_VALUE: u16 = 0x001f;
pub const NUMBER_VALUE: u16 = 0x0003;
pub const BINARY_VALUE: u16 = 0x0102;
pub const OBJECT_VALUE: u16 = 0x000d;
pub const MANY_VALUES: u16 = 0x1000;
pub const COMPRESSED_RICH_TEXT: u16 = 0x1009;
pub const EMBEDDED_MESSAGE: [u8; 16] = [
    0x07, 0x03, 0x02, 0, 0, 0, 0, 0, 0xc0, 0, 0, 0, 0, 0, 0, 0x46,
];

const STRING: u16 = 1;
const TEXT: u16 = 2;
const BYTES: u16 = 6;
const DOUBLE_WORD: u16 = 8;
const HISTORY: &[u8; 207] = b"{\\rtf1\\ansi\\mac\\deff0\\deftab720{\\fonttbl;}\
{\\f0\\fnil \\froman \\fswiss \\fmodern \\fscript \\fdecor MS Sans SerifSymbolArialTimes New Roman\
Courier{\\colortbl\\red0\\green0\\blue0\r\n\\par \\pard\\plain\\f0\\fs20\\b\\i\\u\\tab\\tx";
const PLACES_IN_THE_HISTORY: usize = 4096;
const LONGEST_COPY: usize = 17;
const SHORTEST_COPY: usize = 2;
const PACKED: &[u8] = b"LZFu";
const STORED: &[u8] = b"MELA";

#[must_use]
pub fn tnef_file(attributes: &[Vec<u8>]) -> Vec<u8> {
    [&SIGNATURE, [1, 0].as_slice(), &attributes.concat()].concat()
}

#[must_use]
pub fn attribute(level: u8, tag: u16, kind: u16, value: &[u8]) -> Vec<u8> {
    let sum = value
        .iter()
        .fold(0u16, |sum, byte| sum.wrapping_add(u16::from(*byte)));
    [
        &[level],
        tag.to_le_bytes().as_slice(),
        &kind.to_le_bytes(),
        &length_of(value),
        value,
        &sum.to_le_bytes(),
    ]
    .concat()
}

fn length_of(value: &[u8]) -> [u8; 4] {
    u32::try_from(value.len()).unwrap_or(u32::MAX).to_le_bytes()
}

#[must_use]
pub fn version() -> Vec<u8> {
    attribute(MESSAGE, VERSION, DOUBLE_WORD, &0x0001_0000u32.to_le_bytes())
}

#[must_use]
pub fn message_text(tag: u16, text: &[u8]) -> Vec<u8> {
    attribute(MESSAGE, tag, TEXT, text)
}

#[must_use]
pub fn message_properties(list: &[u8]) -> Vec<u8> {
    attribute(MESSAGE, MESSAGE_PROPERTIES, BYTES, list)
}

#[must_use]
pub fn recipients(rows: &[Vec<u8>]) -> Vec<u8> {
    let count = u32::try_from(rows.len()).unwrap_or(u32::MAX);
    let value = [count.to_le_bytes().as_slice(), &rows.concat()].concat();
    attribute(MESSAGE, RECIPIENTS, BYTES, &value)
}

#[must_use]
pub fn attachment_properties(list: &[u8]) -> Vec<u8> {
    attribute(ATTACHMENT, ATTACHMENT_PROPERTIES, BYTES, list)
}

#[must_use]
pub fn rendering() -> Vec<u8> {
    attribute(
        ATTACHMENT,
        RENDERING,
        BYTES,
        &[1, 0, 0xff, 0xff, 0xff, 0xff, 32, 0, 32, 0, 0, 0, 0, 0],
    )
}

#[must_use]
pub fn title(name: &[u8]) -> Vec<u8> {
    attribute(ATTACHMENT, TITLE, STRING, &[name, &[0]].concat())
}

#[must_use]
pub fn data(contents: &[u8]) -> Vec<u8> {
    attribute(ATTACHMENT, DATA, BYTES, contents)
}

#[must_use]
pub fn property_list(properties: &[Vec<u8>]) -> Vec<u8> {
    let count = u32::try_from(properties.len()).unwrap_or(u32::MAX);
    [count.to_le_bytes().as_slice(), &properties.concat()].concat()
}

#[must_use]
pub fn number_property(number: u16, value: u32) -> Vec<u8> {
    [
        NUMBER_VALUE.to_le_bytes().as_slice(),
        &number.to_le_bytes(),
        &value.to_le_bytes(),
    ]
    .concat()
}

#[must_use]
pub fn property(kind: u16, number: u16, values: &[&[u8]]) -> Vec<u8> {
    let count = u32::try_from(values.len()).unwrap_or(u32::MAX);
    let mut property = [
        kind.to_le_bytes().as_slice(),
        &number.to_le_bytes(),
        &count.to_le_bytes(),
    ]
    .concat();
    for value in values {
        property.extend(length_of(value));
        property.extend(padded(value));
    }
    property
}

#[must_use]
pub fn property_named(kind: u16, name: &[u8], value: &[u8]) -> Vec<u8> {
    [
        kind.to_le_bytes().as_slice(),
        &0x8000u16.to_le_bytes(),
        &[0x29; 16],
        &1u32.to_le_bytes(),
        &length_of(name),
        &padded(name),
        &1u32.to_le_bytes(),
        &length_of(value),
        &padded(value),
    ]
    .concat()
}

fn padded(value: &[u8]) -> Vec<u8> {
    let mut padded = value.to_vec();
    padded.resize(value.len().next_multiple_of(4), 0);
    padded
}

#[must_use]
pub fn rich_text_property(value: &[u8]) -> Vec<u8> {
    property(BINARY_VALUE, COMPRESSED_RICH_TEXT, &[value])
}

#[must_use]
pub fn stored_rich_text(text: &[u8]) -> Vec<u8> {
    rich_text_value(STORED, text, text.len(), 0)
}

#[must_use]
pub fn packed_rich_text(text: &[u8]) -> Vec<u8> {
    let packed = packed_text(text);
    let sum = checksum_of(&packed);
    rich_text_value(PACKED, &packed, text.len(), sum)
}

#[must_use]
pub fn rich_text_value(way: &[u8], packed: &[u8], unpacked_length: usize, sum: u32) -> Vec<u8> {
    let stated = u32::try_from(packed.len())
        .unwrap_or(u32::MAX)
        .saturating_add(12);
    [
        stated.to_le_bytes().as_slice(),
        &u32::try_from(unpacked_length)
            .unwrap_or(u32::MAX)
            .to_le_bytes(),
        way,
        &sum.to_le_bytes(),
        packed,
    ]
    .concat()
}

#[must_use]
pub fn checksum_of(packed: &[u8]) -> u32 {
    let mut sum = Crc::new();
    sum.update(&[0xff; 4]);
    sum.update(packed);
    !sum.sum()
}

fn packed_text(text: &[u8]) -> Vec<u8> {
    let history = [HISTORY.as_slice(), text].concat();
    let mut tokens: Vec<(bool, Vec<u8>)> = Vec::new();
    let mut at = HISTORY.len();
    while at < history.len() {
        let (from, length) = longest_copy(&history, at);
        if length >= SHORTEST_COPY {
            tokens.push((true, reference_to(from, length)));
            at = at.saturating_add(length);
        } else {
            tokens.push((false, history.iter().skip(at).take(1).copied().collect()));
            at = at.saturating_add(1);
        }
    }
    tokens.push((true, reference_to(at, SHORTEST_COPY)));
    let mut packed = Vec::new();
    for group in tokens.chunks(8) {
        packed.push((0u32..).zip(group).fold(0u8, |flags, (bit, (copies, _))| {
            flags | u8::from(*copies).checked_shl(bit).unwrap_or(0)
        }));
        for (_, bytes) in group {
            packed.extend(bytes);
        }
    }
    packed
}

fn reference_to(from: usize, length: usize) -> Vec<u8> {
    let place = u16::try_from(from.checked_rem(PLACES_IN_THE_HISTORY).unwrap_or(0)).unwrap_or(0);
    let length = u16::try_from(length.saturating_sub(SHORTEST_COPY)).unwrap_or(0);
    (place << 4 | length).to_be_bytes().to_vec()
}

fn longest_copy(history: &[u8], at: usize) -> (usize, usize) {
    let wanted = history.get(at..).unwrap_or_default();
    let mut longest = (0, 0);
    for from in at.saturating_sub(300)..at {
        let length = history
            .get(from..at)
            .unwrap_or_default()
            .iter()
            .zip(wanted)
            .take(LONGEST_COPY)
            .take_while(|(one, other)| one == other)
            .count();
        if length > longest.1 {
            longest = (from, length);
        }
    }
    longest
}
