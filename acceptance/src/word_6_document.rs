const COMMANDS_PLACE_AT: usize = 0x118;
const COMMANDS_AT: usize = 0x400;
const MACRO_ENTRY_BYTES: usize = 24;
const NO_MACROS: [u8; 2] = [0xff, 0x40];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WordVersion {
    Six,
    NinetySeven,
}

#[derive(Debug, Clone)]
pub struct WordBasicMacro {
    pub text: Vec<u8>,
    pub key: u8,
}

#[must_use]
pub fn word_document_stream(version: WordVersion, commands: &[u8], after_them: &[u8]) -> Vec<u8> {
    let (identifier, format_version) = match version {
        WordVersion::Six => (0xa5dc_u16, 0x65_u16),
        WordVersion::NinetySeven => (0xa5ec, 0xc1),
    };
    let mut stream = [identifier.to_le_bytes(), format_version.to_le_bytes()].concat();
    stream.resize(COMMANDS_PLACE_AT, 0);
    stream.extend_from_slice(&number(COMMANDS_AT));
    stream.extend_from_slice(&number(commands.len()));
    stream.resize(COMMANDS_AT, 0);
    stream.extend_from_slice(commands);
    stream.extend_from_slice(after_them);
    stream
}

#[must_use]
pub fn word_document_without_macros(version: WordVersion) -> Vec<u8> {
    word_document_stream(version, &NO_MACROS, &[0; 512])
}

#[must_use]
pub fn word_document_with_macros(
    version: WordVersion,
    before_the_table: &[u8],
    macros: &[WordBasicMacro],
) -> Vec<u8> {
    let commands_bytes = before_the_table
        .len()
        .saturating_add(5)
        .saturating_add(macros.len().saturating_mul(MACRO_ENTRY_BYTES));
    let mut place = COMMANDS_AT.saturating_add(commands_bytes);
    let mut entries = Vec::new();
    let mut texts = Vec::new();
    for WordBasicMacro { text, key } in macros {
        entries.extend_from_slice(&macro_entry(*key, text.len(), place));
        texts.extend(text.iter().map(|byte| byte ^ key));
        place = place.saturating_add(text.len());
    }
    let commands = [
        &[0xff],
        before_the_table,
        &macro_table(macros.len(), &entries),
        &[0x40],
    ]
    .concat();
    word_document_stream(version, &commands, &texts)
}

#[must_use]
pub fn macro_table(count: usize, entries: &[u8]) -> Vec<u8> {
    let count = u16::try_from(count).unwrap_or(u16::MAX).to_le_bytes();
    [&[1], count.as_slice(), entries].concat()
}

#[must_use]
pub fn macro_entry(key: u8, length: usize, place: usize) -> [u8; MACRO_ENTRY_BYTES] {
    let mut entry = [0; MACRO_ENTRY_BYTES];
    entry[0] = 1;
    entry[1] = key;
    entry[12..16].copy_from_slice(&number(length));
    entry[20..24].copy_from_slice(&number(place));
    entry
}

fn number(number: usize) -> [u8; 4] {
    u32::try_from(number).unwrap_or(u32::MAX).to_le_bytes()
}
