pub const CHUNK_BYTES: usize = 4096;
const CONTAINER_SIGNATURE: u8 = 0x01;
const CHUNK_SIGNATURE_AND_FLAG: u16 = 0b1011 << 12;
const RAW_CHUNK: u16 = 0b0011 << 12 | 0x0fff;
const SHORTEST_COPY: usize = 3;
const TOKENS_PER_FLAG_BYTE: usize = 8;
pub const WINDOWS_1252: u16 = 1252;
pub const US_ASCII: u16 = 20127;
const MINIMAL_PERFORMANCE_CACHE: [u8; 7] = [0xcc, 0x61, 0xff, 0xff, 0x00, 0x00, 0x00];

#[must_use]
pub const fn minimal_vba_project_stream() -> [u8; 7] {
    MINIMAL_PERFORMANCE_CACHE
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CacheNumbers {
    LittleEndian,
    BigEndian,
}

impl CacheNumbers {
    fn number(self, number: usize) -> [u8; 2] {
        let number = u16::try_from(number).unwrap_or(u16::MAX);
        match self {
            Self::LittleEndian => number.to_le_bytes(),
            Self::BigEndian => number.to_be_bytes(),
        }
    }

    fn text(self, text: &str) -> Vec<u8> {
        match self {
            Self::LittleEndian => text.encode_utf16().flat_map(u16::to_le_bytes).collect(),
            Self::BigEndian => text.as_bytes().to_vec(),
        }
    }

    fn counted(self, text: &str) -> Vec<u8> {
        let written = self.text(text);
        [self.number(written.len()).as_slice(), &written].concat()
    }
}

#[must_use]
pub fn vba_project_stream_caching(numbers: CacheNumbers, modules: &[(&str, u32)]) -> Vec<u8> {
    let mut stream = vec![0xcc, 0x61];
    stream.extend_from_slice(&[0; 32]);
    stream.extend(numbers.counted("*\\G{000204EF-0000-0000-C000-000000000046}#4.0#9#VBE6.DLL#VBA"));
    stream.extend_from_slice(&[0; 34]);
    stream.extend_from_slice(&[0xff; 6]);
    stream.extend_from_slice(&[0; 100]);
    stream.extend(numbers.number(modules.len()));
    for (name, offset) in modules {
        stream.extend(numbers.counted(name));
        stream.extend_from_slice(&[0; 21]);
        stream.extend(match numbers {
            CacheNumbers::LittleEndian => offset.to_le_bytes(),
            CacheNumbers::BigEndian => offset.to_be_bytes(),
        });
        stream.extend_from_slice(&[0; 2]);
    }
    stream
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LastToken {
    Copy,
    Literal,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ChunkForm {
    Shortest,
    EndingOnTokenOfItsGroup { token: usize, last: LastToken },
    WithAFlagByteForNoToken,
    WithEveryUnusedFlagSet,
    Raw,
}

#[must_use]
pub fn compressed(source: &[u8]) -> Vec<u8> {
    compressed_as(source, &[ChunkForm::Shortest])
}

#[must_use]
pub fn compressed_as(source: &[u8], forms: &[ChunkForm]) -> Vec<u8> {
    let mut container = vec![CONTAINER_SIGNATURE];
    for (chunk, form) in source.chunks(CHUNK_BYTES).zip(forms.iter().cycle()) {
        container.extend(chunk_as(chunk, *form));
    }
    container
}

#[must_use]
pub fn compressed_of_repeated_chunks(chunk: &[u8], chunks: usize, tail: &[u8]) -> Vec<u8> {
    let whole = compressed(chunk);
    let chunk_body = whole.get(1..).unwrap_or_default();
    let mut container = vec![CONTAINER_SIGNATURE];
    for _ in 0..chunks {
        container.extend_from_slice(chunk_body);
    }
    container.extend_from_slice(compressed(tail).get(1..).unwrap_or_default());
    container
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Token {
    Literal(u8),
    Copy { distance: usize, length: usize },
}

fn chunk_as(chunk: &[u8], form: ChunkForm) -> Vec<u8> {
    let tokens = shortest_tokens(chunk);
    let body = match form {
        ChunkForm::Shortest => written(&tokens),
        ChunkForm::EndingOnTokenOfItsGroup { token, last } => {
            written(&ending_on(token, last, &tokens, chunk))
        }
        ChunkForm::WithAFlagByteForNoToken => {
            let mut body = written(&tokens);
            if tokens.len().is_multiple_of(TOKENS_PER_FLAG_BYTE) {
                body.push(0);
            }
            body
        }
        ChunkForm::WithEveryUnusedFlagSet => with_every_unused_flag_set(&tokens),
        ChunkForm::Raw => Vec::new(),
    };
    if chunk.len() == CHUNK_BYTES && (form == ChunkForm::Raw || body.len() > CHUNK_BYTES) {
        return [&RAW_CHUNK.to_le_bytes(), chunk].concat();
    }
    let body = if form == ChunkForm::Raw {
        written(&tokens)
    } else {
        body
    };
    let size = u16::try_from(body.len().saturating_add(2).saturating_sub(3)).unwrap_or(0);
    [
        &(CHUNK_SIGNATURE_AND_FLAG | size).to_le_bytes(),
        body.as_slice(),
    ]
    .concat()
}

fn shortest_tokens(chunk: &[u8]) -> Vec<Token> {
    let mut tokens = Vec::new();
    let mut position = 0usize;
    while let Some(literal) = chunk.get(position) {
        let offset_bits = offset_bits(position);
        let longest = usize::from(u16::MAX >> offset_bits).saturating_add(SHORTEST_COPY);
        let farthest = 1usize << offset_bits;
        let (distance, length) = longest_match(chunk, position, farthest, longest);
        if length >= SHORTEST_COPY {
            tokens.push(Token::Copy { distance, length });
            position = position.saturating_add(length);
        } else {
            tokens.push(Token::Literal(*literal));
            position = position.saturating_add(1);
        }
    }
    tokens
}

fn ending_on(token: usize, last: LastToken, shortest: &[Token], chunk: &[u8]) -> Vec<Token> {
    let mut tokens = shortest.to_vec();
    if last == LastToken::Literal {
        shorten_the_copy_at(tokens.len().saturating_sub(1), &mut tokens, chunk);
    }
    let mut at = 0usize;
    while tokens.len() % TOKENS_PER_FLAG_BYTE != token % TOKENS_PER_FLAG_BYTE
        && at.saturating_add(1) < tokens.len()
    {
        if !shorten_the_copy_at(at, &mut tokens, chunk) {
            at = at.saturating_add(1);
        }
    }
    tokens
}

fn shorten_the_copy_at(at: usize, tokens: &mut Vec<Token>, chunk: &[u8]) -> bool {
    let ends_at: usize = tokens
        .iter()
        .take(at.saturating_add(1))
        .map(length_of)
        .sum();
    let Some(Token::Copy { length, .. }) = tokens.get_mut(at) else {
        return false;
    };
    if *length == SHORTEST_COPY {
        return false;
    }
    *length = length.saturating_sub(1);
    let literal = chunk.get(ends_at.saturating_sub(1)).copied().unwrap_or(0);
    tokens.insert(at.saturating_add(1), Token::Literal(literal));
    true
}

const fn length_of(token: &Token) -> usize {
    match token {
        Token::Literal(_) => 1,
        Token::Copy { length, .. } => *length,
    }
}

fn with_every_unused_flag_set(tokens: &[Token]) -> Vec<u8> {
    let mut body = written(tokens);
    let in_the_last_group = tokens.len() % TOKENS_PER_FLAG_BYTE;
    if in_the_last_group == 0 {
        return body;
    }
    let last_group = tokens.len().saturating_sub(in_the_last_group);
    let its_flags = written(tokens.get(..last_group).unwrap_or_default()).len();
    if let Some(flags) = body.get_mut(its_flags) {
        *flags |= u8::MAX << in_the_last_group;
    }
    body
}

fn written(tokens: &[Token]) -> Vec<u8> {
    let mut body = Vec::new();
    let mut position = 0usize;
    for group in tokens.chunks(TOKENS_PER_FLAG_BYTE) {
        let flags = group.iter().zip(0..).fold(0u8, |flags, (token, bit)| {
            flags | u8::from(matches!(token, Token::Copy { .. })) << bit
        });
        body.push(flags);
        for token in group {
            match token {
                Token::Literal(byte) => body.push(*byte),
                Token::Copy { distance, length } => {
                    let length_bits = 16u32.saturating_sub(offset_bits(position));
                    let encoded = (u16::try_from(distance.saturating_sub(1)).unwrap_or(0)
                        << length_bits)
                        | u16::try_from(length.saturating_sub(SHORTEST_COPY)).unwrap_or(0);
                    body.extend_from_slice(&encoded.to_le_bytes());
                }
            }
            position = position.saturating_add(length_of(token));
        }
    }
    body
}

fn offset_bits(position: usize) -> u32 {
    let mut bits: u32 = 4;
    while (1usize << bits) < position {
        bits = bits.saturating_add(1);
    }
    bits
}

fn longest_match(chunk: &[u8], position: usize, farthest: usize, longest: usize) -> (usize, usize) {
    let mut best = (0, 0);
    for distance in 1..=farthest.min(position) {
        let start = position.saturating_sub(distance);
        let mut length = 0;
        while length < longest
            && position.saturating_add(length) < chunk.len()
            && chunk.get(start.saturating_add(length)) == chunk.get(position.saturating_add(length))
        {
            length = length.saturating_add(1);
        }
        if length > best.1 {
            best = (distance, length);
        }
        if best.1 == longest {
            break;
        }
    }
    best
}

#[derive(Debug, Clone)]
pub struct Module {
    pub name: String,
    pub source: Vec<u8>,
}

#[must_use]
pub fn dir_stream(project_name: &str, modules: &[Module]) -> Vec<u8> {
    dir_stream_in_codepage(project_name, WINDOWS_1252, modules)
}

#[must_use]
pub fn dir_stream_in_codepage(project_name: &str, codepage: u16, modules: &[Module]) -> Vec<u8> {
    let named: Vec<(NameInACodepage, u32)> = modules
        .iter()
        .map(|module| (NameInACodepage::ascii(&module.name), 0))
        .collect();
    dir_records(project_name, codepage, &named)
}

#[derive(Debug, Clone)]
pub struct NameInACodepage {
    pub written: Vec<u8>,
    pub unicode: String,
}

impl NameInACodepage {
    fn ascii(name: &str) -> Self {
        Self {
            written: name.as_bytes().to_vec(),
            unicode: name.to_owned(),
        }
    }
}

#[must_use]
pub fn dir_stream_naming_a_module_in(codepage: u16, name: NameInACodepage) -> Vec<u8> {
    dir_records("VBAProject", codepage, &[(name, 0)])
}

#[must_use]
pub fn dir_stream_naming_one_stream_at(stream_name: &str, offsets: &[u32]) -> Vec<u8> {
    let named: Vec<(&str, u32)> = offsets
        .iter()
        .map(|offset| (stream_name, *offset))
        .collect();
    dir_stream_naming_streams_at(&named)
}

#[must_use]
pub fn dir_stream_naming_streams_at(streams_at: &[(&str, u32)]) -> Vec<u8> {
    dir_stream_naming_streams_in(WINDOWS_1252, streams_at)
}

#[must_use]
pub fn dir_stream_naming_streams_in(codepage: u16, streams_at: &[(&str, u32)]) -> Vec<u8> {
    let named: Vec<(NameInACodepage, u32)> = streams_at
        .iter()
        .map(|(name, offset)| (NameInACodepage::ascii(name), *offset))
        .collect();
    dir_records("VBAProject", codepage, &named)
}

fn dir_records(project_name: &str, codepage: u16, modules: &[(NameInACodepage, u32)]) -> Vec<u8> {
    let mut records = Vec::new();
    record(&mut records, 0x0001, &1u32.to_le_bytes());
    record(&mut records, 0x0002, &0x409u32.to_le_bytes());
    record(&mut records, 0x0014, &0x409u32.to_le_bytes());
    record(&mut records, 0x0003, &codepage.to_le_bytes());
    record(&mut records, 0x0004, project_name.as_bytes());
    record(&mut records, 0x0005, b"");
    record(&mut records, 0x0040, b"");
    record(&mut records, 0x0006, b"");
    record(&mut records, 0x003d, b"");
    record(&mut records, 0x0007, &0u32.to_le_bytes());
    record(&mut records, 0x0008, &0u32.to_le_bytes());
    record(&mut records, 0x0009, &0x5c1a_3d2bu32.to_le_bytes());
    records.extend_from_slice(&0x0012u16.to_le_bytes());
    record(
        &mut records,
        0x000f,
        &u16::try_from(modules.len()).unwrap_or(0).to_le_bytes(),
    );
    record(&mut records, 0x0013, &0xffffu16.to_le_bytes());
    for (name, offset) in modules {
        let unicode: Vec<u8> = name
            .unicode
            .encode_utf16()
            .flat_map(u16::to_le_bytes)
            .collect();
        record(&mut records, 0x0019, &name.written);
        record(&mut records, 0x0047, &unicode);
        record(&mut records, 0x001a, &name.written);
        record(&mut records, 0x0032, &unicode);
        record(&mut records, 0x001c, b"");
        record(&mut records, 0x0048, b"");
        record(&mut records, 0x0031, &offset.to_le_bytes());
        record(&mut records, 0x001e, &0u32.to_le_bytes());
        record(&mut records, 0x002c, &0xffffu16.to_le_bytes());
        record(&mut records, 0x0021, b"");
        record(&mut records, 0x002b, b"");
    }
    record(&mut records, 0x0010, b"");
    records
}

fn record(into: &mut Vec<u8>, id: u16, data: &[u8]) {
    into.extend_from_slice(&id.to_le_bytes());
    into.extend_from_slice(&u32::try_from(data.len()).unwrap_or(0).to_le_bytes());
    into.extend_from_slice(data);
}
