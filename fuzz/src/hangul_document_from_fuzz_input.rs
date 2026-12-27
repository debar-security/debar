use crate::hangul_document::{document_information, header, raw_deflate};
use crate::ole2_document::{Node, ole2_document};

const ENTRIES: [&str; 8] = [
    "DocInfo",
    "Section0",
    "ViewText",
    "BIN0001.jpg",
    "BIN7777.xyz",
    "DefaultJScript",
    "VersionLog0",
    "PrvText",
];
const LENGTH_BYTES: usize = 2;
const COMPRESSED_HERE: u8 = 0x80;
const STARTS_AS_A_DISTRIBUTED_STREAM: u8 = 0x40;
const RECORD_HEADER: [u8; 4] = [0x1c, 0, 0, 0x10];
const LARGEST_INPUT: usize = 128 * 1024;

fn stream_from(input: &[u8]) -> Option<(Node, &[u8])> {
    let (chosen, rest) = input.split_first()?;
    let (length, rest) = rest.split_first_chunk::<LENGTH_BYTES>()?;
    let length = usize::from(u16::from_le_bytes(*length)).min(rest.len());
    let (contents, rest) = rest.split_at_checked(length)?;
    let mut stream = Vec::new();
    if chosen & STARTS_AS_A_DISTRIBUTED_STREAM != 0 {
        stream.extend_from_slice(&RECORD_HEADER);
    }
    if chosen & COMPRESSED_HERE == 0 {
        stream.extend_from_slice(contents);
    } else {
        stream.extend_from_slice(&raw_deflate(contents));
    }
    let name = ENTRIES.get(usize::from(chosen % 8))?;
    Some((Node::stream(name, &stream), rest))
}

#[must_use]
pub fn hangul_document_from(flags: u8, input: &[u8]) -> Vec<u8> {
    let mut streams = vec![
        Node::stream("FileHeader", &header(u32::from(flags))),
        Node::stream("DocInfo", &raw_deflate(&document_information(&[0x7777]))),
    ];
    let mut rest = input.get(..LARGEST_INPUT).unwrap_or(input);
    while let Some((stream, after)) = stream_from(rest) {
        streams.push(stream);
        rest = after;
    }
    ole2_document(&streams)
}
