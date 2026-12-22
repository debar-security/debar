const UNDECODABLE: &[u8] = b"<Failed to decode UTF16LE string>";

pub fn utf16_text(bytes: &[u8], line: &mut Vec<u8>) {
    if bytes.is_empty() || !bytes.len().is_multiple_of(2) {
        line.extend_from_slice(UNDECODABLE);
        return;
    }
    let units = bytes
        .as_chunks::<2>()
        .0
        .iter()
        .map(|pair| u16::from_le_bytes(*pair));
    match char::decode_utf16(units).collect::<Result<String, _>>() {
        Ok(text) => line.extend_from_slice(text.as_bytes()),
        Err(_) => line.extend_from_slice(UNDECODABLE),
    }
}
