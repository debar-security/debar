pub const MARK: &[u8] = b"\xb6\xb9\xac\xae\xfe\xff\xff\xff";
pub const HEADER_BYTES: usize = 16;

#[must_use]
pub fn cryptff_file(contents: &[u8]) -> Vec<u8> {
    let mut file = MARK.to_vec();
    file.resize(HEADER_BYTES, 0x20);
    file.extend(contents.iter().map(|byte| !byte));
    file
}
