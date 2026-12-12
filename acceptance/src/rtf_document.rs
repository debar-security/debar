use std::fmt::Write as _;

const OLE1_MAGIC: [u8; 8] = [0x01, 0x05, 0x00, 0x00, 0x02, 0x00, 0x00, 0x00];
const PACKAGE_TYPE: [u8; 2] = [0x02, 0x00];
const PACKAGE_UNREAD_FIELDS: [u8; 8] = [0x00, 0x00, 0x03, 0x00, 0x00, 0x00, 0x00, 0x00];

#[must_use]
pub fn ole1_header(class_name: &[u8], declared_native_size: u32) -> Vec<u8> {
    let class_length = u32::try_from(class_name.len()).unwrap_or(u32::MAX);
    [
        OLE1_MAGIC.as_slice(),
        &class_length.to_le_bytes(),
        class_name,
        &[0; 8],
        &declared_native_size.to_le_bytes(),
    ]
    .concat()
}

#[must_use]
pub fn ole1_object(class_name: &[u8], native: &[u8]) -> Vec<u8> {
    let size = u32::try_from(native.len()).unwrap_or(u32::MAX);
    [ole1_header(class_name, size), native.to_vec()].concat()
}

#[must_use]
pub fn package(label: &str, payload: &[u8]) -> Vec<u8> {
    package_declaring(
        label,
        payload,
        u32::try_from(payload.len()).unwrap_or(u32::MAX),
    )
}

#[must_use]
pub fn package_declaring(label: &str, payload: &[u8], declared_payload_size: u32) -> Vec<u8> {
    let source = format!("C:\\files\\{label}");
    let temporary = format!("C:\\temp\\{label}");
    [
        PACKAGE_TYPE.as_slice(),
        label.as_bytes(),
        &[0],
        source.as_bytes(),
        &[0],
        &PACKAGE_UNREAD_FIELDS,
        temporary.as_bytes(),
        &[0],
        &declared_payload_size.to_le_bytes(),
        payload,
    ]
    .concat()
}

#[must_use]
pub fn hex(bytes: &[u8]) -> String {
    bytes.iter().fold(String::new(), |mut text, byte| {
        let _ = write!(text, "{byte:02x}");
        text
    })
}

#[must_use]
pub fn embedding(object_data: &str) -> Vec<u8> {
    format!(
        "{{\\rtf1\\ansi{{\\fonttbl{{\\f0 Arial;}}}}\\pard text before\\par\n{{\\object\\objemb{{\\*\\objclass Package}}\\objw100\\objh100{{\\*\\objdata {object_data}}}}}\\par text after}}\n"
    )
    .into_bytes()
}
