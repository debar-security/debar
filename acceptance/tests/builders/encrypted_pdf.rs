use std::fmt::Write as _;
use std::io::Write as _;

use aes::{Aes128, Aes256};
use cbc::cipher::{BlockModeEncrypt, KeyIvInit};
use flate2::Compression;
use flate2::write::ZlibEncoder;
use md5::{Digest as _, Md5};
use rc4::{KeyInit as _, Rc4, StreamCipher as _};
use sha2::{Sha256, Sha384, Sha512};

const PADDING: [u8; 32] = [
    0x28, 0xbf, 0x4e, 0x5e, 0x4e, 0x75, 0x8a, 0x41, 0x64, 0x00, 0x4e, 0x56, 0xff, 0xfa, 0x01, 0x08,
    0x2e, 0x2e, 0x00, 0xb6, 0xd0, 0x68, 0x3e, 0x80, 0x2f, 0x0c, 0xa9, 0xfe, 0x64, 0x53, 0x69, 0x7a,
];
const DOCUMENT_ID: &[u8] = b"debar-test-id-16";
const BYTES_THE_END_IS_SEARCHED_IN: usize = 2048;
const UNKNOWN_YET: &[u8] = b"9999999999";
const PERMISSIONS: i32 = -4;
const OWNER_PASSWORD: &[u8] = b"owner";
const FILE_KEY_OF_REVISION_6: [u8; 32] = *b"a file key of revision 6, 32 byt";
const IV: [u8; 16] = *b"initial vector!!";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Handler {
    Rc4OfRevision2,
    Rc4OfRevision3,
    AesOfRevision4,
    AesOfRevision5,
    AesOfRevision6,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Stored {
    Enciphered,
    InTheClear,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Ending {
    StartOfTheCrossReferenceAndEndOfFile,
    CrossReferenceStream,
    NoEndOfFileMark,
    SavedForTheWeb(LastTrailer),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LastTrailer {
    WithoutAnEncryption,
    NamingTheEncryptionWithoutAnId,
    ReadFirstWithoutAnEncryption,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HandlerWritten<'w> {
    AsUsual,
    Changed(&'w str, &'w str),
    OpenedByAnEmptyOwnerPasswordToAnotherKey,
}

#[derive(Clone, Copy)]
pub enum Part<'p> {
    Plain(&'p [u8]),
    Script(&'p [u8]),
    LiteralScript(&'p [u8]),
    Stream { dictionary: &'p str, data: &'p [u8] },
}

pub fn encrypted_pdf(handler: Handler, user_password: &[u8], parts: &[Part<'_>]) -> Vec<u8> {
    pdf_with_a_security_handler(
        handler,
        user_password,
        parts,
        Stored::Enciphered,
        Ending::StartOfTheCrossReferenceAndEndOfFile,
    )
}

pub fn enciphered_for_a_crypt_filter(
    document: Handler,
    method: Handler,
    number: u32,
    plain: &[u8],
) -> Vec<u8> {
    let (file_key, _) = security_handler(document, b"", OWNER_PASSWORD, &FILE_KEY_OF_REVISION_6);
    enciphered(method, &file_key, number, plain)
}

pub fn pdf_with_a_security_handler(
    handler: Handler,
    user_password: &[u8],
    parts: &[Part<'_>],
    stored: Stored,
    ending: Ending,
) -> Vec<u8> {
    pdf_whose_security_handler_is_written(
        handler,
        HandlerWritten::AsUsual,
        user_password,
        parts,
        stored,
        ending,
    )
}

pub fn pdf_whose_security_handler_is_written(
    handler: Handler,
    written: HandlerWritten<'_>,
    user_password: &[u8],
    parts: &[Part<'_>],
    stored: Stored,
    ending: Ending,
) -> Vec<u8> {
    let (owner_password, key_of_the_owner) = match written {
        HandlerWritten::AsUsual | HandlerWritten::Changed(..) => {
            (OWNER_PASSWORD, FILE_KEY_OF_REVISION_6)
        }
        HandlerWritten::OpenedByAnEmptyOwnerPasswordToAnotherKey => (b"".as_slice(), [9; 32]),
    };
    let (file_key, usual) =
        security_handler(handler, user_password, owner_password, &key_of_the_owner);
    let dictionary = match written {
        HandlerWritten::Changed(from, to) => {
            assert!(usual.contains(from), "{from} in {usual}");
            usual.replacen(from, to, 1)
        }
        HandlerWritten::AsUsual | HandlerWritten::OpenedByAnEmptyOwnerPasswordToAnotherKey => usual,
    };
    let encrypt = parts.len() + 1;
    let named = format!(
        "/Root 1 0 R /Encrypt {encrypt} 0 R /ID [<{id}> <{id}>]",
        id = hex(DOCUMENT_ID),
    );
    let mut document = b"%PDF-1.7\n".to_vec();
    if let Ending::SavedForTheWeb(_) = ending {
        document.extend_from_slice(&start_saved_for_the_web(encrypt + 1, &named));
    }
    let mut offsets = Vec::new();
    for (number, part) in (1u32..).zip(parts) {
        offsets.push(document.len());
        document.extend_from_slice(format!("{number} 0 obj\n").as_bytes());
        let cipher = |plain: &[u8]| match stored {
            Stored::Enciphered => enciphered(handler, &file_key, number, plain),
            Stored::InTheClear => plain.to_vec(),
        };
        match part {
            Part::Plain(body) => document.extend_from_slice(body),
            Part::Script(script) => document.extend_from_slice(
                format!("<< /S /JavaScript /JS <{}> >>", hex(&cipher(script))).as_bytes(),
            ),
            Part::LiteralScript(script) => {
                document.extend_from_slice(b"<< /S /JavaScript /JS (");
                document.extend_from_slice(&escaped(&cipher(script)));
                document.extend_from_slice(b") >>");
            }
            Part::Stream { dictionary, data } => {
                let data = cipher(data);
                document.extend_from_slice(
                    format!("<< {dictionary} /Length {} >>\nstream\n", data.len()).as_bytes(),
                );
                document.extend_from_slice(&data);
                document.extend_from_slice(b"\nendstream");
            }
        }
        document.extend_from_slice(b"\nendobj\n");
    }
    offsets.push(document.len());
    document.extend_from_slice(format!("{encrypt} 0 obj\n{dictionary}\nendobj\n").as_bytes());
    if let Ending::SavedForTheWeb(_) = ending {
        document.extend_from_slice(format!("%{:BYTES_THE_END_IS_SEARCHED_IN$}\n", "").as_bytes());
    }
    let last_section = document.len();
    let table = cross_reference_table(1, &offsets);
    let size = encrypt + 1;
    let end = |trailer: &str, start: usize| {
        format!("{table}trailer\n<< /Size {size} {trailer} >>\nstartxref\n{start}\n%%EOF\n")
            .into_bytes()
    };
    let end = match ending {
        Ending::StartOfTheCrossReferenceAndEndOfFile => end(&named, last_section),
        Ending::NoEndOfFileMark => {
            let mut end = end(&named, last_section);
            end.truncate(end.len() - "%%EOF\n".len());
            end
        }
        Ending::CrossReferenceStream => {
            offsets.push(last_section);
            cross_reference_stream(&named, &offsets)
        }
        Ending::SavedForTheWeb(last_trailer) => {
            let first_section = position_of(&document, b"xref\n");
            let previous = position_of(&document, UNKNOWN_YET);
            document[previous..previous + UNKNOWN_YET.len()]
                .copy_from_slice(format!("{last_section:010}").as_bytes());
            match last_trailer {
                LastTrailer::WithoutAnEncryption => end("", first_section),
                LastTrailer::NamingTheEncryptionWithoutAnId => {
                    end(&format!("/Encrypt {encrypt} 0 R"), first_section)
                }
                LastTrailer::ReadFirstWithoutAnEncryption => end("/Root 1 0 R", last_section),
            }
        }
    };
    document.extend_from_slice(&end);
    document
}

fn position_of(document: &[u8], sought: &[u8]) -> usize {
    document
        .windows(sought.len())
        .position(|bytes| bytes == sought)
        .unwrap()
}

fn cross_reference_table(first: usize, offsets: &[usize]) -> String {
    let mut table = format!("xref\n{first} {}\n", offsets.len());
    for offset in offsets {
        writeln!(table, "{offset:010} 00000 n ").unwrap();
    }
    table
}

fn cross_reference_stream(named: &str, offsets: &[usize]) -> Vec<u8> {
    let own = offsets.len();
    let mut rows = Vec::new();
    let mut before = [0u8; 6];
    for offset in std::iter::once(None).chain(offsets.iter().copied().map(Some)) {
        let mut row = [0u8; 6];
        if let Some(offset) = offset {
            row[0] = 1;
            row[1..5].copy_from_slice(&u32::try_from(offset).unwrap().to_be_bytes());
        }
        rows.push(2);
        rows.extend(
            row.iter()
                .zip(before)
                .map(|(byte, above)| byte.wrapping_sub(above)),
        );
        before = row;
    }
    let mut encoder = ZlibEncoder::new(Vec::new(), Compression::best());
    encoder.write_all(&rows).unwrap();
    let data = encoder.finish().unwrap();
    let mut stream = format!(
        "{own} 0 obj\n<< /Type /XRef /Size {} /W [1 4 1] /Index [0 {}] {named} /Filter /FlateDecode /DecodeParms << /Predictor 12 /Columns 6 >> /Length {} >>\nstream\n",
        own + 1,
        own + 1,
        data.len()
    )
    .into_bytes();
    stream.extend_from_slice(&data);
    stream.extend_from_slice(
        format!(
            "\nendstream\nendobj\nstartxref\n{}\n%%EOF\n",
            offsets[own - 1]
        )
        .as_bytes(),
    );
    stream
}

fn start_saved_for_the_web(number: usize, named: &str) -> Vec<u8> {
    const BYTES_BEFORE_THE_START: usize = "%PDF-1.7\n".len();
    let table = cross_reference_table(number, &[BYTES_BEFORE_THE_START]);
    let previous = std::str::from_utf8(UNKNOWN_YET).unwrap();
    let start = |hint_table_at: usize| {
        format!(
            "{number} 0 obj\n<< /Linearized 1 /H [{hint_table_at:10} 40] >>\nendobj\n{table}trailer\n<< /Size {} {named} /Prev {previous} >>\nstartxref\n0\n%%EOF\n",
            number + 1
        )
    };
    start(BYTES_BEFORE_THE_START + start(0).len()).into_bytes()
}

fn security_handler(
    handler: Handler,
    user_password: &[u8],
    owner_password: &[u8],
    key_of_the_owner: &[u8],
) -> (Vec<u8>, String) {
    match handler {
        Handler::Rc4OfRevision2 => {
            let owner = owner_hash(2, 5, user_password);
            let key = rc4_era_key(2, 5, &owner, user_password);
            let user = rc4(&key, &PADDING);
            (
                key,
                format!(
                    "<< /Filter /Standard /V 1 /R 2 /O <{}> /U <{}> /P {PERMISSIONS} >>",
                    hex(&owner),
                    hex(&user)
                ),
            )
        }
        Handler::Rc4OfRevision3 | Handler::AesOfRevision4 => {
            let revision = if handler == Handler::Rc4OfRevision3 {
                3
            } else {
                4
            };
            let owner = owner_hash(revision, 16, user_password);
            let key = rc4_era_key(revision, 16, &owner, user_password);
            let mut user = user_check(&key);
            user.extend_from_slice(&[0x55; 16]);
            let crypt_filters = if revision == 4 {
                "/V 4 /CF << /StdCF << /AuthEvent /DocOpen /CFM /AESV2 /Length 16 >> >> /StmF /StdCF /StrF /StdCF"
            } else {
                "/V 2"
            };
            (
                key,
                format!(
                    "<< /Filter /Standard {crypt_filters} /Length 128 /O <{}> /P {PERMISSIONS} /R {revision} /U <{}> >>",
                    hex(&owner),
                    hex(&user)
                ),
            )
        }
        Handler::AesOfRevision5 => {
            let key = FILE_KEY_OF_REVISION_6.to_vec();
            let user_salts = b"uvsaltsUkeysalt!";
            let mut user = Sha256::digest([user_password, &user_salts[..8]].concat()).to_vec();
            user.extend_from_slice(user_salts);
            let user_key = aes_256_unpadded(
                &Sha256::digest([user_password, &user_salts[8..]].concat()),
                &key,
            );
            let owner_salts = b"ovsaltsOkeysalt!";
            let mut owner =
                Sha256::digest([owner_password, &owner_salts[..8], &user].concat()).to_vec();
            owner.extend_from_slice(owner_salts);
            let owner_key = aes_256_unpadded(
                &Sha256::digest([owner_password, &owner_salts[8..], &user].concat()),
                key_of_the_owner,
            );
            (
                key,
                format!(
                    "<< /CF << /StdCF << /AuthEvent /DocOpen /CFM /AESV3 /Length 32 >> >> /Filter /Standard /Length 256 /O <{}> /OE <{}> /P {PERMISSIONS} /Perms <{}> /R 5 /StmF /StdCF /StrF /StdCF /U <{}> /UE <{}> /V 5 >>",
                    hex(&owner),
                    hex(&owner_key),
                    hex(&[0x77; 16]),
                    hex(&user),
                    hex(&user_key)
                ),
            )
        }
        Handler::AesOfRevision6 => {
            let key = FILE_KEY_OF_REVISION_6.to_vec();
            let user_salts = b"uvsaltsUkeysalt!";
            let mut user = revision_6_hash(user_password, &user_salts[..8], &[]);
            user.extend_from_slice(user_salts);
            let user_key =
                aes_256_unpadded(&revision_6_hash(user_password, &user_salts[8..], &[]), &key);
            let owner_salts = b"ovsaltsOkeysalt!";
            let mut owner = revision_6_hash(owner_password, &owner_salts[..8], &user);
            owner.extend_from_slice(owner_salts);
            let owner_key = aes_256_unpadded(
                &revision_6_hash(owner_password, &owner_salts[8..], &user),
                key_of_the_owner,
            );
            (
                key,
                format!(
                    "<< /CF << /StdCF << /AuthEvent /DocOpen /CFM /AESV3 /Length 32 >> >> /Filter /Standard /Length 256 /O <{}> /OE <{}> /P {PERMISSIONS} /Perms <{}> /R 6 /StmF /StdCF /StrF /StdCF /U <{}> /UE <{}> /V 5 >>",
                    hex(&owner),
                    hex(&owner_key),
                    hex(&[0x77; 16]),
                    hex(&user),
                    hex(&user_key)
                ),
            )
        }
    }
}

fn padded(password: &[u8]) -> Vec<u8> {
    let mut padded = password.to_vec();
    padded.extend_from_slice(&PADDING);
    padded.truncate(32);
    padded
}

fn owner_hash(revision: u8, key_bytes: usize, user_password: &[u8]) -> Vec<u8> {
    let mut hash = Md5::digest(padded(OWNER_PASSWORD)).to_vec();
    if revision >= 3 {
        for _ in 0..50 {
            hash = Md5::digest(&hash[..key_bytes]).to_vec();
        }
    }
    let key = &hash[..key_bytes];
    let mut owner = rc4(key, &padded(user_password));
    if revision >= 3 {
        for rekeying in 1..=19u8 {
            let rekeyed: Vec<u8> = key.iter().map(|byte| byte ^ rekeying).collect();
            owner = rc4(&rekeyed, &owner);
        }
    }
    owner
}

fn rc4_era_key(revision: u8, key_bytes: usize, owner: &[u8], user_password: &[u8]) -> Vec<u8> {
    let mut digest = Md5::new();
    digest.update(padded(user_password));
    digest.update(owner);
    digest.update(PERMISSIONS.to_le_bytes());
    digest.update(DOCUMENT_ID);
    let mut hash = digest.finalize().to_vec();
    if revision >= 3 {
        for _ in 0..50 {
            hash = Md5::digest(&hash[..key_bytes]).to_vec();
        }
    }
    hash[..key_bytes].to_vec()
}

fn user_check(key: &[u8]) -> Vec<u8> {
    let mut digest = Md5::new();
    digest.update(PADDING);
    digest.update(DOCUMENT_ID);
    let mut check = rc4(key, &digest.finalize());
    for rekeying in 1..=19u8 {
        let rekeyed: Vec<u8> = key.iter().map(|byte| byte ^ rekeying).collect();
        check = rc4(&rekeyed, &check);
    }
    check
}

fn rc4(key: &[u8], input: &[u8]) -> Vec<u8> {
    let mut output = input.to_vec();
    Rc4::new_from_slice(key)
        .unwrap()
        .apply_keystream(&mut output);
    output
}

fn revision_6_hash(password: &[u8], salt: &[u8], user: &[u8]) -> Vec<u8> {
    let mut hash = Sha256::digest([password, salt, user].concat()).to_vec();
    let mut round = 0u32;
    loop {
        let mut block = [password, &hash, user].concat().repeat(64);
        let mut chain =
            cbc::Encryptor::<Aes128>::new_from_slices(&hash[..16], &hash[16..32]).unwrap();
        for piece in block.chunks_mut(16) {
            let mut whole = aes::Block::try_from(&*piece).unwrap();
            chain.encrypt_block(&mut whole);
            piece.copy_from_slice(&whole);
        }
        let selector = block[..16].iter().map(|byte| u32::from(*byte)).sum::<u32>() % 3;
        hash = match selector {
            0 => Sha256::digest(&block).to_vec(),
            1 => Sha384::digest(&block).to_vec(),
            _ => Sha512::digest(&block).to_vec(),
        };
        round += 1;
        if round >= 64 && u32::from(*block.last().unwrap()) <= round - 32 {
            break;
        }
    }
    hash.truncate(32);
    hash
}

fn aes_256_unpadded(key: &[u8], plain: &[u8]) -> Vec<u8> {
    let mut chain = cbc::Encryptor::<Aes256>::new_from_slices(key, &[0; 16]).unwrap();
    let mut output = Vec::new();
    for piece in plain.chunks(16) {
        let mut whole = aes::Block::try_from(piece).unwrap();
        chain.encrypt_block(&mut whole);
        output.extend_from_slice(&whole);
    }
    output
}

fn enciphered(handler: Handler, file_key: &[u8], number: u32, plain: &[u8]) -> Vec<u8> {
    let object_key = |salted: bool| {
        let mut digest = Md5::new();
        digest.update(file_key);
        digest.update(&number.to_le_bytes()[..3]);
        digest.update([0, 0]);
        if salted {
            digest.update(b"sAlT");
        }
        let length = (file_key.len() + 5).min(16);
        digest.finalize()[..length].to_vec()
    };
    match handler {
        Handler::Rc4OfRevision2 | Handler::Rc4OfRevision3 => rc4(&object_key(false), plain),
        Handler::AesOfRevision4 => aes_padded(&object_key(true), plain),
        Handler::AesOfRevision5 | Handler::AesOfRevision6 => aes_padded(file_key, plain),
    }
}

fn aes_padded(key: &[u8], plain: &[u8]) -> Vec<u8> {
    let pad = 16 - plain.len() % 16;
    let mut padded = plain.to_vec();
    padded.extend(std::iter::repeat_n(u8::try_from(pad).unwrap(), pad));
    let mut output = IV.to_vec();
    let mut blocks = Vec::new();
    if key.len() == 16 {
        let mut chain = cbc::Encryptor::<Aes128>::new_from_slices(key, &IV).unwrap();
        for piece in padded.chunks(16) {
            let mut whole = aes::Block::try_from(piece).unwrap();
            chain.encrypt_block(&mut whole);
            blocks.extend_from_slice(&whole);
        }
    } else {
        let mut chain = cbc::Encryptor::<Aes256>::new_from_slices(key, &IV).unwrap();
        for piece in padded.chunks(16) {
            let mut whole = aes::Block::try_from(piece).unwrap();
            chain.encrypt_block(&mut whole);
            blocks.extend_from_slice(&whole);
        }
    }
    output.extend_from_slice(&blocks);
    output
}

fn escaped(bytes: &[u8]) -> Vec<u8> {
    let mut escaped = Vec::new();
    for byte in bytes {
        match byte {
            b'(' | b')' | b'\\' => escaped.extend_from_slice(&[b'\\', *byte]),
            b'\r' => escaped.extend_from_slice(b"\\r"),
            b'\n' => escaped.extend_from_slice(b"\\n"),
            0 => escaped.extend_from_slice(b"\\000"),
            _ => escaped.push(*byte),
        }
    }
    escaped
}

fn hex(bytes: &[u8]) -> String {
    let digit = |nibble: u8| char::from(b"0123456789abcdef"[usize::from(nibble)]);
    bytes
        .iter()
        .flat_map(|byte| [digit(byte >> 4), digit(byte & 15)])
        .collect()
}
