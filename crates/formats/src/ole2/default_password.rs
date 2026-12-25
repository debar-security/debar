use std::rc::Rc;

use debar_matching::{ByteWork, SetupWork, WorkMeter};
use debar_platform::input::{InputError, ObjectBytes};
use sha1::{Digest as _, Sha1};

use crate::little_endian::{Fields, read_within};
use crate::object::Object;
use crate::ole2::ciphered_blocks::{BlockCipher, KEY_BYTES};
use crate::ole2::header::Geometry;

const DEFAULT_PASSWORD: &str = "VelvetSweatshop";
const HASHING_ROUNDS: u32 = 50_000;
const ROUNDS_CHARGED_TOGETHER: u32 = 500;
const SECTORS_BEFORE_THE_INFORMATION: u64 = 4;
const INFORMATION_BYTES: u64 = 44;
const VERSIONS: std::ops::RangeInclusive<u16> = 2..=4;
const SECOND_VERSION_AT: usize = 2;
const SECOND_VERSION: u16 = 2;
const FLAGS_AT: usize = 4;
const HEADER_SIZE_AT: usize = 8;
const BYTES_BEFORE_THE_HEADER: u64 = 12;
const HEADER_FLAGS_AT: usize = 12;
const EXTRA_SIZE_AT: usize = 16;
const ALGORITHM_AT: usize = 20;
const HASH_ALGORITHM_AT: usize = 24;
const KEY_BITS_AT: usize = 28;
const PROVIDER_TYPE_AT: usize = 32;
const LAST_RESERVED_AT: usize = 40;
const RESERVED_FLAGS: u32 = 0b11;
const CRYPTO_API: u32 = 1 << 2;
const PROPERTIES_IN_THE_CLEAR: u32 = 1 << 3;
const EXTERNAL: u32 = 1 << 4;
const AES: u32 = 1 << 5;
const AES_WITH_128_BITS: u32 = 0x660e;
const BITS_OF_THE_KEY: u32 = 128;
const SHA_1: u32 = 0x8004;
const AES_PROVIDER: u32 = 0x18;
const NAME_BYTES_READ_AT_ONCE: usize = 4096;
const BYTES_OF_A_NAMES_UNIT: u64 = 2;
const VERIFIER_BYTES: u64 = 72;
const SALT_AT: usize = 4;
const VERIFIER_AT: usize = 20;
const VERIFIER_HASH_SIZE_AT: usize = 36;
const VERIFIER_HASH_AT: usize = 40;
const SALT_BYTES: usize = 16;
const SALT_SIZE_OF_THE_FORMAT: u32 = 16;
const BLOCK_LENGTH: usize = 16;
const VERIFIER_HASH_BYTES: usize = 32;
const DIGEST_BYTES: usize = 20;
const HASHED_BLOCK_BYTES: usize = 64;
const PADDING_HASHED_AT_ONCE: usize = 4096;
const INNER_MASK: u8 = 0x36;

pub enum Protection {
    NotStated,
    ByAnotherPassword,
    ByTheDefaultPassword(Rc<BlockCipher>),
}

pub fn protection_the_reference_reads(
    document: &Object<'_>,
    geometry: &Geometry,
    keys: &mut KeysOfTheDefaultPassword,
    work: &WorkMeter,
) -> Result<Protection, InputError> {
    let at = SECTORS_BEFORE_THE_INFORMATION.saturating_mul(geometry.sector_bytes());
    if !read_within(document, at, INFORMATION_BYTES)?
        .is_some_and(|information| states_aes_with_128_bits(&Fields::of(&information)))
    {
        return Ok(Protection::NotStated);
    }
    let name_at = at.saturating_add(INFORMATION_BYTES);
    let Some(verifier_at) = end_of_the_name(document, name_at, work)? else {
        return Ok(Protection::NotStated);
    };
    match verifier_at_place(document, verifier_at)? {
        Some(verifier) => protection_verified_by(&verifier, keys, work),
        None => Ok(Protection::NotStated),
    }
}

pub fn end_of_the_stated_header(information: &dyn ObjectBytes) -> Result<Option<u64>, InputError> {
    let Some(beginning) = read_within(information, 0, INFORMATION_BYTES)? else {
        return Ok(None);
    };
    let fields = Fields::of(&beginning);
    let is_of_the_version =
        VERSIONS.contains(&fields.u16_at(0)) && fields.u16_at(SECOND_VERSION_AT) == SECOND_VERSION;
    Ok((is_of_the_version && states_aes_with_128_bits(&fields))
        .then(|| BYTES_BEFORE_THE_HEADER.saturating_add(u64::from(fields.u32_at(HEADER_SIZE_AT)))))
}

pub fn protection_the_format_states(
    information: &dyn ObjectBytes,
    verifier_at: u64,
    keys: &mut KeysOfTheDefaultPassword,
    work: &WorkMeter,
) -> Result<Protection, InputError> {
    match verifier_at_place(information, verifier_at)? {
        Some(verifier) if verifier.salted.size == SALT_SIZE_OF_THE_FORMAT => {
            protection_verified_by(&verifier, keys, work)
        }
        Some(_) | None => Ok(Protection::NotStated),
    }
}

fn verifier_at_place(
    information: &dyn ObjectBytes,
    at: u64,
) -> Result<Option<Verifier>, InputError> {
    Ok(read_within(information, at, VERIFIER_BYTES)?.and_then(|bytes| Verifier::read_from(&bytes)))
}

fn protection_verified_by(
    verifier: &Verifier,
    keys: &mut KeysOfTheDefaultPassword,
    work: &WorkMeter,
) -> Result<Protection, InputError> {
    let cipher = keys.salted_with(verifier.salted, work)?;
    Ok(if verifier.is_opened_by(&cipher) {
        Protection::ByTheDefaultPassword(cipher)
    } else {
        Protection::ByAnotherPassword
    })
}

#[derive(Default)]
pub struct KeysOfTheDefaultPassword {
    derived: Vec<(Salted, Rc<BlockCipher>)>,
}

impl KeysOfTheDefaultPassword {
    fn salted_with(
        &mut self,
        salted: Salted,
        work: &WorkMeter,
    ) -> Result<Rc<BlockCipher>, InputError> {
        if let Some((_, cipher)) = self.derived.iter().find(|(with, _)| *with == salted) {
            return Ok(Rc::clone(cipher));
        }
        let key = key_of_the_default_password(salted, work)?;
        let cipher = Rc::new(BlockCipher::keyed(key, work)?);
        self.derived.push((salted, Rc::clone(&cipher)));
        Ok(cipher)
    }
}

fn states_aes_with_128_bits(information: &Fields<'_>) -> bool {
    let flags = information.u32_at(FLAGS_AT);
    let are_the_formats = flags & (RESERVED_FLAGS | PROPERTIES_IN_THE_CLEAR) == 0
        && (flags & EXTERNAL == 0 || flags == EXTERNAL)
        && (flags & AES == 0 || flags & CRYPTO_API != 0);
    are_the_formats
        && [
            (HEADER_FLAGS_AT, flags),
            (EXTRA_SIZE_AT, 0),
            (ALGORITHM_AT, AES_WITH_128_BITS),
            (HASH_ALGORITHM_AT, SHA_1),
            (KEY_BITS_AT, BITS_OF_THE_KEY),
            (PROVIDER_TYPE_AT, AES_PROVIDER),
            (LAST_RESERVED_AT, 0),
        ]
        .iter()
        .all(|(at, expected)| information.u32_at(*at) == *expected)
}

fn end_of_the_name(
    document: &Object<'_>,
    from: u64,
    work: &WorkMeter,
) -> Result<Option<u64>, InputError> {
    let mut held = [0u8; NAME_BYTES_READ_AT_ONCE];
    let mut at = from;
    loop {
        let left = document.length().saturating_sub(at).min(held.length());
        let whole_units = left.saturating_sub(left % BYTES_OF_A_NAMES_UNIT);
        let Some(read) = held
            .get_mut(..usize::try_from(whole_units).unwrap_or(0))
            .filter(|read| !read.is_empty())
        else {
            return Ok(None);
        };
        document.read_at(at, read)?;
        work.charge_bytes_within_the_budget(ByteWork::Searched, whole_units)?;
        let (units, _) = read.as_chunks::<2>();
        let ended_after = (1u64..)
            .zip(units)
            .find_map(|(number, unit)| (*unit == [0, 0]).then_some(number));
        if let Some(units) = ended_after {
            return Ok(Some(
                at.saturating_add(units.saturating_mul(BYTES_OF_A_NAMES_UNIT)),
            ));
        }
        at = at.saturating_add(whole_units);
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Salted {
    size: u32,
    salt: [u8; SALT_BYTES],
}

struct Verifier {
    salted: Salted,
    enciphered: [u8; BLOCK_LENGTH],
    hash_size: u32,
    enciphered_hash: [u8; VERIFIER_HASH_BYTES],
}

impl Verifier {
    fn read_from(bytes: &[u8]) -> Option<Self> {
        let fields = Fields::of(bytes);
        Some(Self {
            salted: Salted {
                size: fields.u32_at(0),
                salt: *bytes.get(SALT_AT..)?.first_chunk()?,
            },
            enciphered: *bytes.get(VERIFIER_AT..)?.first_chunk()?,
            hash_size: fields.u32_at(VERIFIER_HASH_SIZE_AT),
            enciphered_hash: *bytes.get(VERIFIER_HASH_AT..)?.first_chunk()?,
        })
    }

    fn is_opened_by(&self, cipher: &BlockCipher) -> bool {
        let mut verifier = self.enciphered;
        cipher.decipher(&mut verifier);
        let mut hash = self.enciphered_hash;
        cipher.decipher(&mut hash);
        let stated = usize::try_from(self.hash_size)
            .unwrap_or(usize::MAX)
            .min(VERIFIER_HASH_BYTES)
            .next_multiple_of(BLOCK_LENGTH);
        if let Some(beyond_the_stated) = hash.get_mut(stated..) {
            beyond_the_stated.fill(0);
        }
        hash.get(..DIGEST_BYTES) == Some(Sha1::digest(verifier).as_slice())
    }
}

fn key_of_the_default_password(
    salted: Salted,
    work: &WorkMeter,
) -> Result<[u8; KEY_BYTES], InputError> {
    let mut digest = salted_password(salted, work)?;
    for round in 0..HASHING_ROUNDS {
        if round % ROUNDS_CHARGED_TOGETHER == 0 {
            charge_blocks_hashed(u64::from(ROUNDS_CHARGED_TOGETHER), work)?;
        }
        digest = Sha1::new()
            .chain_update(round.to_le_bytes())
            .chain_update(digest)
            .finalize()
            .into();
    }
    let of_the_only_block: [u8; DIGEST_BYTES] = Sha1::new()
        .chain_update(digest)
        .chain_update(0u32.to_le_bytes())
        .finalize()
        .into();
    let mut masked = [INNER_MASK; HASHED_BLOCK_BYTES];
    for (masked, byte) in masked.iter_mut().zip(of_the_only_block) {
        *masked ^= byte;
    }
    let mut key = [0u8; KEY_BYTES];
    for (key, byte) in key.iter_mut().zip(Sha1::digest(masked)) {
        *key = byte;
    }
    Ok(key)
}

fn salted_password(salted: Salted, work: &WorkMeter) -> Result<[u8; DIGEST_BYTES], InputError> {
    let stated = usize::try_from(salted.size).unwrap_or(usize::MAX);
    let mut hashed = Sha1::new();
    hashed.update(
        salted
            .salt
            .get(..stated.min(SALT_BYTES))
            .unwrap_or_default(),
    );
    let mut padding_left = stated.saturating_sub(SALT_BYTES);
    let zeros = [0u8; PADDING_HASHED_AT_ONCE];
    while let Some(padding) = zeros
        .get(..padding_left.min(PADDING_HASHED_AT_ONCE))
        .filter(|padding| !padding.is_empty())
    {
        let blocks = padding.len().div_ceil(HASHED_BLOCK_BYTES);
        charge_blocks_hashed(u64::try_from(blocks).unwrap_or(u64::MAX), work)?;
        hashed.update(padding);
        padding_left = padding_left.saturating_sub(padding.len());
    }
    for unit in DEFAULT_PASSWORD.encode_utf16() {
        hashed.update(unit.to_le_bytes());
    }
    Ok(hashed.finalize().into())
}

fn charge_blocks_hashed(blocks: u64, work: &WorkMeter) -> Result<(), InputError> {
    work.charge_setup_within_the_budget(SetupWork::PasswordHashed { blocks })
}
