use aes::{Aes128, Aes256};
use cbc::cipher::{BlockModeDecrypt, BlockModeEncrypt, KeyIvInit};
use md5::{Digest as _, Md5};
use rc4::{KeyInit as _, Rc4, StreamCipher as _};
use sha2::{Sha256, Sha384, Sha512};

const PASSWORD_PADDING: [u8; 32] = [
    0x28, 0xbf, 0x4e, 0x5e, 0x4e, 0x75, 0x8a, 0x41, 0x64, 0x00, 0x4e, 0x56, 0xff, 0xfa, 0x01, 0x08,
    0x2e, 0x2e, 0x00, 0xb6, 0xd0, 0x68, 0x3e, 0x80, 0x2f, 0x0c, 0xa9, 0xfe, 0x64, 0x53, 0x69, 0x7a,
];
const METADATA_LEFT_IN_THE_CLEAR: [u8; 4] = [0xff; 4];
const RC4_KEY_BYTES_OF_REVISION_2: usize = 5;
const AES_128_KEY_BYTES_OF_REVISION_4: usize = 16;
const REHASHES_FROM_REVISION_3: usize = 50;
const REKEYINGS_OF_THE_USER_CHECK: u8 = 19;
const USER_CHECK_BYTES_FROM_REVISION_3: usize = 16;
const HASH_BYTES: usize = 32;
const VALIDATION_SALT: std::ops::Range<usize> = 32..40;
const KEY_SALT: std::ops::Range<usize> = 40..48;
const USER_HASH_DATA_BYTES: usize = 48;
const LEAST_ROUNDS_OF_THE_REVISION_6_HASH: u32 = 64;
const ROUND_ALLOWANCE_OF_THE_REVISION_6_HASH: u32 = 32;
const REPEATS_OF_A_ROUND_INPUT: usize = 64;
const AES_BLOCK_BYTES: usize = 16;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Revision {
    Two,
    Three { key_bytes: usize },
    Four { metadata_encrypted: bool },
    Five,
    Six,
}

pub struct KeyMaterial<'k> {
    pub revision: Revision,
    pub owner: &'k [u8],
    pub user: &'k [u8],
    pub permissions: i32,
    pub document_id: &'k [u8],
    pub owner_key: Option<&'k [u8]>,
    pub user_key: Option<&'k [u8]>,
}

pub fn file_key_of_the_empty_password(material: &KeyMaterial<'_>) -> Option<Vec<u8>> {
    match material.revision {
        Revision::Two | Revision::Three { .. } | Revision::Four { .. } => rc4_era_key(material),
        Revision::Five => revision_5_key(material),
        Revision::Six => revision_6_key(material),
    }
}

fn rc4_era_key(material: &KeyMaterial<'_>) -> Option<Vec<u8>> {
    let key_bytes = match material.revision {
        Revision::Two => RC4_KEY_BYTES_OF_REVISION_2,
        Revision::Three { key_bytes } => key_bytes,
        Revision::Four { .. } | Revision::Five | Revision::Six => AES_128_KEY_BYTES_OF_REVISION_4,
    };
    let mut digest = Md5::new();
    digest.update(PASSWORD_PADDING);
    digest.update(material.owner.get(..HASH_BYTES)?);
    digest.update(material.permissions.to_le_bytes());
    digest.update(material.document_id);
    if let Revision::Four {
        metadata_encrypted: false,
    } = material.revision
    {
        digest.update(METADATA_LEFT_IN_THE_CLEAR);
    }
    let mut hash = digest.finalize().to_vec();
    if material.revision != Revision::Two {
        for _ in 0..REHASHES_FROM_REVISION_3 {
            hash = Md5::digest(hash.get(..key_bytes)?).to_vec();
        }
    }
    let key = hash.get(..key_bytes)?.to_vec();
    user_check_passes(material, &key).then_some(key)
}

fn user_check_passes(material: &KeyMaterial<'_>, key: &[u8]) -> bool {
    if material.revision == Revision::Two {
        let check = rc4(key, &PASSWORD_PADDING);
        return material.user.get(..HASH_BYTES) == Some(check.as_slice());
    }
    let mut digest = Md5::new();
    digest.update(PASSWORD_PADDING);
    digest.update(material.document_id);
    let mut check = rc4(key, &digest.finalize());
    for rekeying in 1..=REKEYINGS_OF_THE_USER_CHECK {
        let rekeyed: Vec<u8> = key.iter().map(|byte| byte ^ rekeying).collect();
        check = rc4(&rekeyed, &check);
    }
    material.user.get(..USER_CHECK_BYTES_FROM_REVISION_3)
        == check.get(..USER_CHECK_BYTES_FROM_REVISION_3)
}

fn rc4(key: &[u8], input: &[u8]) -> Vec<u8> {
    let mut output = input.to_vec();
    if let Ok(mut cipher) = Rc4::new_from_slice(key) {
        cipher.apply_keystream(&mut output);
    }
    output
}

fn revision_5_key(material: &KeyMaterial<'_>) -> Option<Vec<u8>> {
    let validation = Sha256::digest(material.user.get(VALIDATION_SALT)?);
    if material.user.get(..HASH_BYTES)? != validation.as_slice() {
        return None;
    }
    let intermediate = Sha256::digest(material.user.get(KEY_SALT)?);
    unwrapped_file_key(&intermediate, material.user_key?)
}

fn revision_6_key(material: &KeyMaterial<'_>) -> Option<Vec<u8>> {
    let user_data = material.user.get(..USER_HASH_DATA_BYTES)?;
    let owner_validation = revision_6_hash(material.owner.get(VALIDATION_SALT)?, user_data);
    if material.owner.get(..HASH_BYTES) == Some(owner_validation.as_slice())
        && let Some(owner_key) = material.owner_key
    {
        let intermediate = revision_6_hash(material.owner.get(KEY_SALT)?, user_data);
        return unwrapped_file_key(&intermediate, owner_key);
    }
    let user_validation = revision_6_hash(material.user.get(VALIDATION_SALT)?, &[]);
    if material.user.get(..HASH_BYTES)? != user_validation.as_slice() {
        return None;
    }
    let intermediate = revision_6_hash(material.user.get(KEY_SALT)?, &[]);
    unwrapped_file_key(&intermediate, material.user_key?)
}

fn unwrapped_file_key(intermediate: &[u8], wrapped: &[u8]) -> Option<Vec<u8>> {
    if wrapped.len() != HASH_BYTES {
        return None;
    }
    let mut chain =
        cbc::Decryptor::<Aes256>::new_from_slices(intermediate, &[0u8; AES_BLOCK_BYTES]).ok()?;
    let mut key = Vec::with_capacity(HASH_BYTES);
    for block in wrapped.chunks(AES_BLOCK_BYTES) {
        let mut block = aes::Block::try_from(block).ok()?;
        chain.decrypt_block(&mut block);
        key.extend_from_slice(&block);
    }
    Some(key)
}

fn revision_6_hash(salt: &[u8], user_data: &[u8]) -> Vec<u8> {
    let mut digest = Sha256::new();
    digest.update(salt);
    digest.update(user_data);
    let mut hash = digest.finalize().to_vec();
    let mut round = 0u32;
    loop {
        let one_input = [hash.as_slice(), user_data].concat();
        let mut enciphered = one_input.repeat(REPEATS_OF_A_ROUND_INPUT);
        let (Some(key), Some(iv)) = (
            hash.get(..AES_BLOCK_BYTES),
            hash.get(AES_BLOCK_BYTES..HASH_BYTES),
        ) else {
            return hash;
        };
        let Ok(mut chain) = cbc::Encryptor::<Aes128>::new_from_slices(key, iv) else {
            return hash;
        };
        for block in enciphered.chunks_mut(AES_BLOCK_BYTES) {
            if let Ok(mut whole) = aes::Block::try_from(&*block) {
                chain.encrypt_block(&mut whole);
                block.copy_from_slice(&whole);
            }
        }
        let selector = enciphered
            .iter()
            .take(AES_BLOCK_BYTES)
            .fold(0u32, |sum, byte| sum.wrapping_add(u32::from(*byte)))
            % 3;
        hash = match selector {
            0 => Sha256::digest(&enciphered).to_vec(),
            1 => Sha384::digest(&enciphered).to_vec(),
            _ => Sha512::digest(&enciphered).to_vec(),
        };
        round = round.saturating_add(1);
        let last = u32::from(enciphered.last().copied().unwrap_or(0));
        if round >= LEAST_ROUNDS_OF_THE_REVISION_6_HASH
            && last <= round.saturating_sub(ROUND_ALLOWANCE_OF_THE_REVISION_6_HASH)
        {
            break;
        }
    }
    hash.truncate(HASH_BYTES);
    hash
}
