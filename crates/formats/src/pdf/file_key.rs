use aes::{Aes128, Aes256};
use cbc::cipher::{BlockModeDecrypt, BlockModeEncrypt, KeyIvInit};
use debar_matching::{CipherWork, SetupWork, WorkMeter};
use debar_platform::input::InputError;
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
const HASHES_BYTES_BEFORE_REVISION_5: usize = 32;
const HASHES_BYTES_FROM_REVISION_5: usize = 48;
const HASH_BYTES: usize = 32;
const HASH_BLOCK_BYTES: u64 = 128;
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

impl Revision {
    pub const fn hashes_bytes(self) -> usize {
        match self {
            Self::Two | Self::Three { .. } | Self::Four { .. } => HASHES_BYTES_BEFORE_REVISION_5,
            Self::Five | Self::Six => HASHES_BYTES_FROM_REVISION_5,
        }
    }
}

pub struct FileKey {
    pub bytes: Vec<u8>,
    pub is_the_only_one: bool,
}

impl FileKey {
    fn beside(bytes: Vec<u8>, other: Option<&[u8]>) -> Self {
        Self {
            is_the_only_one: other.is_none_or(|other| other == bytes),
            bytes,
        }
    }
}

pub enum KeyOfTheEmptyPassword {
    Opens(FileKey),
    OpensNothing(Vec<u8>),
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

pub fn file_key_of_the_empty_password(
    material: &KeyMaterial<'_>,
    work: &WorkMeter,
) -> Result<Option<KeyOfTheEmptyPassword>, InputError> {
    let of_its_own_hash = match material.revision {
        Revision::Two | Revision::Three { .. } | Revision::Four { .. } => {
            return rc4_era_key(material, work);
        }
        Revision::Five => revision_5_key(material, work)?,
        Revision::Six => revision_6_key(material, work)?,
    };
    Ok(of_its_own_hash.map(KeyOfTheEmptyPassword::Opens))
}

fn charged_for_a_cipher_key(work: &WorkMeter) -> Result<(), InputError> {
    work.charge_setup_within_the_budget(SetupWork::Cipher(CipherWork::Keyed))
}

fn charged_for_bytes_ciphered(work: &WorkMeter, bytes: usize) -> Result<(), InputError> {
    let bytes = u64::try_from(bytes)
        .unwrap_or(u64::MAX)
        .max(HASH_BLOCK_BYTES);
    work.charge_setup_within_the_budget(SetupWork::Cipher(CipherWork::Ciphered { bytes }))
}

fn rc4_era_key(
    material: &KeyMaterial<'_>,
    work: &WorkMeter,
) -> Result<Option<KeyOfTheEmptyPassword>, InputError> {
    let key_bytes = match material.revision {
        Revision::Two => RC4_KEY_BYTES_OF_REVISION_2,
        Revision::Three { key_bytes } => key_bytes,
        Revision::Four { .. } | Revision::Five | Revision::Six => AES_128_KEY_BYTES_OF_REVISION_4,
    };
    let Some(owner) = material.owner.get(..HASH_BYTES) else {
        return Ok(None);
    };
    let mut digest = Md5::new();
    digest.update(PASSWORD_PADDING);
    digest.update(owner);
    digest.update(material.permissions.to_le_bytes());
    digest.update(material.document_id);
    if let Revision::Four {
        metadata_encrypted: false,
    } = material.revision
    {
        digest.update(METADATA_LEFT_IN_THE_CLEAR);
    }
    charged_for_bytes_ciphered(work, material.document_id.len())?;
    let mut hash = digest.finalize().to_vec();
    if material.revision != Revision::Two {
        for _ in 0..REHASHES_FROM_REVISION_3 {
            let Some(rehashed) = hash.get(..key_bytes) else {
                return Ok(None);
            };
            charged_for_bytes_ciphered(work, key_bytes)?;
            hash = Md5::digest(rehashed).to_vec();
        }
    }
    let Some(key) = hash.get(..key_bytes) else {
        return Ok(None);
    };
    let key = key.to_vec();
    Ok(Some(if user_check_passes(material, &key, work)? {
        KeyOfTheEmptyPassword::Opens(FileKey::beside(key, None))
    } else {
        KeyOfTheEmptyPassword::OpensNothing(key)
    }))
}

fn user_check_passes(
    material: &KeyMaterial<'_>,
    key: &[u8],
    work: &WorkMeter,
) -> Result<bool, InputError> {
    if material.revision == Revision::Two {
        let check = rc4(key, &PASSWORD_PADDING, work)?;
        return Ok(material.user.get(..HASH_BYTES) == Some(check.as_slice()));
    }
    let mut digest = Md5::new();
    digest.update(PASSWORD_PADDING);
    digest.update(material.document_id);
    charged_for_bytes_ciphered(work, material.document_id.len())?;
    let mut check = rc4(key, &digest.finalize(), work)?;
    for rekeying in 1..=REKEYINGS_OF_THE_USER_CHECK {
        let rekeyed: Vec<u8> = key.iter().map(|byte| byte ^ rekeying).collect();
        check = rc4(&rekeyed, &check, work)?;
    }
    Ok(material.user.get(..USER_CHECK_BYTES_FROM_REVISION_3)
        == check.get(..USER_CHECK_BYTES_FROM_REVISION_3))
}

fn rc4(key: &[u8], input: &[u8], work: &WorkMeter) -> Result<Vec<u8>, InputError> {
    charged_for_a_cipher_key(work)?;
    charged_for_bytes_ciphered(work, input.len())?;
    let mut output = input.to_vec();
    if let Ok(mut cipher) = Rc4::new_from_slice(key) {
        cipher.apply_keystream(&mut output);
    }
    Ok(output)
}

fn sha256(input: &[u8], work: &WorkMeter) -> Result<Vec<u8>, InputError> {
    charged_for_bytes_ciphered(work, input.len())?;
    Ok(Sha256::digest(input).to_vec())
}

type HashOfAnEmptyPassword = fn(&[u8], &[u8], &WorkMeter) -> Result<Vec<u8>, InputError>;

fn revision_5_key(
    material: &KeyMaterial<'_>,
    work: &WorkMeter,
) -> Result<Option<FileKey>, InputError> {
    let Some(of_the_user) = key_of_the_user(material, revision_5_hash, work)? else {
        return Ok(None);
    };
    let of_the_owner = key_of_the_owner(material, revision_5_hash, work)?;
    Ok(Some(FileKey::beside(of_the_user, of_the_owner.as_deref())))
}

fn revision_6_key(
    material: &KeyMaterial<'_>,
    work: &WorkMeter,
) -> Result<Option<FileKey>, InputError> {
    let of_the_owner = key_of_the_owner(material, revision_6_hash, work)?;
    let of_the_user = key_of_the_user(material, revision_6_hash, work)?;
    Ok(match of_the_owner {
        Some(of_the_owner) => Some(FileKey::beside(of_the_owner, of_the_user.as_deref())),
        None => of_the_user.map(|key| FileKey::beside(key, None)),
    })
}

fn key_of_the_owner(
    material: &KeyMaterial<'_>,
    hash: HashOfAnEmptyPassword,
    work: &WorkMeter,
) -> Result<Option<Vec<u8>>, InputError> {
    let (Some(user_data), Some(owner_key)) = (
        material.user.get(..USER_HASH_DATA_BYTES),
        material.owner_key,
    ) else {
        return Ok(None);
    };
    key_wrapped_by(material.owner, user_data, owner_key, hash, work)
}

fn key_of_the_user(
    material: &KeyMaterial<'_>,
    hash: HashOfAnEmptyPassword,
    work: &WorkMeter,
) -> Result<Option<Vec<u8>>, InputError> {
    let Some(user_key) = material.user_key else {
        return Ok(None);
    };
    key_wrapped_by(material.user, &[], user_key, hash, work)
}

fn key_wrapped_by(
    hashes: &[u8],
    user_data: &[u8],
    wrapped: &[u8],
    hash: HashOfAnEmptyPassword,
    work: &WorkMeter,
) -> Result<Option<Vec<u8>>, InputError> {
    let (Some(validation), Some(validation_salt), Some(key_salt)) = (
        hashes.get(..HASH_BYTES),
        hashes.get(VALIDATION_SALT),
        hashes.get(KEY_SALT),
    ) else {
        return Ok(None);
    };
    if validation != hash(validation_salt, user_data, work)?.as_slice() {
        return Ok(None);
    }
    unwrapped_file_key(&hash(key_salt, user_data, work)?, wrapped, work)
}

fn revision_5_hash(salt: &[u8], user_data: &[u8], work: &WorkMeter) -> Result<Vec<u8>, InputError> {
    sha256(&[salt, user_data].concat(), work)
}

fn unwrapped_file_key(
    intermediate: &[u8],
    wrapped: &[u8],
    work: &WorkMeter,
) -> Result<Option<Vec<u8>>, InputError> {
    if wrapped.len() != HASH_BYTES {
        return Ok(None);
    }
    charged_for_a_cipher_key(work)?;
    charged_for_bytes_ciphered(work, wrapped.len())?;
    let Ok(mut chain) =
        cbc::Decryptor::<Aes256>::new_from_slices(intermediate, &[0u8; AES_BLOCK_BYTES])
    else {
        return Ok(None);
    };
    let mut key = Vec::with_capacity(HASH_BYTES);
    for block in wrapped.chunks(AES_BLOCK_BYTES) {
        let Ok(mut block) = aes::Block::try_from(block) else {
            return Ok(None);
        };
        chain.decrypt_block(&mut block);
        key.extend_from_slice(&block);
    }
    Ok(Some(key))
}

fn revision_6_hash(salt: &[u8], user_data: &[u8], work: &WorkMeter) -> Result<Vec<u8>, InputError> {
    let mut hash = sha256(&[salt, user_data].concat(), work)?;
    let mut round = 0u32;
    loop {
        let one_input = [hash.as_slice(), user_data].concat();
        let round_bytes = one_input.len().saturating_mul(REPEATS_OF_A_ROUND_INPUT);
        charged_for_a_cipher_key(work)?;
        charged_for_bytes_ciphered(work, round_bytes)?;
        let mut enciphered = one_input.repeat(REPEATS_OF_A_ROUND_INPUT);
        let (Some(key), Some(iv)) = (
            hash.get(..AES_BLOCK_BYTES),
            hash.get(AES_BLOCK_BYTES..HASH_BYTES),
        ) else {
            return Ok(hash);
        };
        let Ok(mut chain) = cbc::Encryptor::<Aes128>::new_from_slices(key, iv) else {
            return Ok(hash);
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
    Ok(hash)
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::indexing_slicing)]

    use super::*;

    const FILE_KEY: [u8; 32] = *b"the file key of a revision 6 pdf";

    fn wrapped(intermediate: &[u8]) -> Vec<u8> {
        let mut chain =
            cbc::Encryptor::<Aes256>::new_from_slices(intermediate, &[0u8; AES_BLOCK_BYTES])
                .unwrap();
        let mut wrapped = Vec::new();
        for block in FILE_KEY.chunks(AES_BLOCK_BYTES) {
            let mut block = aes::Block::try_from(block).unwrap();
            chain.encrypt_block(&mut block);
            wrapped.extend_from_slice(&block);
        }
        wrapped
    }

    #[test]
    fn an_owner_match_without_a_whole_owner_key_falls_back_to_the_user_check() {
        let user_salts = b"uvsaltsUkeysalt!";
        let work = WorkMeter::unlimited();
        let mut user = revision_6_hash(&user_salts[..8], &[], &work).unwrap();
        user.extend_from_slice(user_salts);
        let user_key = wrapped(&revision_6_hash(&user_salts[8..], &[], &work).unwrap());
        let owner_salts = b"ovsaltsOkeysalt!";
        let mut owner = revision_6_hash(&owner_salts[..8], &user, &work).unwrap();
        owner.extend_from_slice(owner_salts);
        for owner_key in [None, Some([7u8; 16].as_slice())] {
            let material = KeyMaterial {
                revision: Revision::Six,
                owner: &owner,
                user: &user,
                permissions: -4,
                document_id: b"id",
                owner_key,
                user_key: Some(&user_key),
            };
            assert_eq!(
                file_key_of_the_empty_password(&material, &work)
                    .unwrap()
                    .and_then(|key| match key {
                        KeyOfTheEmptyPassword::Opens(key) => Some(key.bytes),
                        KeyOfTheEmptyPassword::OpensNothing(_) => None,
                    }),
                Some(FILE_KEY.to_vec())
            );
        }
    }

    #[test]
    fn every_round_of_a_revision_6_key_is_charged_before_it_runs() {
        let unlimited = WorkMeter::unlimited();
        let user_salts = b"uvsaltsUkeysalt!";
        revision_6_hash(&user_salts[..8], &[], &unlimited).unwrap();
        let one_hash = unlimited.spent();
        let least_round_bytes = 64 * 32;
        let least_charged_for_the_rounds = 64 * least_round_bytes * 20 / 35;
        assert!(
            one_hash >= least_charged_for_the_rounds,
            "{one_hash} units for a hash of at least 64 rounds"
        );
        let short = WorkMeter::allowing(one_hash / 2);
        assert!(revision_6_hash(&user_salts[..8], &[], &short).is_err());
        assert!(short.spent() <= one_hash / 2 + 2 * least_round_bytes * 20 / 35 + 200);
    }
}
