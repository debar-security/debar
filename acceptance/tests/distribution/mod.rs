use acceptance::hangul_document::key_record;
use aes::Aes128;
use aes::cipher::{Array, BlockCipherEncrypt as _, KeyInit as _};

const BLOCK_BYTES: usize = 16;

pub fn distributed(contents: &[u8], seed: u32) -> Vec<u8> {
    let (record, key) = key_record(seed);
    let cipher = Aes128::new_from_slice(&key).unwrap();
    let mut padded = contents.to_vec();
    padded.resize(contents.len().next_multiple_of(BLOCK_BYTES), 0);
    let mut stream = record.to_vec();
    for block in padded.as_chunks::<BLOCK_BYTES>().0 {
        let mut ciphered = Array::from(*block);
        cipher.encrypt_block(&mut ciphered);
        stream.extend(ciphered);
    }
    stream
}
