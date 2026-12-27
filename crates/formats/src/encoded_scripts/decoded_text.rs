use crate::byte_store::{Production, StoreError};
use crate::encoded_text::Characters;

const BYTES_WRITTEN_TOGETHER: usize = 4096;

pub struct DecodedText<'p> {
    production: Option<&'p mut dyn Production>,
    waiting: Vec<u8>,
    lead_surrogate: Option<u16>,
}

impl<'p> DecodedText<'p> {
    pub fn written_to(production: Option<&'p mut dyn Production>) -> Self {
        Self {
            production,
            waiting: Vec::with_capacity(BYTES_WRITTEN_TOGETHER),
            lead_surrogate: None,
        }
    }

    pub fn put(&mut self, unit: u16, characters: Characters) -> Result<(), StoreError> {
        match (characters, u8::try_from(unit)) {
            (Characters::OneByte, Ok(byte)) => self.waiting.push(byte),
            (_, Ok(byte)) if byte.is_ascii() && self.lead_surrogate.is_none() => {
                self.waiting.push(byte);
            }
            _ => self.put_in_utf_8(unit),
        }
        if self.waiting.len() >= BYTES_WRITTEN_TOGETHER {
            self.write_what_waits()?;
        }
        Ok(())
    }

    fn put_in_utf_8(&mut self, unit: u16) {
        let lead = self.lead_surrogate.take();
        if lead.is_none() && (0xd800..0xdc00).contains(&unit) {
            self.lead_surrogate = Some(unit);
            return;
        }
        for character in char::decode_utf16(lead.into_iter().chain([unit])) {
            let character = character.unwrap_or(char::REPLACEMENT_CHARACTER);
            self.waiting
                .extend_from_slice(character.encode_utf8(&mut [0; 4]).as_bytes());
        }
    }

    pub fn finish(&mut self) -> Result<(), StoreError> {
        if self.lead_surrogate.take().is_some() {
            self.waiting.extend_from_slice(
                char::REPLACEMENT_CHARACTER
                    .encode_utf8(&mut [0; 4])
                    .as_bytes(),
            );
        }
        self.write_what_waits()
    }

    fn write_what_waits(&mut self) -> Result<(), StoreError> {
        if let Some(production) = &mut self.production {
            production.write(&self.waiting)?;
        }
        self.waiting.clear();
        Ok(())
    }
}
