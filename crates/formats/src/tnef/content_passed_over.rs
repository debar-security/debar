use debar_image::FoundBy;
use debar_platform::input::InputError;

use crate::accounts::{DecodingEnd, ReadFrom, WhereItLies};
use crate::byte_store::StoreError;
use crate::context::ModuleContext;
use crate::limits::Limit;
use crate::module::{ModuleError, ModuleOutput, ObjectWindow, Part, PartBytes, PartRole};
use crate::object::Object;
use crate::tnef::charge_for_a_part;
use crate::tnef::compressed_rich_text::{PackedText, RichText, rich_text_in, unpack};
use crate::tnef::contents::{Content, Contents};
use crate::tnef::files_the_reference_reads::{FilesTheReferenceReads, JoinedFile};
use crate::tnef::value_in_place::in_place;

pub struct ContentPassedOver<'o> {
    file: Object<'o>,
    contents: Contents,
    handed_on_already: HandedOnAlready,
    unread_after_the_text: Option<ObjectWindow>,
    damage_named: bool,
}

struct HandedOnAlready {
    files: Option<FilesTheReferenceReads>,
    next: Option<JoinedFile>,
}

enum Found {
    InPlace(ObjectWindow),
    Packed(PackedText),
}

impl<'o> ContentPassedOver<'o> {
    pub fn of(file: &Object<'o>, beyond: &ModuleContext) -> Self {
        Self {
            file: file.clone().read_again_and_metered_by(beyond.work()),
            contents: Contents::comparing_checksums(),
            handed_on_already: HandedOnAlready {
                files: None,
                next: None,
            },
            unread_after_the_text: None,
            damage_named: false,
        }
    }

    pub fn next(
        &mut self,
        context: &mut ModuleContext,
    ) -> Result<Option<ModuleOutput<'o>>, ModuleError> {
        let Some(mut beyond) = context.beyond_the_reference() else {
            return Ok(None);
        };
        let limit = match self.next_part(&mut beyond) {
            Ok(Some(part)) => {
                let owed = beyond.content_owed();
                context.name_what_was_left_out_of(beyond);
                return Ok(Some(owed.handed_on_as(part)));
            }
            Ok(None) => {
                context.name_what_was_left_out_of(beyond);
                return Ok(None);
            }
            Err(ModuleError::Store(StoreError::Refused(limit))) => limit,
            Err(ModuleError::Input(InputError::WorkSpent)) if !context.scan_stopped() => {
                Limit::AddedScanTime
            }
            Err(error) => return Err(error),
        };
        let owed = beyond.content_owed();
        beyond.left_out_under(limit).settles(owed);
        context.name_what_was_left_out_of(beyond);
        Ok(None)
    }

    fn next_part(&mut self, beyond: &mut ModuleContext) -> Result<Option<Part<'o>>, ModuleError> {
        let Some(found) = self.next_found(beyond)? else {
            return Ok(None);
        };
        if let Some(limit) = beyond.no_place_beyond_the_reference() {
            return Err(ModuleError::Store(StoreError::Refused(limit)));
        }
        let bytes = match found {
            Found::InPlace(window) => {
                charge_for_a_part(&self.file, window.length)?;
                in_place(&self.file, window, beyond.accounts())
            }
            Found::Packed(text) => self.unpacked(text, beyond)?,
        };
        Ok(Some(Part {
            bytes,
            role: PartRole::Child {
                kind: None,
                found_by: FoundBy::DebarAlone,
            },
        }))
    }

    fn next_found(&mut self, beyond: &mut ModuleContext) -> Result<Option<Found>, InputError> {
        if let Some(unread) = self.unread_after_the_text.take() {
            return Ok(Some(Found::InPlace(unread)));
        }
        while let Some(content) = self.contents.next(&self.file)? {
            match content {
                Content::Damage => self.name_damage(beyond),
                Content::NotAsTheFormatDefines(window) => {
                    self.name_damage(beyond);
                    return Ok(Some(Found::InPlace(window)));
                }
                Content::AttachedFile(window) => {
                    if !self.handed_on_already.alone(window, &self.file)? {
                        return Ok(Some(Found::InPlace(window)));
                    }
                }
                Content::Value(window) | Content::InsideAnAttachedFile(window) => {
                    return Ok(Some(Found::InPlace(window)));
                }
                Content::RichText(window) => {
                    return Ok(Some(match rich_text_in(&self.file, window)? {
                        RichText::Packed(text) => Found::Packed(text),
                        RichText::Stored(stored) => {
                            if !stored.is_as_stated {
                                self.name_damage(beyond);
                            }
                            Found::InPlace(stored.text)
                        }
                        RichText::PackedInAnUnknownWay => {
                            beyond.reached_silently(Limit::UndecodedCompression);
                            Found::InPlace(window)
                        }
                    }));
                }
            }
        }
        Ok(None)
    }

    fn unpacked(
        &mut self,
        text: PackedText,
        beyond: &mut ModuleContext,
    ) -> Result<PartBytes<'o>, ModuleError> {
        let mut production = beyond.produce()?;
        let unpacked = unpack(&self.file, text, production.as_mut())?;
        charge_for_a_part(&self.file, production.length())?;
        if !unpacked.is_as_stated {
            self.name_damage(beyond);
        }
        if unpacked.unread.length > 0 {
            self.unread_after_the_text = Some(unpacked.unread);
        }
        let mut lies = WhereItLies::noted_in(beyond.accounts());
        lies.read_on_from(unpacked.read_from);
        Ok(PartBytes::Decoded {
            kept: production.finished(),
            from: ReadFrom::TheObject(Box::new(lies)),
            ended: if unpacked.reached_its_end {
                DecodingEnd::WhereTheFormatEndsIt
            } else {
                DecodingEnd::BeforeIt
            },
        })
    }

    fn name_damage(&mut self, beyond: &mut ModuleContext) {
        if !self.damage_named {
            self.damage_named = true;
            beyond.reached_silently(Limit::DamagedStructure);
        }
    }
}

impl HandedOnAlready {
    fn alone(&mut self, attached: ObjectWindow, file: &Object<'_>) -> Result<bool, InputError> {
        if self.files.is_none() {
            self.files = Some(FilesTheReferenceReads::of(file)?);
        }
        let Some(files) = &mut self.files else {
            return Ok(false);
        };
        while self
            .next
            .is_none_or(|joined| joined.first.offset < attached.offset)
        {
            self.next = files.next(file)?;
            if self.next.is_none() {
                return Ok(false);
            }
        }
        Ok(self.next.is_some_and(|joined| joined.is(attached)))
    }
}
