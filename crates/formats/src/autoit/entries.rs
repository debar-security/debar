use std::rc::Rc;

use debar_image::FoundBy;
use debar_matching::WorkMeter;
use debar_platform::input::{InputError, ObjectBytes};

use crate::accounts::{ContentOwed, DecodingEnd, Named, ReadFrom, WhereItLies};
use crate::autoit::archive_walk::{ArchiveWalk, Step, StretchBefore, passed_over_as_too_small};
use crate::autoit::members::{Archive, Member, MemberKind, Storage, Version};
use crate::autoit::onward::{Onward, a_member_starts_between, first_from, first_mark_from};
use crate::autoit::script::{
    Characters, LEAST_SCRIPT_BYTES, Rendered, ScriptEnd, Strings, rendered,
};
use crate::autoit::unpacking::{HISTORY_BYTES, StoredData, UnpackingEnd, unpacked};
use crate::byte_store::{Production, StoreError, released_unfinished};
use crate::context::ModuleContext;
use crate::limits::Limit;
use crate::module::{
    ModuleError, ModuleOutput, ObjectWindow, Part, PartBytes, PartRole, PartSource,
};
use crate::object::Object;

pub struct Entries<'o> {
    object: Object<'o>,
    next_archive: NextArchive,
    walk: Option<ArchiveWalk>,
    script_with_lost_characters: Option<ScriptToRenderAgain>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum NextArchive {
    AtTheStart,
    SoughtFrom(u64),
    None,
}

struct ScriptToRenderAgain {
    tokens: Rc<dyn ObjectBytes>,
    lies: ObjectWindow,
}

enum Taken<'o> {
    HandedOn(ModuleOutput<'o>),
    LeftOut,
}

struct Decoded {
    bytes: Rc<dyn ObjectBytes>,
    ended: DecodingEnd,
}

enum DecodedOrNot {
    Decoded(Decoded),
    LeftOut(Limit),
}

impl<'o> Entries<'o> {
    pub const fn of(object: Object<'o>) -> Self {
        Self {
            object,
            next_archive: NextArchive::AtTheStart,
            walk: None,
            script_with_lost_characters: None,
        }
    }

    fn next_walk(
        &mut self,
        context: &mut ModuleContext,
    ) -> Result<Option<ArchiveWalk>, ModuleError> {
        let is_the_first = self.next_archive == NextArchive::AtTheStart;
        let from = match self.next_archive {
            NextArchive::AtTheStart => {
                if let Some(archive) = Archive::at(&self.object, 0)? {
                    self.next_archive = NextArchive::None;
                    return Ok(Some(ArchiveWalk::new(archive, FoundBy::TheReference)));
                }
                0
            }
            NextArchive::SoughtFrom(from) => from,
            NextArchive::None => return Ok(None),
        };
        self.next_archive = NextArchive::None;
        if !context.content_the_reference_passes_over_is_scanned() {
            return Ok(None);
        }
        let found_by = FoundBy::DebarAlone;
        let object = self.read_where_found(found_by, context);
        let archive = first_mark_from(&object, from).and_then(|mark| match mark {
            Some(mark) => Archive::at(&object, mark),
            None => Ok(None),
        });
        let archive =
            contained_where_found(found_by, archive.map_err(ModuleError::Input), context)?;
        if is_the_first && archive == Some(None) {
            name_a_file_without_a_member(context);
        }
        Ok(archive
            .flatten()
            .map(|archive| ArchiveWalk::new(archive, found_by)))
    }

    fn name_a_member_in(
        &self,
        stretch: StretchBefore,
        context: &mut ModuleContext,
    ) -> Result<(), ModuleError> {
        if !context.content_the_reference_passes_over_is_scanned() {
            return Ok(());
        }
        let found_by = FoundBy::DebarAlone;
        let object = self.read_where_found(found_by, context);
        let starts = a_member_starts_between(&object, stretch.from, stretch.up_to)
            .map_err(ModuleError::Input);
        if contained_where_found(found_by, starts, context)? == Some(true) {
            context.reached_beyond_the_reference(Limit::DamagedStructure);
        }
        Ok(())
    }

    fn look_past(&mut self, walked: u64, context: &mut ModuleContext) -> Result<(), ModuleError> {
        if !context.content_the_reference_passes_over_is_scanned() {
            return Ok(());
        }
        let found_by = FoundBy::DebarAlone;
        let object = self.read_where_found(found_by, context);
        let found = first_from(&object, walked).map_err(ModuleError::Input);
        let sought_from = match contained_where_found(found_by, found, context)?.flatten() {
            Some(Onward::MemberAt(member)) => {
                context.reached_beyond_the_reference(Limit::DamagedStructure);
                member
            }
            Some(Onward::MarkAt(mark)) => mark,
            None => return Ok(()),
        };
        if !context.found_inside_another() {
            self.next_archive = NextArchive::SoughtFrom(sought_from);
        }
        Ok(())
    }

    fn read_where_found(&self, found_by: FoundBy, context: &ModuleContext) -> Object<'o> {
        match (found_by, context.work_beyond_the_reference()) {
            (FoundBy::DebarAlone, Some(work)) => {
                self.object.clone().read_again_and_metered_by(work)
            }
            (FoundBy::DebarAlone, None) | (FoundBy::TheReference, _) => self.object.clone(),
        }
    }

    fn member(
        &mut self,
        archive: &Archive,
        member: &Member,
        found_by: FoundBy,
        context: &mut ModuleContext,
    ) -> Result<Taken<'o>, ModuleError> {
        if member.data.length == 0 {
            if !member.says_it_is_empty || member.data.offset > self.object.length() {
                context.reached_silently_where_found(found_by, Limit::DamagedStructure);
            }
            return Ok(Taken::LeftOut);
        }
        let owed = context.content_owed();
        let object = self.read_where_found(found_by, context);
        let decoded = decoded(archive, member, object, found_by, context);
        let decoded = match or_named_where_found(found_by, decoded, context)? {
            Ok(DecodedOrNot::Decoded(decoded)) => decoded,
            Ok(DecodedOrNot::LeftOut(limit)) => {
                context.left_out_where_found(found_by, limit).settles(owed);
                return Ok(Taken::LeftOut);
            }
            Err(named) => {
                named.settles(owed);
                return Ok(Taken::LeftOut);
            }
        };
        if archive.version == Version::Ea06
            && member.kind == MemberKind::RenderedScript
            && decoded.bytes.length() >= LEAST_SCRIPT_BYTES
        {
            return self.script(member, &decoded, owed, found_by, context);
        }
        Ok(handed_on(decoded, member.data, owed, found_by, context))
    }

    fn script(
        &mut self,
        member: &Member,
        tokens: &Decoded,
        owed: ContentOwed,
        found_by: FoundBy,
        context: &mut ModuleContext,
    ) -> Result<Taken<'o>, ModuleError> {
        let work = self.read_where_found(found_by, context).work();
        let made = rendered_script(
            &tokens.bytes,
            &work,
            Strings::ByteForACharacter,
            found_by,
            context,
        );
        let (text, rendered) = match or_named_where_found(found_by, made, context)? {
            Ok(made) => made,
            Err(named) => {
                named.settles(owed);
                return Ok(Taken::LeftOut);
            }
        };
        if rendered.ended == ScriptEnd::PastTheRoom
            && let Err(limit) = admitted(text.length(), found_by, context)
        {
            context.left_out_where_found(found_by, limit).settles(owed);
            return Ok(Taken::LeftOut);
        }
        if rendered.characters == Characters::SomeLost
            && context.content_the_reference_passes_over_is_scanned()
        {
            self.script_with_lost_characters = Some(ScriptToRenderAgain {
                tokens: Rc::clone(&tokens.bytes),
                lies: member.data,
            });
        }
        let ended = match rendered.ended {
            ScriptEnd::WhereItsLinesEnd => tokens.ended,
            ScriptEnd::BeforeIt | ScriptEnd::PastTheRoom => DecodingEnd::BeforeIt,
        };
        Ok(handed_on(
            Decoded { bytes: text, ended },
            member.data,
            owed,
            found_by,
            context,
        ))
    }

    fn whole_script(
        &self,
        script: &ScriptToRenderAgain,
        context: &mut ModuleContext,
    ) -> Result<Taken<'o>, ModuleError> {
        let owed = context.content_owed();
        let found_by = FoundBy::DebarAlone;
        let work = self.read_where_found(found_by, context).work();
        let made = rendered_script(&script.tokens, &work, Strings::Whole, found_by, context);
        let (text, rendered) = match or_named_where_found(found_by, made, context)? {
            Ok(made) => made,
            Err(named) => {
                named.settles(owed);
                return Ok(Taken::LeftOut);
            }
        };
        if rendered.ended == ScriptEnd::PastTheRoom {
            context
                .left_out_where_found(found_by, Limit::LargestFile)
                .settles(owed);
            return Ok(Taken::LeftOut);
        }
        Ok(handed_on(
            Decoded {
                bytes: text,
                ended: DecodingEnd::WhereTheFormatEndsIt,
            },
            script.lies,
            owed,
            found_by,
            context,
        ))
    }
}

impl<'o> PartSource<'o> for Entries<'o> {
    fn next(
        &mut self,
        context: &mut ModuleContext,
    ) -> Result<Option<ModuleOutput<'o>>, ModuleError> {
        loop {
            if let Some(script) = self.script_with_lost_characters.take() {
                if let Taken::HandedOn(output) = self.whole_script(&script, context)? {
                    return Ok(Some(output));
                }
                continue;
            }
            let Some(mut walk) = self.walk.take() else {
                self.walk = self.next_walk(context)?;
                if self.walk.is_none() {
                    return Ok(None);
                }
                continue;
            };
            let found_by = walk.found_by();
            if found_by == FoundBy::TheReference && context.admit(0).is_err() {
                return Ok(None);
            }
            let read = self.read_where_found(found_by, context);
            let step = walk.next(&read).map_err(ModuleError::Input);
            match contained_where_found(found_by, step, context)? {
                Some(Step::Member(member, stretch)) => {
                    let archive = *walk.archive();
                    let found_by = walk.found_by();
                    if found_by == FoundBy::DebarAlone
                        && !context.content_the_reference_passes_over_is_scanned()
                    {
                        continue;
                    }
                    self.walk = Some(walk);
                    self.name_a_member_in(stretch, context)?;
                    if let Taken::HandedOn(output) =
                        self.member(&archive, &member, found_by, context)?
                    {
                        return Ok(Some(output));
                    }
                }
                Some(Step::Damaged) => {
                    context.reached_silently_where_found(found_by, Limit::DamagedStructure);
                    self.look_past(walk.looked_up_to(), context)?;
                }
                Some(Step::Ended) => {
                    if walk.found_no_member() {
                        name_a_file_without_a_member(context);
                    }
                    self.look_past(walk.looked_up_to(), context)?;
                }
                None => {}
            }
        }
    }
}

fn name_a_file_without_a_member(context: &mut ModuleContext) {
    if context.content_the_reference_passes_over_is_scanned() && !context.found_inside_another() {
        context.reached_beyond_the_reference(Limit::DamagedStructure);
    }
}

fn admitted(length: u64, found_by: FoundBy, context: &mut ModuleContext) -> Result<(), Limit> {
    match found_by {
        FoundBy::TheReference => context.admit(length),
        FoundBy::DebarAlone if context.largest_file().is_some_and(|most| length > most) => {
            Err(Limit::LargestFile)
        }
        FoundBy::DebarAlone => Ok(()),
    }
}

fn room_where_found(found_by: FoundBy, context: &ModuleContext) -> u64 {
    match found_by {
        FoundBy::TheReference => context.most_written_before_admission(),
        FoundBy::DebarAlone => context.largest_file().unwrap_or(u64::MAX),
    }
}

fn production_where_found(
    found_by: FoundBy,
    context: &ModuleContext,
) -> Result<Box<dyn Production>, StoreError> {
    match found_by {
        FoundBy::TheReference => context.produce(),
        FoundBy::DebarAlone => context.produce_beyond_the_reference(),
    }
}

fn decoded(
    archive: &Archive,
    member: &Member,
    object: Object<'_>,
    found_by: FoundBy,
    context: &mut ModuleContext,
) -> Result<DecodedOrNot, ModuleError> {
    if let Err(limit) = admitted(member.data.length, found_by, context) {
        return Ok(DecodedOrNot::LeftOut(limit));
    }
    if passed_over_as_too_small(member) || member.data.end() > object.length() {
        return Ok(DecodedOrNot::LeftOut(Limit::DamagedStructure));
    }
    let keystream = archive.data_keystream(&object.work())?;
    let mut data = StoredData::new(object, member.data, keystream);
    let (production, unpacked) = match member.storage {
        Storage::Stored => {
            let mut production = production_where_found(found_by, context)?;
            data.copied_to(production.as_mut())?;
            (production, UnpackingEnd::WhereItDeclares)
        }
        Storage::Packed => {
            let Some(header) = data.header()? else {
                return Ok(DecodedOrNot::LeftOut(Limit::DamagedStructure));
            };
            let header_length = header.length();
            let (magic, declared) = header.split_at(4);
            if magic != archive.version.packed_magic() {
                return Ok(DecodedOrNot::LeftOut(Limit::UndecodedCompression));
            }
            let declared = declared
                .iter()
                .fold(0, |size: u64, byte| (size << 8) | u64::from(*byte));
            let size = if declared == 0 {
                member.data.length
            } else {
                declared
            };
            if let Err(limit) = admitted(size, found_by, context) {
                return Ok(DecodedOrNot::LeftOut(limit));
            }
            let history = match context.history(HISTORY_BYTES) {
                Ok(history) => history,
                Err(limit) => return Ok(DecodedOrNot::LeftOut(limit)),
            };
            let mut production = production_where_found(found_by, context)?;
            let ended = unpacked(
                &mut data,
                archive.version,
                size,
                history,
                production.as_mut(),
            )?;
            let holds_only_its_header =
                declared == 0 && member.says_it_is_empty && member.data.length == header_length;
            let ended = if holds_only_its_header {
                UnpackingEnd::WhereItDeclares
            } else if data.only_zeros_are_left()? && declared > 0 {
                ended
            } else {
                UnpackingEnd::BeforeIt
            };
            (production, ended)
        }
    };
    let checksum = data.checksum_of_what_was_read();
    let bytes = production.finished();
    let as_it_says = (checksum == member.checksum || member.kind == MemberKind::BeforeAnother)
        && member.says_how_it_is_stored
        && (member.storage == Storage::Packed || !looks_packed(&bytes, archive.version)?);
    let ended = if as_it_says && unpacked == UnpackingEnd::WhereItDeclares {
        DecodingEnd::WhereTheFormatEndsIt
    } else {
        DecodingEnd::BeforeIt
    };
    Ok(DecodedOrNot::Decoded(Decoded { bytes, ended }))
}

fn looks_packed(stored: &Rc<dyn ObjectBytes>, version: Version) -> Result<bool, InputError> {
    let mut magic = [0; 4];
    if stored.length() < magic.length() {
        return Ok(false);
    }
    stored.read_at(0, &mut magic)?;
    Ok(magic == version.packed_magic())
}

fn rendered_script(
    tokens: &Rc<dyn ObjectBytes>,
    work: &WorkMeter,
    strings: Strings,
    found_by: FoundBy,
    context: &ModuleContext,
) -> Result<(Rc<dyn ObjectBytes>, Rendered), ModuleError> {
    let mut production = production_where_found(found_by, context)?;
    let room = room_where_found(found_by, context);
    match rendered(tokens, work, strings, room, production.as_mut()) {
        Ok(rendered) => Ok((production.finished(), rendered)),
        Err(failure) => {
            released_unfinished(production);
            Err(failure)
        }
    }
}

fn handed_on<'o>(
    decoded: Decoded,
    window: ObjectWindow,
    owed: ContentOwed,
    found_by: FoundBy,
    context: &mut ModuleContext,
) -> Taken<'o> {
    if decoded.ended == DecodingEnd::BeforeIt {
        context.reached_silently_where_found(found_by, Limit::DamagedStructure);
    }
    let mut lies = WhereItLies::noted_in(context.accounts());
    lies.read_on_from(window);
    Taken::HandedOn(owed.handed_on_as(Part {
        bytes: PartBytes::Decoded {
            kept: decoded.bytes,
            from: ReadFrom::TheObject(Box::new(lies)),
            ended: decoded.ended,
        },
        role: PartRole::Child {
            kind: None,
            found_by,
        },
    }))
}

fn or_named_where_found<T>(
    found_by: FoundBy,
    read: Result<T, ModuleError>,
    context: &mut ModuleContext,
) -> Result<Result<T, Named>, ModuleError> {
    match (found_by, read) {
        (_, Ok(read)) => Ok(Ok(read)),
        (_, Err(ModuleError::Store(StoreError::Refused(limit)))) => {
            Ok(Err(context.left_out_where_found(found_by, limit)))
        }
        (FoundBy::DebarAlone, Err(ModuleError::Input(InputError::WorkSpent)))
            if !context.scan_stopped() =>
        {
            Ok(Err(
                context.left_out_where_found(found_by, Limit::AddedScanTime)
            ))
        }
        (_, Err(failure)) => Err(failure),
    }
}

fn contained_where_found<T>(
    found_by: FoundBy,
    read: Result<T, ModuleError>,
    context: &mut ModuleContext,
) -> Result<Option<T>, ModuleError> {
    Ok(or_named_where_found(found_by, read, context)?.ok())
}
