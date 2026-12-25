use debar_image::FoundBy;

use crate::accounts::{DecodedRun, DecodingEnd, ReadFrom, WhereItLies};
use crate::beyond_the_reference::{
    contained_beyond_the_reference, hand_on_beyond_the_reference, read_beyond_the_reference,
};
use crate::context::{LARGEST_OBJECT_LEFT_UNSCANNED, ModuleContext, PartOutcome};
use crate::deflate_decoder::{StoredLengths, WindowLeft};
use crate::limits::Limit;
use crate::module::{ModuleError, ObjectWindow, PartBytes};
use crate::nullsoft_installer::block_stream::{BlockStream, StreamEnd};
use crate::nullsoft_installer::compression::Coding;
use crate::nullsoft_installer::first_header::{FIRST_HEADER_BYTES, FirstHeader};
use crate::nullsoft_installer::kept_run::{KeptRun, RunIs};
use crate::nullsoft_installer::length_words::WORD_BYTES;
use crate::nullsoft_installer::parts::{FileIs, HeaderBlock, Ready, holds_nothing};
use crate::object::Object;

const UNITS_FOR_A_FILE: u64 = 8;
const UNITS_TO_HAND_A_FILE_ON: u64 = 24;

pub struct OneStream<'o> {
    run: KeptRun<'o>,
    account: Option<DecodedRun>,
    window: ObjectWindow,
    coding: Coding,
    at: u64,
    number: u64,
    the_reference_reads_on: bool,
    the_header_was_handed_on: bool,
    known_already: u64,
    every_reading_before_is_damaged: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReadBy {
    TheReferenceAlone,
    Both,
    DebarAlone,
}

pub enum StreamWalk<'o> {
    GoesOn,
    Over,
    OverButForAnotherReading(Box<OneStream<'o>>),
}

impl<'o> OneStream<'o> {
    pub fn starting(
        installer: &Object<'o>,
        header: &FirstHeader,
        coding: Coding,
        read_by: ReadBy,
        context: &mut ModuleContext,
    ) -> Result<Option<Self>, ModuleError> {
        let window = ObjectWindow {
            offset: FIRST_HEADER_BYTES,
            length: header.end().saturating_sub(FIRST_HEADER_BYTES),
        };
        let run = Self::run_of(installer, window, coding, read_by, context)?;
        Ok(run.map(|run| Self {
            run,
            account: (read_by != ReadBy::TheReferenceAlone).then(|| context.decoded_run(0)),
            window,
            coding,
            at: 0,
            number: 0,
            the_reference_reads_on: read_by != ReadBy::DebarAlone && window.length > WORD_BYTES,
            the_header_was_handed_on: false,
            known_already: 0,
            every_reading_before_is_damaged: true,
        }))
    }

    fn run_of(
        installer: &Object<'o>,
        window: ObjectWindow,
        coding: Coding,
        read_by: ReadBy,
        context: &mut ModuleContext,
    ) -> Result<Option<KeptRun<'o>>, ModuleError> {
        let opened = |installer: Object<'o>, is, context: &ModuleContext| {
            let window_left = WindowLeft::default();
            let stream = BlockStream::starting(&installer, window, coding, &window_left, context)?;
            Ok(KeptRun::of(stream, is, installer.work(), context))
        };
        if read_by != ReadBy::DebarAlone {
            return opened(installer.clone(), RunIs::Required, context).map(Some);
        }
        let Some(beyond) = context.beyond_the_reference() else {
            return Ok(None);
        };
        let installer = read_beyond_the_reference(installer, &beyond);
        let run = opened(installer, RunIs::Extra, &beyond);
        context.name_what_was_left_out_of(beyond);
        contained_beyond_the_reference(FoundBy::DebarAlone, run, context)
    }

    pub fn starts_with(
        &mut self,
        installer: &Object<'o>,
        header: &FirstHeader,
        context: &mut ModuleContext,
    ) -> Result<bool, ModuleError> {
        if self.first_word(context)? == Some(header.header_length) {
            return Ok(true);
        }
        let first_complement_at = self.run.stream().first_complement_at();
        let is_doubtful = self.coding == Coding::Deflate(StoredLengths::Alone)
            && first_complement_at.is_some_and(|at| at < WORD_BYTES);
        if !is_doubtful {
            return Ok(false);
        }
        let with = Coding::Deflate(StoredLengths::WithTheirComplements);
        let again = Self::starting(installer, header, with, ReadBy::DebarAlone, context)?;
        let first = match again {
            Some(mut again) => again.first_word(context)?,
            None => None,
        };
        Ok(first == Some(header.header_length))
    }

    fn first_word(&mut self, context: &mut ModuleContext) -> Result<Option<u32>, ModuleError> {
        let first = self
            .decoded_up_to(WORD_BYTES, context)
            .and_then(|()| self.run.word_at(0));
        Ok(self.contained(first, context)?.flatten())
    }

    pub fn read_by_the_reference_alone(mut self) -> Self {
        self.account = None;
        self
    }

    pub fn goes_on(
        &mut self,
        installer: &Object<'o>,
        header: &FirstHeader,
        header_block: &mut Option<HeaderBlock>,
        context: &mut ModuleContext,
        ready: &mut Ready<'o>,
    ) -> Result<StreamWalk<'o>, ModuleError> {
        let next = self.next_file(header_block, context, ready);
        if self.contained(next, context)?.unwrap_or(false) {
            return Ok(StreamWalk::GoesOn);
        }
        self.closed(installer, header, context)
    }

    fn contained<T>(
        &self,
        read: Result<T, ModuleError>,
        context: &mut ModuleContext,
    ) -> Result<Option<T>, ModuleError> {
        let found_by = match self.run.is() {
            RunIs::Required => FoundBy::TheReference,
            RunIs::Extra => FoundBy::DebarAlone,
        };
        contained_beyond_the_reference(found_by, read, context)
    }

    fn decoded_up_to(
        &mut self,
        wanted: u64,
        context: &mut ModuleContext,
    ) -> Result<(), ModuleError> {
        if !self.run.goes_on_before(wanted) {
            return Ok(());
        }
        if self.run.is() == RunIs::Required {
            return self.run.up_to(wanted, context);
        }
        let Some(beyond) = context.beyond_the_reference() else {
            return Ok(());
        };
        let decoded = self.run.up_to(wanted, &beyond);
        context.name_what_was_left_out_of(beyond);
        decoded
    }

    fn next_file(
        &mut self,
        header_block: &mut Option<HeaderBlock>,
        context: &mut ModuleContext,
        ready: &mut Ready<'o>,
    ) -> Result<bool, ModuleError> {
        self.run.work().charge_within_the_budget(UNITS_FOR_A_FILE)?;
        if self.the_reference_reads_on {
            self.the_reference_goes_on(context)?;
        }
        if !self.the_reference_reads_on && self.account.is_none() {
            return Ok(false);
        }
        if std::mem::take(&mut self.the_header_was_handed_on)
            && let Some(header) = header_block
        {
            header.as_an_object_of_its_own(context, ready)?;
        }
        self.decoded_up_to(self.at.saturating_add(WORD_BYTES), context)?;
        let Some(length) = self.run.word_at(self.at)? else {
            return Ok(false);
        };
        let length = u64::from(length);
        let file = FileIs::numbered(self.number);
        let starts = self.at.saturating_add(WORD_BYTES);
        let ends = starts.saturating_add(length);
        if self.is_refused(length, context) {
            return Ok(false);
        }
        self.holds_no_file_in(ObjectWindow {
            offset: self.at,
            length: WORD_BYTES,
        });
        self.decoded_up_to(ends, context)?;
        let window = ObjectWindow {
            offset: starts,
            length: ends.min(self.run.end()).saturating_sub(starts),
        };
        if window.end() <= self.known_already || !file.is_handed_on_at(window.length) {
            self.holds_no_file_in(window);
        } else {
            self.hand_on(file, window, header_block, context, ready)?;
        }
        self.number = self.number.saturating_add(1);
        self.at = window.end();
        Ok(window.length == length)
    }

    fn the_reference_goes_on(&mut self, context: &mut ModuleContext) -> Result<(), ModuleError> {
        if self.number > 0 && matches!(context.last_part(), Some(PartOutcome::Refused(_))) {
            self.the_reference_reads_on = false;
            return Ok(());
        }
        let past = self.run.stream().read_ahead().bytes_past_a_file();
        self.decoded_up_to(self.at.saturating_add(past.max(WORD_BYTES)), context)?;
        let read_ahead = self.run.stream().read_ahead();
        self.the_reference_reads_on = !read_ahead.leaves_no_file_from(self.at);
        Ok(())
    }

    fn is_refused(&self, length: u64, context: &mut ModuleContext) -> bool {
        if self.the_reference_reads_on {
            let admitted = if self.account.is_some() {
                context.admit_a_part(length)
            } else {
                context.admit_what_is_not_there(length)
            };
            return admitted.is_err();
        }
        let is_too_long = context.largest_file().is_some_and(|most| length > most);
        if is_too_long {
            context.reached_silently(Limit::LargestFile);
        }
        is_too_long
    }

    fn holds_no_file_in(&self, window: ObjectWindow) {
        if let Some(account) = &self.account {
            account.is_free(window, "it holds no file, or one handed on already");
        }
    }

    fn hand_on(
        &mut self,
        file: FileIs,
        window: ObjectWindow,
        header_block: &mut Option<HeaderBlock>,
        context: &mut ModuleContext,
        ready: &mut Ready<'o>,
    ) -> Result<(), ModuleError> {
        self.run
            .work()
            .charge_within_the_budget(UNITS_TO_HAND_A_FILE_ON)?;
        let Some(kept) = self.run.window(window.offset, window.length) else {
            return Ok(());
        };
        if file == FileIs::TheHeader {
            *header_block = Some(HeaderBlock::Decoded(std::rc::Rc::clone(&kept)));
        }
        let bytes = PartBytes::Decoded {
            kept,
            from: match &self.account {
                Some(run) => ReadFrom::ARun {
                    run: run.clone(),
                    window,
                },
                None => ReadFrom::BytesOtherPartsHold,
            },
            ended: DecodingEnd::WhereTheFormatEndsIt,
        };
        if self.the_reference_reads_on {
            let part = file.part(bytes, FoundBy::TheReference);
            ready.push_back(context.content_owed().handed_on_as(part));
            self.the_header_was_handed_on = file == FileIs::TheHeader;
            return Ok(());
        }
        hand_on_beyond_the_reference(context, ready, holds_nothing, |_| {
            Ok(Some(file.part(bytes, FoundBy::DebarAlone)))
        })
    }

    fn closed(
        &mut self,
        installer: &Object<'o>,
        header: &FirstHeader,
        context: &mut ModuleContext,
    ) -> Result<StreamWalk<'o>, ModuleError> {
        let refused = self.run.refused();
        if let Some(limit) = refused {
            match self.run.is() {
                RunIs::Required => context.reached_silently(limit),
                RunIs::Extra => context.reached_beyond_the_reference(limit.of_extra_content()),
            }
        }
        let Some(account) = self.account.take() else {
            return Ok(StreamWalk::Over);
        };
        let left_over = self.run.end().saturating_sub(self.at);
        let ended = self.run.stream().ended();
        let is_whole = left_over == 0
            && matches!(
                ended,
                Some(StreamEnd::WhereItSaysSo | StreamEnd::InputUsedUp)
            );
        if left_over < WORD_BYTES {
            let window = ObjectWindow {
                offset: self.at,
                length: left_over,
            };
            account.is_free(window, "it is a length cut short");
        }
        let read = self.run.stream().read();
        let unread = self.window.length.saturating_sub(read.length);
        let mut lies = WhereItLies::noted_in(context.accounts());
        lies.read_on_from(if unread <= LARGEST_OBJECT_LEFT_UNSCANNED {
            self.window
        } else {
            read
        });
        account.turned_out_to_hold(self.run.end());
        account.was_decoded_from(lies, DecodingEnd::WhereTheFormatEndsIt);
        let is_damaged = self.every_reading_before_is_damaged && !is_whole && ended.is_some();
        let first_complement_at = self.run.stream().first_complement_at();
        if self.coding == Coding::Deflate(StoredLengths::Alone)
            && let Some(at) = first_complement_at
        {
            let with = Coding::Deflate(StoredLengths::WithTheirComplements);
            let again = Self::starting(installer, header, with, ReadBy::DebarAlone, context)?;
            if let Some(again) = again {
                return Ok(StreamWalk::OverButForAnotherReading(Box::new(Self {
                    known_already: at,
                    every_reading_before_is_damaged: is_damaged,
                    ..again
                })));
            }
        }
        if is_damaged {
            context.reached_silently(Limit::DamagedStructure);
        }
        Ok(StreamWalk::Over)
    }
}
