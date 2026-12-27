use std::collections::VecDeque;
use std::rc::Rc;

use debar_matching::PageStep;
use debar_platform::input::{InputError, ObjectBytes};

use crate::context::{CharacterReferences, ContentBeingScanned};
use crate::decoder_history::RoomLent;
use crate::html::data_uri_files::DataUriFiles;
use crate::html::links::LinkEvent;
use crate::html::output::{Output, Ready};
use crate::html::page_normaliser::{ByteInHand, PageNormaliser, ScriptEdges, View, is_whitespace};
use crate::html::script_normaliser::{FinishedScript, Script, ScriptBounds, ScriptEnd};
use crate::html::script_writer::Written;
use crate::html::tag_arguments::ScriptTagMemory;
use crate::html::view_work::{MostToWrite, UnpackingBound, UnpackingSoFar, ViewWork};
use crate::object::Object;

const LONGEST_CHUNK: usize = 8191;
const FEWEST_BYTES_READ_TO_FILL_A_CHUNK: usize = 512;
const SCRIPTS_WRITTEN_IN_ONE_CHUNK: usize = 64 * 1024;

#[derive(Clone, Copy)]
pub enum Reread {
    No,
    Yes,
}

#[derive(Clone, Copy)]
pub enum ScriptsOfThePage {
    Normalised {
        bounds: ScriptBounds,
        unpacking: UnpackingBound,
    },
    PassedOver,
}

pub struct PageInChunks<'o> {
    page: Object<'o>,
    next_chunk_at: u64,
    raw: Vec<u8>,
    chunk: Vec<u8>,
    style_text: Vec<u8>,
    normaliser: PageNormaliser,
    open_script: Option<OpenScript>,
    scripts: Output,
    being_written: VecDeque<Box<FinishedScript>>,
    scripts_of_the_page: ScriptsOfThePage,
    a_script_was_cut_by_the_decoding_allowance: bool,
    a_script_was_left_out_for_its_memory: bool,
    waiting_scripts_hold: u64,
    most_to_write_the_scripts_own_tokens: MostToWrite,
    read_to_the_end: bool,
    work: ViewWork,
    most_held_by_a_script: u64,
    place_in_a_script: PlaceInAScript,
    script_it_resumed_in: ScriptResumedIn,
    waiting_in_the_chunk: Option<PlaceInTheText>,
}

#[derive(Debug, Clone, Copy)]
struct PlaceInTheText {
    at: usize,
    script_text_from: Option<usize>,
    leading_whitespace: usize,
}

pub struct ChunkPlace {
    next_chunk_at: u64,
    normaliser: PageNormaliser,
    scripts: ScriptsAtAPlace,
}

#[derive(Clone)]
enum ScriptsAtAPlace {
    AwaitTheEndOfTheOpenOne { made_before: u64 },
    GoOnWith(ScriptsMade),
}

#[derive(Clone)]
pub struct ScriptsMade {
    output: Output,
    unpacking: UnpackingSoFar,
    behind_a_script: Option<LeftByAScript>,
}

#[derive(Debug, Clone, Copy)]
enum LeftByAScript {
    HeldUntilWritten(u64),
    Written(usize),
}

#[derive(Debug, Clone, Copy)]
enum ScriptResumedIn {
    None,
    StillOpen(LeftByAScript),
    Ended(LeftByAScript),
}

#[derive(Default)]
enum PlaceInAScript {
    #[default]
    None,
    AwaitsItsEnd,
    AwaitsItsLastPiece(UnpackingSoFar, LeftByAScript),
    GoesOnWith(ScriptsMade),
}

impl ChunkPlace {
    pub const fn made_before(&self, view: View) -> u64 {
        match (self.normaliser.made_before(view), &self.scripts) {
            (Some(made), _) => made,
            (None, ScriptsAtAPlace::AwaitTheEndOfTheOpenOne { made_before }) => *made_before,
            (None, ScriptsAtAPlace::GoOnWith(scripts)) => scripts.output.let_go(),
        }
    }

    pub const fn awaits_the_end_of_a_script(&self) -> bool {
        matches!(
            self.scripts,
            ScriptsAtAPlace::AwaitTheEndOfTheOpenOne { .. }
        )
    }

    pub fn goes_on_with(&mut self, scripts: &ScriptsMade) {
        self.scripts = ScriptsAtAPlace::GoOnWith(scripts.clone());
    }
}

struct OpenScript {
    script: Script,
    text_started: bool,
}

#[derive(Clone)]
pub struct PageReading {
    pub references: CharacterReferences,
    pub content: ContentBeingScanned,
    pub scripts: ScriptsOfThePage,
    pub script_tags: ScriptTagMemory,
    pub _room_lent_to_scripts: Option<Rc<RoomLent>>,
}

impl PageReading {
    pub fn passing_over_scripts(
        references: CharacterReferences,
        content: ContentBeingScanned,
    ) -> Self {
        Self {
            script_tags: ScriptTagMemory::NONE,
            references,
            content,
            scripts: ScriptsOfThePage::PassedOver,
            _room_lent_to_scripts: None,
        }
    }
}

impl<'o> PageInChunks<'o> {
    pub fn new(page: Object<'o>, reading: &PageReading) -> Self {
        let unpacking = match reading.scripts {
            ScriptsOfThePage::Normalised { unpacking, .. } => unpacking,
            ScriptsOfThePage::PassedOver => UnpackingBound::NONE,
        };
        let work = ViewWork::unpacking_within(page.work(), unpacking);
        Self::charged_to(work, page, reading)
    }

    fn charged_to(work: ViewWork, page: Object<'o>, reading: &PageReading) -> Self {
        Self {
            page,
            next_chunk_at: 0,
            raw: Vec::new(),
            chunk: Vec::new(),
            style_text: Vec::new(),
            normaliser: PageNormaliser::new(
                reading.references,
                reading.content,
                &reading.script_tags,
                &work,
            ),
            open_script: None,
            scripts: Output::new(work.clone()),
            being_written: VecDeque::new(),
            scripts_of_the_page: reading.scripts,
            a_script_was_cut_by_the_decoding_allowance: false,
            a_script_was_left_out_for_its_memory: false,
            waiting_scripts_hold: 0,
            most_to_write_the_scripts_own_tokens: MostToWrite::default(),
            read_to_the_end: false,
            work,
            most_held_by_a_script: 0,
            place_in_a_script: PlaceInAScript::None,
            script_it_resumed_in: ScriptResumedIn::None,
            waiting_in_the_chunk: None,
        }
    }

    pub fn resumed_at(
        page: Object<'o>,
        reading: &PageReading,
        place: &ChunkPlace,
        made_for: View,
    ) -> Self {
        let scripts = match (&place.scripts, made_for, reading.scripts) {
            (
                ScriptsAtAPlace::GoOnWith(scripts),
                View::Scripts,
                ScriptsOfThePage::Normalised { unpacking, .. },
            ) => Some((scripts, unpacking)),
            _ => None,
        };
        let Some((scripts, unpacking)) = scripts else {
            let work = ViewWork::charged_to(page.work());
            let without_scripts =
                PageReading::passing_over_scripts(reading.references, reading.content);
            return Self {
                next_chunk_at: place.next_chunk_at,
                normaliser: place.normaliser.charged_to(&work),
                ..Self::charged_to(work, page, &without_scripts)
            };
        };
        let work = ViewWork::unpacking_on(page.work(), unpacking, scripts.unpacking);
        Self {
            next_chunk_at: place.next_chunk_at,
            normaliser: place.normaliser.charged_to(&work),
            scripts: scripts.output.charged_to(&work),
            script_it_resumed_in: scripts
                .behind_a_script
                .map_or(ScriptResumedIn::None, ScriptResumedIn::StillOpen),
            ..Self::charged_to(work, page, reading)
        }
    }

    pub fn place(&mut self) -> Option<ChunkPlace> {
        if !self.being_written.is_empty() || self.waiting_in_the_chunk.is_some() {
            return None;
        }
        let scripts = if self.open_script.is_some() {
            self.place_in_a_script = PlaceInAScript::AwaitsItsEnd;
            ScriptsAtAPlace::AwaitTheEndOfTheOpenOne {
                made_before: self.scripts.let_go(),
            }
        } else {
            self.place_in_a_script = PlaceInAScript::None;
            ScriptsAtAPlace::GoOnWith(ScriptsMade {
                output: self.scripts.clone(),
                unpacking: self.work.unpacking_so_far(),
                behind_a_script: None,
            })
        };
        Some(ChunkPlace {
            next_chunk_at: self.next_chunk_at,
            normaliser: self.normaliser.clone(),
            scripts,
        })
    }

    pub fn scripts_behind_the_awaited_script(&mut self) -> Option<ScriptsMade> {
        match std::mem::take(&mut self.place_in_a_script) {
            PlaceInAScript::GoesOnWith(scripts) => Some(scripts),
            waiting => {
                self.place_in_a_script = waiting;
                None
            }
        }
    }

    pub const fn next_chunk_at(&self) -> u64 {
        self.next_chunk_at
    }

    pub fn bytes_a_place_holds(&self) -> u64 {
        as_offset(
            self.normaliser
                .bytes_a_place_holds()
                .saturating_add(self.scripts.bytes_a_place_holds()),
        )
    }

    pub fn most_bytes_held(&self, view: View) -> u64 {
        let of_the_scripts = match view {
            View::Scripts => self
                .most_held_by_a_script
                .saturating_add(as_offset(self.scripts.bytes_held())),
            View::WithoutComments | View::WithoutTags => 0,
        };
        as_offset(
            self.normaliser
                .bytes_held()
                .saturating_add(self.raw.capacity())
                .saturating_add(self.chunk.capacity())
                .saturating_add(self.style_text.capacity()),
        )
        .saturating_add(of_the_scripts)
    }

    pub fn ready(&self) -> Ready {
        if self.is_finished() {
            Ready::Every
        } else {
            Ready::Settled
        }
    }

    pub fn let_go_of_what_is(&mut self, ready: Ready) {
        for every in View::ALL {
            self.output(every).let_go_of(ready);
        }
        self.data_uri_files().let_go();
    }

    pub fn for_its_links(
        page: Object<'o>,
        references: CharacterReferences,
        content: ContentBeingScanned,
    ) -> Self {
        let reading = PageReading::passing_over_scripts(references, content);
        let mut chunks = Self::new(page, &reading);
        chunks.normaliser =
            PageNormaliser::new(references, content, &ScriptTagMemory::NONE, &chunks.work)
                .noting_its_links();
        chunks
    }

    pub fn link_events(&mut self) -> Vec<LinkEvent> {
        self.normaliser.link_events().collect()
    }

    pub fn text_of_the_chunk(&self) -> &[u8] {
        &self.chunk
    }

    pub fn output(&mut self, view: View) -> &mut Output {
        match self.normaliser.output(view) {
            Some(output) => output,
            None => &mut self.scripts,
        }
    }

    pub const fn data_uri_files(&mut self) -> &mut DataUriFiles {
        self.normaliser.data_uri_files()
    }

    pub const fn data_uris_opened(&self) -> u64 {
        self.normaliser.data_uris_opened()
    }

    pub fn style_text(&self) -> &[u8] {
        &self.style_text
    }

    pub fn charge_keeping_the_style_text(&self) {
        self.work
            .take(PageStep::ViewByteWritten, self.style_text.len());
    }

    pub const fn stopped_at_a_style_end(&self) -> bool {
        self.normaliser.stopped_at_a_style_end()
    }

    pub const fn a_script_was_cut_by_the_decoding_allowance(&self) -> bool {
        self.a_script_was_cut_by_the_decoding_allowance
    }

    pub const fn a_script_was_left_out_for_its_memory(&self) -> bool {
        self.a_script_was_left_out_for_its_memory
    }

    pub const fn a_script_tag_was_cut_for_its_memory(&self) -> bool {
        self.normaliser.a_script_tag_was_cut_for_its_memory()
    }

    pub fn give_back_its_buffers(&mut self) {
        self.raw = Vec::new();
        self.chunk = Vec::new();
        self.style_text = Vec::new();
        self.scripts.give_back_its_buffer();
        self.normaliser.give_back_its_buffers();
    }

    pub fn unpacking_was_stopped(&self) -> bool {
        self.work.unpacking_was_stopped()
    }

    pub fn spent_on_unpacking(&self) -> u64 {
        self.work.spent_on_unpacking()
    }

    pub const fn most_to_write_the_scripts_own_tokens(&self) -> MostToWrite {
        self.most_to_write_the_scripts_own_tokens
    }

    pub fn left_to_read(&self) -> u64 {
        self.page.length().saturating_sub(self.next_chunk_at)
    }

    pub fn is_finished(&self) -> bool {
        self.read_to_the_end && self.being_written.is_empty()
    }

    pub fn normalise_a_chunk(&mut self, reread: Reread) -> Result<bool, InputError> {
        let normalised = self.normalise_the_next(reread)?;
        self.work.paid()?;
        Ok(normalised)
    }

    fn normalise_the_next(&mut self, reread: Reread) -> Result<bool, InputError> {
        if self.is_finished() {
            return Ok(false);
        }
        self.style_text.clear();
        if let Some(place) = self.waiting_in_the_chunk.take() {
            self.go_on_in_the_chunk_from(place);
            return Ok(true);
        }
        if let Some(script) = self.being_written.front_mut() {
            if script.writer.write_a_piece(&mut self.scripts) == Written::Whole
                && let Some(written) = self.being_written.pop_front()
            {
                self.waiting_scripts_hold = self.waiting_scripts_hold.saturating_sub(written.held);
                self.count_the_most_of(&written);
                self.go_on_with_the_scripts_once_the_awaited_one_is_written();
            }
            return Ok(true);
        }
        self.let_the_open_script_hold_what_the_written_ones_held();
        if let ScriptResumedIn::Ended(_) = self.script_it_resumed_in {
            self.script_it_resumed_in = ScriptResumedIn::None;
        }
        if !self.read_a_chunk(reread)? {
            self.chunk.clear();
            self.normaliser.finish();
            self.finish_the_open_script();
            self.read_to_the_end = true;
            return Ok(true);
        }
        let script_text_from = self
            .open_script
            .as_ref()
            .filter(|open| open.text_started)
            .map(|_| 0usize);
        let leading_whitespace = self
            .chunk
            .iter()
            .take_while(|&&byte| is_whitespace(byte))
            .count();
        self.normaliser.start_a_chunk();
        self.normalise_the_chunk_from(PlaceInTheText {
            at: leading_whitespace,
            script_text_from,
            leading_whitespace,
        });
        Ok(true)
    }

    fn go_on_in_the_chunk_from(&mut self, place: PlaceInTheText) {
        if let ScriptResumedIn::Ended(LeftByAScript::Written(_)) = self.script_it_resumed_in {
            self.script_it_resumed_in = ScriptResumedIn::None;
        }
        self.normaliser.write_more_of_the_rewritten_tag();
        if self.normaliser.a_script_tag_is_being_rewritten() {
            self.waiting_in_the_chunk = Some(place);
        } else {
            self.normalise_the_chunk_from(place);
        }
    }

    fn normalise_the_chunk_from(&mut self, place: PlaceInTheText) {
        let PlaceInTheText {
            mut at,
            mut script_text_from,
            leading_whitespace,
        } = place;
        let mut stepped = 0usize;
        while let Some(&byte) = self.chunk.get(at) {
            let rest = self.chunk.get(at..).unwrap_or_default();
            let plain_text = self.normaliser.normalise_plain_text(rest);
            if plain_text > 0 {
                let edges = self.normaliser.take_script_edges();
                self.follow_script_edges(edges, at, &mut script_text_from);
                at = at.saturating_add(plain_text);
                continue;
            }
            let in_hand = if self.normaliser.reads_data_uri_bytes_as_they_are() {
                self.normaliser.normalise_byte_at(byte, at)
            } else {
                match byte {
                    b'\r' => ByteInHand::Normalised,
                    b'\n' => self.normaliser.normalise_byte_at(b' ', at),
                    _ => self.normaliser.normalise_byte_at(byte, at),
                }
            };
            let edges = self.normaliser.take_script_edges();
            self.follow_script_edges(edges, at, &mut script_text_from);
            if in_hand == ByteInHand::BehindATagBeingRewritten {
                self.work.take(PageStep::PageByteStepped, stepped);
                self.waiting_in_the_chunk = Some(PlaceInTheText {
                    at,
                    script_text_from,
                    leading_whitespace,
                });
                return;
            }
            stepped = stepped.saturating_add(1);
            if self.normaliser.stopped_at_a_style_end() {
                self.keep_the_style_text(leading_whitespace);
                self.normaliser.finish();
                self.finish_the_open_script();
                self.read_to_the_end = true;
                return;
            }
            at = at.saturating_add(1);
        }
        self.work.take(PageStep::PageByteStepped, stepped);
        self.normaliser.end_a_chunk(self.chunk.len());
        self.keep_the_style_text(leading_whitespace);
        if let (Some(from), Some(open)) = (script_text_from, self.open_script.as_mut()) {
            open.script.read(self.chunk.get(from..).unwrap_or_default());
        }
    }

    fn keep_the_style_text(&mut self, leading_whitespace: usize) {
        for span in self.normaliser.style_spans() {
            for (at, &byte) in self
                .chunk
                .iter()
                .enumerate()
                .take(span.end)
                .skip(span.start)
            {
                let read = if byte == b'\n' && at >= leading_whitespace {
                    b' '
                } else {
                    byte
                };
                self.style_text.push(read);
            }
        }
    }

    fn follow_script_edges(
        &mut self,
        edges: ScriptEdges,
        at: usize,
        script_text_from: &mut Option<usize>,
    ) {
        if let ScriptResumedIn::StillOpen(left) = self.script_it_resumed_in {
            if edges.closed {
                self.script_it_resumed_in = ScriptResumedIn::Ended(left);
            }
            return;
        }
        if let ScriptsOfThePage::Normalised { bounds, .. } = self.scripts_of_the_page
            && edges.opened
            && self.open_script.is_none()
        {
            self.work.take(PageStep::ScriptStarted, 1);
            let bounds = self.within_what_the_waiting_scripts_leave(bounds);
            self.open_script = Some(OpenScript {
                script: Script::new(bounds, self.work.clone()),
                text_started: false,
            });
        }
        if edges.text_starts
            && let Some(open) = self.open_script.as_mut()
            && !open.text_started
        {
            open.text_started = true;
            *script_text_from = Some(at);
        }
        if edges.closed {
            if let (Some(from), Some(open)) = (script_text_from.take(), self.open_script.as_mut()) {
                open.script
                    .read(self.chunk.get(from..at).unwrap_or_default());
            }
            self.finish_the_open_script();
        }
    }

    fn finish_the_open_script(&mut self) {
        if let Some(open) = self.open_script.take() {
            let end = open.script.finish();
            let unpacking = self.work.unpacking_so_far();
            let left = match end {
                ScriptEnd::Finished(finished) => {
                    self.count_what_a_script_held(finished.most_held);
                    self.write_the_script(finished)
                }
                ScriptEnd::LeftOutForItsMemory {
                    most_to_write_its_own_tokens,
                    most_held,
                } => {
                    self.a_script_was_left_out_for_its_memory = true;
                    self.count_what_a_script_held(most_held);
                    self.count_the_most(most_to_write_its_own_tokens.unwrap_or_default());
                    self.written_since_the_chunk_was_read()
                }
            };
            if matches!(self.place_in_a_script, PlaceInAScript::AwaitsItsEnd) {
                self.place_in_a_script = match left {
                    LeftByAScript::HeldUntilWritten(_) => {
                        PlaceInAScript::AwaitsItsLastPiece(unpacking, left)
                    }
                    LeftByAScript::Written(_) => self.gone_on_with(unpacking, left),
                };
            }
        }
    }

    fn count_what_a_script_held(&mut self, most_held: u64) {
        self.most_held_by_a_script = self
            .most_held_by_a_script
            .max(self.waiting_scripts_hold.saturating_add(most_held));
    }

    fn written_since_the_chunk_was_read(&self) -> LeftByAScript {
        LeftByAScript::Written(self.scripts.ready(Ready::Settled).len())
    }

    fn go_on_with_the_scripts_once_the_awaited_one_is_written(&mut self) {
        if let PlaceInAScript::AwaitsItsLastPiece(unpacking, left) = self.place_in_a_script {
            self.place_in_a_script = self.gone_on_with(unpacking, left);
        }
    }

    fn gone_on_with(&self, unpacking: UnpackingSoFar, left: LeftByAScript) -> PlaceInAScript {
        PlaceInAScript::GoesOnWith(ScriptsMade {
            output: self.scripts.once_what_is_settled_is_let_go(),
            unpacking,
            behind_a_script: Some(left),
        })
    }

    fn write_the_script(&mut self, mut finished: Box<FinishedScript>) -> LeftByAScript {
        self.a_script_was_cut_by_the_decoding_allowance |= finished.cut_by_the_decoding_allowance;
        if self.a_script_must_wait()
            || finished.writer.write_a_piece(&mut self.scripts) == Written::InPart
        {
            let held = finished.held;
            self.waiting_scripts_hold = self.waiting_scripts_hold.saturating_add(held);
            self.being_written.push_back(finished);
            LeftByAScript::HeldUntilWritten(held)
        } else {
            self.count_the_most_of(&finished);
            self.written_since_the_chunk_was_read()
        }
    }

    fn a_script_must_wait(&self) -> bool {
        let written_before_it_resumed = match self.script_it_resumed_in {
            ScriptResumedIn::Ended(LeftByAScript::HeldUntilWritten(_)) => return true,
            ScriptResumedIn::Ended(LeftByAScript::Written(written)) => written,
            ScriptResumedIn::StillOpen(_) | ScriptResumedIn::None => 0,
        };
        !self.being_written.is_empty()
            || self
                .scripts
                .ready(Ready::Every)
                .len()
                .saturating_add(written_before_it_resumed)
                >= SCRIPTS_WRITTEN_IN_ONE_CHUNK
    }

    fn count_the_most_of(&mut self, written: &FinishedScript) {
        let most = written.most_to_write_its_own_tokens.unwrap_or(MostToWrite {
            instructions_beside_the_bytes: 0,
            bytes: written.writer.bytes_written(),
        });
        self.count_the_most(most);
    }

    const fn count_the_most(&mut self, most: MostToWrite) {
        self.most_to_write_the_scripts_own_tokens =
            self.most_to_write_the_scripts_own_tokens.and(most);
    }

    const fn within_what_the_waiting_scripts_leave(&self, bounds: ScriptBounds) -> ScriptBounds {
        let held_before_it_resumed = match self.script_it_resumed_in {
            ScriptResumedIn::Ended(LeftByAScript::HeldUntilWritten(held)) => held,
            _ => 0,
        };
        ScriptBounds {
            most_held: match bounds.most_held {
                Some(most) => Some(
                    most.saturating_sub(self.waiting_scripts_hold)
                        .saturating_sub(held_before_it_resumed),
                ),
                None => None,
            },
            ..bounds
        }
    }

    fn let_the_open_script_hold_what_the_written_ones_held(&mut self) {
        if let (ScriptsOfThePage::Normalised { bounds, .. }, Some(open)) =
            (self.scripts_of_the_page, self.open_script.as_mut())
        {
            open.script.most_held = bounds.most_held;
        }
    }

    fn read_a_chunk(&mut self, reread: Reread) -> Result<bool, InputError> {
        let at = self.next_chunk_at;
        let left = self.page.length().saturating_sub(at);
        if left == 0 {
            return Ok(false);
        }
        self.chunk.clear();
        let mut read_to = at;
        let mut read_at_once = 0usize;
        while self.chunk.len() < LONGEST_CHUNK && read_to < self.page.length() {
            let wanted = LONGEST_CHUNK.saturating_sub(self.chunk.len());
            read_at_once = read_at_once.saturating_mul(2).clamp(wanted, LONGEST_CHUNK);
            if read_to > at {
                read_at_once = read_at_once.max(FEWEST_BYTES_READ_TO_FILL_A_CHUNK);
            }
            let take = usize::try_from(self.page.length().saturating_sub(read_to))
                .unwrap_or(usize::MAX)
                .min(read_at_once);
            self.raw.resize(take, 0);
            match reread {
                Reread::No => self.page.read_at(read_to, &mut self.raw)?,
                Reread::Yes => self.page.read_again_at(read_to, &mut self.raw)?,
            }
            self.work.take(PageStep::PageRead, 1);
            self.work.take(PageStep::PageByteRead, take);
            read_to = read_to.saturating_add(as_offset(self.fill_the_chunk()));
        }
        let cut_off = if read_to < self.page.length() {
            let mut next = [0u8; 1];
            self.work.take(PageStep::PageRead, 1);
            self.page.read_again_at(read_to, &mut next)?;
            if next.iter().any(|&byte| is_whitespace(byte)) {
                0
            } else {
                self.cut_back_to_the_last_whitespace()
            }
        } else {
            0
        };
        self.next_chunk_at = read_to.saturating_sub(as_offset(cut_off));
        Ok(true)
    }

    fn fill_the_chunk(&mut self) -> usize {
        for (index, &byte) in self.raw.iter().enumerate() {
            if self.chunk.len() >= LONGEST_CHUNK {
                return index;
            }
            if byte != 0 {
                self.chunk.push(byte);
            }
        }
        self.raw.len()
    }

    fn cut_back_to_the_last_whitespace(&mut self) -> usize {
        let last_whitespace = self
            .chunk
            .iter()
            .enumerate()
            .skip(1)
            .rev()
            .find(|(_, byte)| is_whitespace(**byte))
            .map(|(index, _)| index);
        let Some(kept) = last_whitespace.map(|index| index.saturating_add(1)) else {
            return 0;
        };
        let cut_off = self.chunk.len().saturating_sub(kept);
        self.chunk.truncate(kept);
        cut_off
    }
}

fn as_offset(length: usize) -> u64 {
    u64::try_from(length).unwrap_or(u64::MAX)
}
