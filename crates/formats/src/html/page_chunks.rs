use std::collections::VecDeque;
use std::rc::Rc;

use debar_matching::PageStep;
use debar_platform::input::{InputError, ObjectBytes};

use crate::context::{CharacterReferences, ContentBeingScanned};
use crate::decoder_history::RoomLent;
use crate::html::data_uri_files::DataUriFiles;
use crate::html::links::LinkEvent;
use crate::html::output::{Output, Ready};
use crate::html::page_normaliser::{ByteGiven, PageNormaliser, ScriptEdges, View, is_whitespace};
use crate::html::script_normaliser::{FinishedScript, Script, ScriptBounds, ScriptEnd};
use crate::html::script_writer::Written;
use crate::html::tag_arguments::ScriptTagMemory;
pub use crate::html::text_in_chunks::Reread;
use crate::html::text_in_chunks::TextInChunks;
use crate::html::view_work::{MostToWrite, UnpackingBound, UnpackingSoFar, ViewWork};
use crate::object::Object;

const SCRIPTS_WRITTEN_IN_ONE_CHUNK: usize = 64 * 1024;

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
    chunks: TextInChunks,
    chunk: Vec<u8>,
    text_read_from: usize,
    whitespace_it_starts_with: usize,
    goes_on_in_the_chunk_from: Option<usize>,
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
            chunks: TextInChunks::from(0),
            chunk: Vec::new(),
            text_read_from: 0,
            whitespace_it_starts_with: 0,
            goes_on_in_the_chunk_from: None,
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
                chunks: TextInChunks::from(place.next_chunk_at),
                normaliser: place.normaliser.charged_to(&work),
                ..Self::charged_to(work, page, &without_scripts)
            };
        };
        let work = ViewWork::unpacking_on(page.work(), unpacking, scripts.unpacking);
        Self {
            chunks: TextInChunks::from(place.next_chunk_at),
            normaliser: place.normaliser.charged_to(&work),
            scripts: scripts.output.charged_to(&work),
            script_it_resumed_in: scripts
                .behind_a_script
                .map_or(ScriptResumedIn::None, ScriptResumedIn::StillOpen),
            ..Self::charged_to(work, page, reading)
        }
    }

    pub fn place(&mut self) -> Option<ChunkPlace> {
        if !self.being_written.is_empty() || self.goes_on_in_the_chunk_from.is_some() {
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
            next_chunk_at: self.chunks.next_at(),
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
        self.chunks.next_at()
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
                .saturating_add(self.chunks.bytes_held())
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

    pub const fn text_read_from(&self) -> usize {
        self.text_read_from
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
        self.chunks.give_back_its_buffer();
        if self.goes_on_in_the_chunk_from.is_none() {
            self.chunk = Vec::new();
        }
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
        self.page.length().saturating_sub(self.chunks.next_at())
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
        let goes_on_from = self.goes_on_in_the_chunk_from.take();
        self.text_read_from = goes_on_from.unwrap_or(0);
        if goes_on_from.is_some() {
            let read_again = self.chunk.len().saturating_sub(self.text_read_from);
            self.work.take(PageStep::PageByteRead, read_again);
            self.normaliser.go_on_in_the_chunk();
        } else if self
            .chunks
            .read_the_next_into(&mut self.chunk, &self.page, reread, &self.work)?
        {
            self.normaliser.start_a_chunk();
        } else {
            self.finish_where_the_page_is_read_to();
            return Ok(true);
        }
        let mut script_text_from = self
            .open_script
            .as_ref()
            .filter(|open| open.text_started)
            .map(|_| 0usize);
        let leading_whitespace = self
            .chunk
            .iter()
            .skip(self.text_read_from)
            .take_while(|&&byte| is_whitespace(byte))
            .count();
        if goes_on_from.is_none() {
            self.whitespace_it_starts_with = leading_whitespace;
        }
        let mut at = self.text_read_from.saturating_add(leading_whitespace);
        let mut stepped = 0usize;
        while let Some(&byte) = self.chunk.get(at) {
            if self.normaliser.reads_an_encoded_script() && byte != b'\r' {
                let read_from = at;
                at = self
                    .normaliser
                    .read_an_encoded_script_in(&mut self.chunk, at);
                let edges = self.normaliser.take_script_edges();
                self.follow_script_edges(edges, read_from, &mut script_text_from);
                continue;
            }
            let rest = self.chunk.get(at..).unwrap_or_default();
            let plain_text = self.normaliser.normalise_plain_text(rest);
            if plain_text > 0 {
                let edges = self.normaliser.take_script_edges();
                self.follow_script_edges(edges, at, &mut script_text_from);
                self.keep_line_ends_as_spaces_if_read_again(at, plain_text);
                at = at.saturating_add(plain_text);
                continue;
            }
            stepped = stepped.saturating_add(1);
            let given = if self.normaliser.reads_data_uri_bytes_as_they_are() {
                self.normaliser.normalise_byte_at(byte, at)
            } else {
                match byte {
                    b'\r' => ByteGiven::Consumed,
                    b'\n' => {
                        self.keep_line_ends_as_spaces_if_read_again(at, 1);
                        self.normaliser.normalise_byte_at(b' ', at)
                    }
                    _ => self.normaliser.normalise_byte_at(byte, at),
                }
            };
            let edges = self.normaliser.take_script_edges();
            self.follow_script_edges(edges, at, &mut script_text_from);
            if self.normaliser.stopped_at_a_style_end() {
                self.keep_the_style_text();
                self.finish_where_the_page_is_read_to();
                return Ok(true);
            }
            if given == ByteGiven::Consumed {
                at = at.saturating_add(1);
            }
        }
        self.work.take(PageStep::PageByteStepped, stepped);
        self.end_the_chunk(script_text_from);
        Ok(true)
    }

    fn end_the_chunk(&mut self, script_text_from: Option<usize>) {
        self.goes_on_in_the_chunk_from = self.normaliser.end_a_chunk(self.chunk.len());
        self.keep_the_style_text();
        if let (Some(from), Some(open)) = (script_text_from, self.open_script.as_mut()) {
            open.script.read(self.chunk.get(from..).unwrap_or_default());
        }
        if let (Some(_), Some(open)) = (self.goes_on_in_the_chunk_from, self.open_script.as_mut()) {
            open.text_started = true;
        }
        if self.normaliser.stopped_at_a_style_end() {
            self.finish_where_the_page_is_read_to();
        }
    }

    fn finish_where_the_page_is_read_to(&mut self) {
        self.normaliser.finish();
        self.finish_the_open_script();
        self.read_to_the_end = true;
    }

    fn keep_line_ends_as_spaces_if_read_again(&mut self, at: usize, bytes: usize) {
        if !self.normaliser.reads_the_chunk_again() {
            return;
        }
        for byte in self.chunk.iter_mut().skip(at).take(bytes) {
            if *byte == b'\n' {
                *byte = b' ';
            }
        }
    }

    fn keep_the_style_text(&mut self) {
        for span in self.normaliser.style_spans() {
            for (at, &byte) in self
                .chunk
                .iter()
                .enumerate()
                .take(span.end)
                .skip(span.start)
            {
                let read = if byte == b'\n' && at >= self.whitespace_it_starts_with {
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
}

fn as_offset(length: usize) -> u64 {
    u64::try_from(length).unwrap_or(u64::MAX)
}
