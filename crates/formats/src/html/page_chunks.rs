use debar_platform::input::{InputError, ObjectBytes};

use crate::context::{CharacterReferences, ContentBeingScanned, PageReading};
use crate::html::data_uri_files::DataUriFiles;
use crate::html::links::LinkEvent;
use crate::html::output::{Output, Ready};
use crate::html::page_normaliser::{PageNormaliser, ScriptEdges, View, is_whitespace};
use crate::html::script_normaliser::Script;
use crate::object::Object;

const LONGEST_CHUNK: usize = 8191;

#[derive(Clone, Copy)]
pub enum Reread {
    No,
    Yes,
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
    decoding_allowance: Option<u64>,
    reads_scripts: bool,
    a_script_was_cut_by_the_decoding_allowance: bool,
    most_bytes_held_by_a_script: usize,
    bytes_read_one_by_one: u64,
    script_bytes_read: u64,
    script_bytes_decoded: u64,
    places_in_a_script: PlacesInAScript,
    finished: bool,
}

pub struct ChunkPlace {
    next_chunk_at: u64,
    normaliser: PageNormaliser,
    scripts: Output,
    awaits_the_end_of_a_script: bool,
}

impl ChunkPlace {
    pub const fn made_before(&self, view: View) -> u64 {
        match self.normaliser.made_before(view) {
            Some(made) => made,
            None => self.scripts.let_go(),
        }
    }

    pub const fn awaits_the_end_of_a_script(&self) -> bool {
        self.awaits_the_end_of_a_script
    }

    pub fn goes_on_behind_the_open_script(&mut self, scripts: &Output) {
        self.awaits_the_end_of_a_script = false;
        self.scripts = scripts.clone();
    }
}

#[derive(Default)]
enum PlacesInAScript {
    #[default]
    None,
    AwaitItsEnd,
    GoOnBehindIt(Output),
}

struct OpenScript {
    script: Script,
    text_started: bool,
}

impl<'o> PageInChunks<'o> {
    pub fn new(
        page: Object<'o>,
        without_comments: Output,
        without_tags: Output,
        scripts: Output,
        reading: PageReading,
    ) -> Self {
        Self {
            page,
            next_chunk_at: 0,
            raw: Vec::new(),
            chunk: Vec::new(),
            style_text: Vec::new(),
            normaliser: PageNormaliser::new(
                without_comments,
                without_tags,
                reading.character_references,
            ),
            open_script: None,
            scripts,
            decoding_allowance: reading.most_decoded_script_bytes,
            reads_scripts: true,
            a_script_was_cut_by_the_decoding_allowance: false,
            most_bytes_held_by_a_script: 0,
            bytes_read_one_by_one: 0,
            script_bytes_read: 0,
            script_bytes_decoded: 0,
            places_in_a_script: PlacesInAScript::None,
            finished: false,
        }
    }

    pub fn over(page: Object<'o>, reading: PageReading) -> Self {
        Self::new(page, Output::new(), Output::new(), Output::new(), reading)
    }

    pub fn resumed_at(
        page: Object<'o>,
        reading: PageReading,
        place: &ChunkPlace,
        made_for: View,
    ) -> Self {
        Self {
            next_chunk_at: place.next_chunk_at,
            normaliser: place.normaliser.clone(),
            scripts: place.scripts.clone(),
            reads_scripts: made_for == View::Scripts,
            ..Self::over(page, reading)
        }
    }

    pub fn place(&mut self) -> ChunkPlace {
        self.places_in_a_script = if self.open_script.is_some() {
            PlacesInAScript::AwaitItsEnd
        } else {
            PlacesInAScript::None
        };
        ChunkPlace {
            next_chunk_at: self.next_chunk_at,
            normaliser: self.normaliser.clone(),
            scripts: self.scripts.clone(),
            awaits_the_end_of_a_script: self.open_script.is_some(),
        }
    }

    const fn places_await_the_end_of_a_script(&self) -> bool {
        matches!(self.places_in_a_script, PlacesInAScript::AwaitItsEnd)
    }

    pub fn scripts_behind_the_awaited_script(&mut self) -> Option<Output> {
        match std::mem::take(&mut self.places_in_a_script) {
            PlacesInAScript::GoOnBehindIt(scripts) => Some(scripts),
            waiting => {
                self.places_in_a_script = waiting;
                None
            }
        }
    }

    pub const fn bytes_read_one_by_one(&self) -> u64 {
        self.bytes_read_one_by_one
    }

    pub const fn script_bytes_read(&self) -> u64 {
        self.script_bytes_read
    }

    pub const fn script_bytes_decoded(&self) -> u64 {
        self.script_bytes_decoded
    }

    pub const fn is_finished(&self) -> bool {
        self.finished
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
                .most_bytes_held_by_a_script
                .saturating_add(self.scripts.bytes_held()),
            View::WithoutComments | View::WithoutTags => 0,
        };
        as_offset(
            self.normaliser
                .bytes_held()
                .saturating_add(self.raw.capacity())
                .saturating_add(self.chunk.capacity())
                .saturating_add(self.style_text.capacity())
                .saturating_add(of_the_scripts),
        )
    }

    pub const fn ready(&self) -> Ready {
        if self.finished {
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

    pub fn for_its_links(page: Object<'o>, character_references: CharacterReferences) -> Self {
        Self {
            normaliser: PageNormaliser::new(Output::new(), Output::new(), character_references)
                .noting_its_links(),
            reads_scripts: false,
            ..Self::new(
                page,
                Output::new(),
                Output::new(),
                Output::new(),
                PageReading {
                    content: ContentBeingScanned::Required,
                    most_decoded_script_bytes: None,
                    character_references,
                },
            )
        }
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

    pub const fn stopped_at_a_style_end(&self) -> bool {
        self.normaliser.stopped_at_a_style_end()
    }

    pub const fn a_script_was_cut_by_the_decoding_allowance(&self) -> bool {
        self.a_script_was_cut_by_the_decoding_allowance
    }

    pub fn left_to_read(&self) -> u64 {
        self.page.length().saturating_sub(self.next_chunk_at)
    }

    pub fn normalise_a_chunk(&mut self, reread: Reread) -> Result<bool, InputError> {
        if self.finished {
            return Ok(false);
        }
        self.style_text.clear();
        if !self.read_a_chunk(reread)? {
            self.chunk.clear();
            self.normaliser.finish();
            self.finish_the_open_script();
            self.finished = true;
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
            .take_while(|&&byte| is_whitespace(byte))
            .count();
        let mut at = leading_whitespace;
        self.normaliser.start_a_chunk();
        while let Some(&byte) = self.chunk.get(at) {
            let rest = self.chunk.get(at..).unwrap_or_default();
            let plain_text = self.normaliser.normalise_plain_text(rest);
            if plain_text > 0 {
                let edges = self.normaliser.take_script_edges();
                self.follow_script_edges(edges, at, &mut script_text_from);
                at = at.saturating_add(plain_text);
                continue;
            }
            self.bytes_read_one_by_one = self.bytes_read_one_by_one.saturating_add(1);
            if self.normaliser.reads_data_uri_bytes_as_they_are() {
                self.normaliser.normalise_byte_at(byte, at);
            } else {
                match byte {
                    b'\r' => {}
                    b'\n' => self.normaliser.normalise_byte_at(b' ', at),
                    _ => self.normaliser.normalise_byte_at(byte, at),
                }
            }
            let edges = self.normaliser.take_script_edges();
            self.follow_script_edges(edges, at, &mut script_text_from);
            if self.normaliser.stopped_at_a_style_end() {
                self.keep_the_style_text(leading_whitespace);
                self.normaliser.finish();
                self.finish_the_open_script();
                self.finished = true;
                return Ok(true);
            }
            at = at.saturating_add(1);
        }
        self.normaliser.end_a_chunk(self.chunk.len());
        self.keep_the_style_text(leading_whitespace);
        if let (Some(from), Some(open)) = (script_text_from, self.open_script.as_mut()) {
            let text = self.chunk.get(from..).unwrap_or_default();
            self.script_bytes_read = self.script_bytes_read.saturating_add(as_offset(text.len()));
            open.script.read(text);
        }
        Ok(true)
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
        if !self.reads_scripts {
            return;
        }
        if edges.opened && self.open_script.is_none() {
            self.open_script = Some(OpenScript {
                script: Script::new(self.decoding_allowance),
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
                let text = self.chunk.get(from..=at).unwrap_or_default();
                self.script_bytes_read =
                    self.script_bytes_read.saturating_add(as_offset(text.len()));
                open.script.read(text);
            }
            self.finish_the_open_script();
        }
    }

    fn finish_the_open_script(&mut self) {
        if let Some(open) = self.open_script.take() {
            let written_before = self.scripts.length() > 0;
            let finished = open.script.finish(written_before);
            self.script_bytes_decoded = self
                .script_bytes_decoded
                .saturating_add(finished.bytes_decoded);
            self.a_script_was_cut_by_the_decoding_allowance |=
                finished.cut_by_the_decoding_allowance;
            self.most_bytes_held_by_a_script = self
                .most_bytes_held_by_a_script
                .max(finished.most_bytes_held);
            self.scripts.write_all(&finished.written);
            if self.places_await_the_end_of_a_script() {
                self.places_in_a_script =
                    PlacesInAScript::GoOnBehindIt(self.scripts.once_what_is_settled_is_let_go());
            }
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
        while self.chunk.len() < LONGEST_CHUNK && read_to < self.page.length() {
            let wanted = LONGEST_CHUNK.saturating_sub(self.chunk.len());
            let take = usize::try_from(self.page.length().saturating_sub(read_to))
                .unwrap_or(usize::MAX)
                .min(wanted);
            self.raw.resize(take, 0);
            match reread {
                Reread::No => self.page.read_at(read_to, &mut self.raw)?,
                Reread::Yes => self.page.read_again_at(read_to, &mut self.raw)?,
            }
            read_to = read_to.saturating_add(as_offset(take));
            self.chunk
                .extend(self.raw.iter().copied().filter(|&byte| byte != 0));
        }
        let cut_off = if read_to < self.page.length() {
            let mut next = [0u8; 1];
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
