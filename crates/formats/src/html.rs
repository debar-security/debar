mod entities;
mod output;
mod page_chunks;
mod page_normaliser;
mod script_decoders;
mod script_escapes;
mod script_normaliser;
mod script_numbers;
mod script_scopes;
mod script_token_list;
mod script_tokeniser;
mod script_tokens;
mod script_writer;

use std::cell::RefCell;

use debar_image::ObjectKind;
use debar_platform::input::{InputError, ObjectBytes};

use crate::context::{ModuleContext, PartOutcome};
use crate::html::output::Output;
use crate::html::page_chunks::{PageInChunks, Reread};
use crate::html::page_normaliser::View;
use crate::limits::Limit;
use crate::module::{
    FormatModule, ModuleError, ModuleOutput, Part, PartBytes, PartRole, PartSource, Stage,
};
use crate::object::{Object, Regenerable};

pub struct HtmlPages;

pub static HTML_PAGES: HtmlPages = HtmlPages;

const PAGE_KINDS: [ObjectKind; 1] = [ObjectKind::Html];

impl FormatModule for HtmlPages {
    fn kinds(&self) -> &[ObjectKind] {
        &PAGE_KINDS
    }

    fn stage(&self) -> Stage {
        Stage::BeforeOwnBytes
    }

    fn open<'o>(
        &self,
        object: Object<'o>,
        context: &mut ModuleContext,
    ) -> Result<Box<dyn PartSource<'o> + 'o>, ModuleError> {
        if exceeds(object.length(), context.largest_page_normalised()) {
            return Ok(Box::new(PageViews::Finished));
        }
        Ok(Box::new(PageViews::Pending(object)))
    }
}

fn exceeds(length: u64, largest: Option<u64>) -> bool {
    largest.is_some_and(|largest| length > largest)
}

enum PageViews<'o> {
    Pending(Object<'o>),
    WithoutTagsNext(Object<'o>, Box<LaterViews>),
    ScriptsAsAPageNext(Object<'o>, NormalisedView),
    ScriptsAsTextNext(Object<'o>, NormalisedView),
    Finished,
}

struct LaterViews {
    without_tags: NormalisedView,
    scripts: NormalisedView,
}

enum NormalisedView {
    Held(Vec<u8>),
    Measured(u64),
}

impl NormalisedView {
    const fn is_empty(&self) -> bool {
        match self {
            Self::Held(bytes) => bytes.is_empty(),
            Self::Measured(length) => *length == 0,
        }
    }
}

impl<'o> PartSource<'o> for PageViews<'o> {
    fn next(
        &mut self,
        context: &mut ModuleContext,
    ) -> Result<Option<ModuleOutput<'o>>, ModuleError> {
        match std::mem::replace(self, PageViews::Finished) {
            PageViews::Pending(page) => {
                let views = normalise(
                    &page,
                    context.room_to_produce_a_part(),
                    context.most_decoded_script_bytes(),
                )?;
                if views.a_script_was_cut_by_the_decoding_allowance {
                    context.reached_silently(Limit::MostDecodedScriptBytes);
                }
                let part = view_part(
                    &page,
                    View::WithoutComments,
                    views.without_comments,
                    ObjectKind::Html,
                    context.most_decoded_script_bytes(),
                );
                let later = LaterViews {
                    without_tags: views.without_tags,
                    scripts: views.scripts,
                };
                *self = PageViews::WithoutTagsNext(page, Box::new(later));
                Ok(Some(part))
            }
            PageViews::WithoutTagsNext(page, later) => {
                if context.last_part() != Some(PartOutcome::Scanned) {
                    return Ok(None);
                }
                let LaterViews {
                    without_tags,
                    scripts,
                } = *later;
                *self = PageViews::ScriptsAsAPageNext(page.clone(), scripts);
                if exceeds(page.length(), context.largest_page_without_tags()) {
                    return self.next(context);
                }
                Ok(Some(view_part(
                    &page,
                    View::WithoutTags,
                    without_tags,
                    ObjectKind::Html,
                    context.most_decoded_script_bytes(),
                )))
            }
            PageViews::ScriptsAsAPageNext(page, scripts) => {
                if context.last_part() != Some(PartOutcome::Scanned) || scripts.is_empty() {
                    return Ok(None);
                }
                let first_pass = match &scripts {
                    NormalisedView::Held(bytes) => NormalisedView::Held(bytes.clone()),
                    NormalisedView::Measured(length) => NormalisedView::Measured(*length),
                };
                *self = PageViews::ScriptsAsTextNext(page.clone(), scripts);
                Ok(Some(view_part(
                    &page,
                    View::Scripts,
                    first_pass,
                    ObjectKind::Html,
                    context.most_decoded_script_bytes(),
                )))
            }
            PageViews::ScriptsAsTextNext(page, scripts) => {
                if context.last_part() != Some(PartOutcome::Scanned) {
                    return Ok(None);
                }
                Ok(Some(view_part(
                    &page,
                    View::Scripts,
                    scripts,
                    ObjectKind::Text,
                    context.most_decoded_script_bytes(),
                )))
            }
            PageViews::Finished => Ok(None),
        }
    }
}

fn view_part<'o>(
    page: &Object<'o>,
    view: View,
    normalised: NormalisedView,
    matched_as: ObjectKind,
    decoding_allowance: Option<u64>,
) -> ModuleOutput<'o> {
    let bytes = match normalised {
        NormalisedView::Held(bytes) => PartBytes::Produced(bytes),
        NormalisedView::Measured(length) => PartBytes::Regenerable(Box::new(Regenerated::new(
            page.clone(),
            view,
            length,
            decoding_allowance,
        ))),
    };
    ModuleOutput::Part(Part {
        bytes,
        role: PartRole::View { matched_as },
    })
}

struct PageNormalised {
    without_comments: NormalisedView,
    without_tags: NormalisedView,
    scripts: NormalisedView,
    a_script_was_cut_by_the_decoding_allowance: bool,
}

fn normalise(
    page: &Object<'_>,
    most_held: u64,
    decoding_allowance: Option<u64>,
) -> Result<PageNormalised, InputError> {
    let mut chunks = PageInChunks::new(
        page.clone(),
        Output::kept(),
        Output::kept(),
        Output::kept(),
        decoding_allowance,
    );
    let most_held = usize::try_from(most_held).unwrap_or(usize::MAX);
    let expected = usize::try_from(page.length())
        .unwrap_or(usize::MAX)
        .min(most_held.checked_div(2).unwrap_or(0));
    chunks.output(View::WithoutComments).reserve(expected);
    chunks.output(View::WithoutTags).reserve(expected);
    while chunks.normalise_a_chunk(Reread::No)? {
        let held_without_comments = chunks.output(View::WithoutComments).held_length();
        let held_without_tags = chunks.output(View::WithoutTags).held_length();
        let held_scripts_twice = chunks.output(View::Scripts).held_length().saturating_mul(2);
        let held_page_views = held_without_comments.saturating_add(held_without_tags);
        if held_page_views.saturating_add(held_scripts_twice) > most_held {
            chunks.output(View::Scripts).stop_keeping();
        }
        if held_page_views > most_held {
            chunks.output(View::WithoutTags).stop_keeping();
        }
        if held_without_comments > most_held {
            chunks.output(View::WithoutComments).stop_keeping();
        }
        for view in View::ALL {
            chunks.output(view).let_go_of_settled_bytes();
        }
    }
    Ok(PageNormalised {
        a_script_was_cut_by_the_decoding_allowance: chunks
            .a_script_was_cut_by_the_decoding_allowance(),
        without_comments: finished_view(chunks.output(View::WithoutComments)),
        without_tags: finished_view(chunks.output(View::WithoutTags)),
        scripts: finished_view(chunks.output(View::Scripts)),
    })
}

fn finished_view(output: &mut Output) -> NormalisedView {
    if output.is_kept() {
        NormalisedView::Held(output.take_all())
    } else {
        NormalisedView::Measured(output.length())
    }
}

struct Regenerated<'o> {
    page: Object<'o>,
    view: View,
    length: u64,
    decoding_allowance: Option<u64>,
    reading: RefCell<Option<Reading<'o>>>,
}

impl<'o> Regenerated<'o> {
    fn new(page: Object<'o>, view: View, length: u64, decoding_allowance: Option<u64>) -> Self {
        let reading = RefCell::new(Some(Reading::from_the_start(&page, decoding_allowance)));
        Self {
            page,
            view,
            length,
            decoding_allowance,
            reading,
        }
    }
}

impl ObjectBytes for Regenerated<'_> {
    fn length(&self) -> u64 {
        self.length
    }

    fn start_over(&self) {
        *self.reading.borrow_mut() = Some(self.reading_from_the_start());
    }

    fn read_at(&self, offset: u64, into: &mut [u8]) -> Result<(), InputError> {
        let wanted = into.length();
        let beyond_the_end = |at: u64, wanted: u64| InputError::BeyondTheEnd {
            offset: at,
            wanted,
            length: self.length,
        };
        if offset
            .checked_add(wanted)
            .is_none_or(|end| end > self.length)
        {
            return Err(beyond_the_end(offset, wanted));
        }
        let mut held = self.reading.borrow_mut();
        if held
            .as_ref()
            .is_some_and(|reading| offset < reading.window_start)
        {
            *held = None;
        }
        let reading = held.get_or_insert_with(|| self.reading_from_the_start());
        let mut filled = 0usize;
        while let Some(rest) = into.get_mut(filled..).filter(|rest| !rest.is_empty()) {
            let at = offset.saturating_add(rest_offset(filled));
            let copied = reading.copy_from(self.view, at, rest)?;
            if copied == 0 {
                return Err(beyond_the_end(at, rest.length()));
            }
            filled = filled.saturating_add(copied);
        }
        Ok(())
    }
}

impl Regenerable for Regenerated<'_> {
    fn release_reading_state(&self) {
        *self.reading.borrow_mut() = None;
    }
}

impl<'o> Regenerated<'o> {
    fn reading_from_the_start(&self) -> Reading<'o> {
        Reading::from_the_start(&self.page, self.decoding_allowance)
    }
}

fn rest_offset(filled: usize) -> u64 {
    u64::try_from(filled).unwrap_or(u64::MAX)
}

struct Reading<'o> {
    chunks: PageInChunks<'o>,
    window: Vec<u8>,
    window_start: u64,
}

impl<'o> Reading<'o> {
    fn from_the_start(page: &Object<'o>, decoding_allowance: Option<u64>) -> Self {
        Self {
            chunks: PageInChunks::new(
                page.clone(),
                Output::kept(),
                Output::kept(),
                Output::kept(),
                decoding_allowance,
            ),
            window: Vec::new(),
            window_start: 0,
        }
    }

    fn copy_from(&mut self, view: View, at: u64, into: &mut [u8]) -> Result<usize, InputError> {
        loop {
            let window_end = self
                .window_start
                .saturating_add(rest_offset(self.window.len()));
            if at < window_end {
                let skip = usize::try_from(at.saturating_sub(self.window_start)).unwrap_or(0);
                let available = self.window.get(skip..).unwrap_or_default();
                let copied = available.len().min(into.len());
                if let (Some(to), Some(from)) = (into.get_mut(..copied), available.get(..copied)) {
                    to.copy_from_slice(from);
                }
                return Ok(copied);
            }
            self.window_start = window_end;
            self.window.clear();
            loop {
                let more = self.chunks.normalise_a_chunk(Reread::Yes)?;
                for other in View::ALL.into_iter().filter(|other| *other != view) {
                    self.chunks.output(other).take_all();
                }
                self.window = if self.chunks.is_finished() {
                    self.chunks.output(view).take_all()
                } else {
                    self.chunks.output(view).take_settled()
                };
                if !self.window.is_empty() {
                    break;
                }
                if !more {
                    return Ok(0);
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use super::*;

    fn page() -> Vec<u8> {
        let mut page = b"<html>".to_vec();
        for index in 0..20_000u32 {
            page.extend_from_slice(
                format!("<P class='C{index}'>Word {index} &amp; caf\u{e9} <!-- x --> </p><script>var v{index} = 'S{index}';</script>\n")
                    .as_bytes(),
            );
        }
        page
    }

    fn read_whole(view: &dyn ObjectBytes) -> Vec<u8> {
        let mut bytes = vec![0u8; usize::try_from(view.length()).unwrap()];
        view.read_at(0, &mut bytes).unwrap();
        bytes
    }

    fn held(normalised: NormalisedView) -> Vec<u8> {
        match normalised {
            NormalisedView::Held(bytes) => bytes,
            NormalisedView::Measured(_) => Vec::new(),
        }
    }

    #[test]
    fn regenerated_views_read_as_the_held_views_do() {
        let page = Object::held(page(), debar_matching::WorkMeter::unlimited());
        let held_views = normalise(&page, u64::MAX, None).unwrap();
        let measured_views = normalise(&page, 10, None).unwrap();
        for (view, held_view, measured) in [
            (
                View::WithoutComments,
                held(held_views.without_comments),
                measured_views.without_comments,
            ),
            (
                View::WithoutTags,
                held(held_views.without_tags),
                measured_views.without_tags,
            ),
            (
                View::Scripts,
                held(held_views.scripts),
                measured_views.scripts,
            ),
        ] {
            let NormalisedView::Measured(length) = measured else {
                panic!("a view beyond the room is measured");
            };
            let regenerated = Regenerated::new(page.clone(), view, length, None);
            assert_eq!(read_whole(&regenerated), held_view);
            let mut early = [0u8; 16];
            regenerated.read_at(5, &mut early).unwrap();
            assert_eq!(Some(early.as_slice()), held_view.get(5..21));
        }
    }

    #[test]
    fn the_page_without_tags_is_held_only_when_both_views_fit_the_room() {
        let page = Object::held(
            b"<html><b>some words</b> and more words".to_vec(),
            debar_matching::WorkMeter::unlimited(),
        );
        let views = normalise(&page, 40, None).unwrap();
        assert!(matches!(views.without_comments, NormalisedView::Held(_)));
        assert!(matches!(views.without_tags, NormalisedView::Measured(_)));
    }
}
