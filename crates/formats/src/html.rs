mod data_uri_files;
mod data_uris;
mod entities;
mod growing;
mod kept_text;
mod name_table;
mod narrowed_page;
mod output;
mod page_chunks;
mod page_normaliser;
mod script_decoders;
mod script_escapes;
mod script_memory;
mod script_normaliser;
mod script_numbers;
mod script_scopes;
mod script_token_list;
mod script_token_search;
mod script_tokeniser;
mod script_tokens;
mod script_writer;
mod style_images;
mod style_text;
mod view_work;

use std::rc::Rc;

use debar_image::ObjectKind;
use debar_platform::input::{FileChange, InputError, ObjectBytes};

use crate::byte_store::{Production, write_within};
use crate::context::{ModuleContext, PartOutcome, ViewSizeBound};
use crate::facts::{Fact, Unsupported};
use crate::held_bytes::{ChargedRoom, HeldPieces, Pieces};
use crate::html::data_uris::DataUrisOfAPage;
use crate::html::narrowed_page::NarrowedPage;
pub use crate::html::narrowed_page::narrowed_unit;
use crate::html::output::Ready;
use crate::html::page_chunks::{
    OnceTheShareIsSpent, PageInChunks, Reread, ScriptsMade, ScriptsOfThePage,
};
use crate::html::page_normaliser::View;
pub(crate) use crate::html::script_normaliser::ScriptBounds;
use crate::html::style_images::{StyleDataWatch, StyleImages, StyleSearch};
use crate::html::view_work::ShareOfTheWork;
use crate::limits::Limit;
use crate::module::{
    FormatModule, ModuleError, ModuleOutput, Part, PartBytes, PartRole, PartSource, Stage,
};
use crate::object::Object;

pub struct HtmlPages {
    kinds: [ObjectKind; 1],
    written_in: UnitsOfThePage,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum UnitsOfThePage {
    Bytes,
    LittleEndianPairs,
}

pub static HTML_PAGES: HtmlPages = HtmlPages {
    kinds: [ObjectKind::Html],
    written_in: UnitsOfThePage::Bytes,
};

pub static WIDE_HTML_PAGES: HtmlPages = HtmlPages {
    kinds: [ObjectKind::HtmlUtf16],
    written_in: UnitsOfThePage::LittleEndianPairs,
};

impl FormatModule for HtmlPages {
    fn kinds(&self) -> &[ObjectKind] {
        &self.kinds
    }

    fn stage(&self) -> Stage {
        Stage::BeforeOwnBytes
    }

    fn open<'o>(
        &self,
        object: Object<'o>,
        context: &mut ModuleContext,
    ) -> Result<Box<dyn PartSource<'o> + 'o>, ModuleError> {
        let object = match self.written_in {
            UnitsOfThePage::Bytes => object,
            UnitsOfThePage::LittleEndianPairs => NarrowedPage::of(object),
        };
        if context
            .admit_a_view_bounded_by(ViewSizeBound::NormalisedPage, object.length())
            .is_err()
        {
            return Ok(Box::new(PageViews::Finished));
        }
        let without_tags = match context
            .admit_a_view_bounded_by(ViewSizeBound::PageWithoutTags, object.length())
        {
            Ok(()) => WithoutTags::Matched,
            Err(_) => WithoutTags::BeyondItsBound,
        };
        Ok(Box::new(PageViews::WithoutCommentsNext(
            object,
            without_tags,
        )))
    }
}

fn next_style_image<'o>(
    page: Object<'o>,
    kept: Rc<dyn ObjectBytes>,
    later: LaterViews,
    images: Option<Box<StyleImages>>,
    context: &mut ModuleContext,
) -> Result<(PageViews<'o>, Option<ModuleOutput<'o>>), ModuleError> {
    let mut images = match images {
        Some(images) => images,
        None => Box::new(StyleImages::of_the_page(&page, context)?),
    };
    Ok(match images.next_image(context)? {
        StyleSearch::Image(image) => (
            PageViews::StyleImagesNext(page, kept, later, Some(images)),
            Some(ModuleOutput::Part(image)),
        ),
        StyleSearch::StoppedWithDataLeft => (
            PageViews::WithoutCommentsKept(page, kept, later),
            Some(ModuleOutput::Fact(Fact::Unsupported(
                Unsupported::WebPageStyleAfterUndecodableData,
            ))),
        ),
        StyleSearch::NoDataLeft => (PageViews::WithoutCommentsKept(page, kept, later), None),
    })
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum WithoutTags {
    Matched,
    BeyondItsBound,
}

enum PageViews<'o> {
    WithoutCommentsNext(Object<'o>, WithoutTags),
    StyleImagesNext(
        Object<'o>,
        Rc<dyn ObjectBytes>,
        LaterViews,
        Option<Box<StyleImages>>,
    ),
    WithoutCommentsKept(Object<'o>, Rc<dyn ObjectBytes>, LaterViews),
    WithoutTagsNext(Object<'o>, LaterViews),
    ScriptsAsAPageNext(Object<'o>, LaterView, DataUrisFound),
    ScriptsAsTextNext(Object<'o>, Rc<dyn ObjectBytes>, DataUrisFound),
    DataUrisNext(Box<DataUrisOfAPage<'o>>),
    Finished,
}

struct LaterViews {
    without_tags: Option<LaterView>,
    scripts: LaterView,
    data_uris: DataUrisFound,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum DataUrisFound {
    None,
    Some,
}

impl DataUrisFound {
    const fn counted(data_uris: u64) -> Self {
        if data_uris == 0 {
            Self::None
        } else {
            Self::Some
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum LengthOfAView {
    Measured(u64),
    NotYetMade,
}

impl LengthOfAView {
    fn may_be_more_than_nothing(self) -> bool {
        self != Self::Measured(0)
    }
}

struct LaterView {
    length: LengthOfAView,
    held: Option<HeldPieces>,
}

impl<'o> PartSource<'o> for PageViews<'o> {
    fn next(
        &mut self,
        context: &mut ModuleContext,
    ) -> Result<Option<ModuleOutput<'o>>, ModuleError> {
        match std::mem::replace(self, PageViews::Finished) {
            PageViews::WithoutCommentsNext(page, without_tags) => {
                let FirstView { kept, later, style } =
                    kept_first_view(&page, without_tags, context)?;
                let Some(kept) = kept else {
                    return Ok(None);
                };
                *self = match style {
                    StyleDataUris::Held => PageViews::StyleImagesNext(page, kept, later, None),
                    StyleDataUris::NotHeld => PageViews::WithoutCommentsKept(page, kept, later),
                    StyleDataUris::CutShortAtAStyleEnd => {
                        *self = PageViews::WithoutCommentsKept(page, kept, later);
                        return Ok(Some(ModuleOutput::Fact(Fact::Unsupported(
                            Unsupported::WebPageCutShortAtAStyleEnd,
                        ))));
                    }
                };
                self.next(context)
            }
            PageViews::StyleImagesNext(page, kept, later, images) => {
                let (next, output) = next_style_image(page, kept, later, images, context)?;
                *self = next;
                match output {
                    Some(output) => Ok(Some(output)),
                    None => self.next(context),
                }
            }
            PageViews::WithoutCommentsKept(page, kept, later) => {
                *self = PageViews::WithoutTagsNext(page, later);
                Ok(Some(view_part(kept, ObjectKind::Html)))
            }
            PageViews::WithoutTagsNext(page, later) => {
                if let Some(ended) = ended_by_the_last_view(context, later.hold_content()) {
                    return Ok(ended.record());
                }
                let LaterViews {
                    without_tags,
                    scripts,
                    data_uris,
                } = later;
                let Some(without_tags) = without_tags else {
                    *self = PageViews::ScriptsAsAPageNext(page, scripts, data_uris);
                    return self.next(context);
                };
                let scripts = if without_tags.held.is_none() {
                    LaterView {
                        length: scripts.length,
                        held: None,
                    }
                } else {
                    scripts
                };
                let Some(kept) = kept_later_view(&page, View::WithoutTags, without_tags, context)?
                else {
                    return Ok(None);
                };
                *self = PageViews::ScriptsAsAPageNext(page, scripts, data_uris);
                Ok(Some(view_part(kept, ObjectKind::Html)))
            }
            PageViews::ScriptsAsAPageNext(page, scripts, data_uris) => {
                let content_left =
                    scripts.length.may_be_more_than_nothing() || data_uris == DataUrisFound::Some;
                if let Some(ended) = ended_by_the_last_view(context, content_left) {
                    return Ok(ended.record());
                }
                if !scripts.length.may_be_more_than_nothing() {
                    *self = data_uris_next(page, data_uris);
                    return self.next(context);
                }
                let Some(kept) = kept_later_view(&page, View::Scripts, scripts, context)? else {
                    return Ok(None);
                };
                if kept.length() == 0 {
                    *self = data_uris_next(page, data_uris);
                    return self.next(context);
                }
                *self = PageViews::ScriptsAsTextNext(page, Rc::clone(&kept), data_uris);
                Ok(Some(view_part(kept, ObjectKind::Html)))
            }
            PageViews::ScriptsAsTextNext(page, kept, data_uris) => {
                let left_beside_the_same_bytes_as_text = data_uris == DataUrisFound::Some;
                if let Some(ended) =
                    ended_by_the_last_view(context, left_beside_the_same_bytes_as_text)
                {
                    return Ok(ended.record());
                }
                *self = data_uris_next(page, data_uris);
                Ok(Some(view_part(kept, ObjectKind::Text)))
            }
            PageViews::DataUrisNext(mut data_uris) => {
                let file = data_uris.next_file(context)?;
                if file.is_some() {
                    *self = PageViews::DataUrisNext(data_uris);
                }
                Ok(file.map(ModuleOutput::Part))
            }
            PageViews::Finished => Ok(None),
        }
    }
}

impl LaterViews {
    fn hold_content(&self) -> bool {
        self.without_tags
            .as_ref()
            .is_some_and(|without_tags| without_tags.length.may_be_more_than_nothing())
            || self.scripts.length.may_be_more_than_nothing()
            || self.data_uris == DataUrisFound::Some
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum EndedByAView {
    LeavingViewsOut,
    WithNothingToName,
}

impl EndedByAView {
    const fn record<'o>(self) -> Option<ModuleOutput<'o>> {
        match self {
            Self::LeavingViewsOut => Some(ModuleOutput::Fact(Fact::Unsupported(
                Unsupported::WebPageViewsAfterATrustedView,
            ))),
            Self::WithNothingToName => None,
        }
    }
}

fn ended_by_the_last_view(context: &ModuleContext, content_left: bool) -> Option<EndedByAView> {
    match context.last_part() {
        Some(PartOutcome::Scanned) => None,
        Some(PartOutcome::TrustedAlone) if content_left => Some(EndedByAView::LeavingViewsOut),
        Some(
            PartOutcome::TrustedAlone
            | PartOutcome::TrustedWithItsObject
            | PartOutcome::Refused(_)
            | PartOutcome::Queued
            | PartOutcome::FailedOnItsOwn,
        )
        | None => Some(EndedByAView::WithNothingToName),
    }
}

fn data_uris_next(page: Object<'_>, data_uris: DataUrisFound) -> PageViews<'_> {
    match data_uris {
        DataUrisFound::None => PageViews::Finished,
        DataUrisFound::Some => PageViews::DataUrisNext(Box::new(DataUrisOfAPage::new(page))),
    }
}

fn view_part<'o>(kept: Rc<dyn ObjectBytes>, matched_as: ObjectKind) -> ModuleOutput<'o> {
    ModuleOutput::Part(Part {
        bytes: PartBytes::Kept(kept),
        role: PartRole::View { matched_as },
    })
}

struct FirstView {
    kept: Option<Rc<dyn ObjectBytes>>,
    later: LaterViews,
    style: StyleDataUris,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum StyleDataUris {
    Held,
    NotHeld,
    CutShortAtAStyleEnd,
}

fn kept_first_view(
    page: &Object<'_>,
    without_tags_bound: WithoutTags,
    context: &mut ModuleContext,
) -> Result<FirstView, ModuleError> {
    let mut production = context.produce()?;
    let produced = produce_a_view(
        page,
        View::WithoutComments,
        Normalising::First {
            hold_without_tags: without_tags_bound == WithoutTags::Matched,
        },
        ScriptsOfThePage::Normalised {
            bounds: context.script_bounds(),
            share: beside_the_first_views(page),
            once_it_is_spent: OnceTheShareIsSpent::LeaveTheScriptsForLater,
        },
        production.as_mut(),
        context.most_written_before_admission(),
        &|growth: Growth| context.charge_what_can_be_made_again(growth.bytes, growth.left_to_read),
    )?;
    name_what_the_scripts_left_out(&produced, context);
    let kept = admitted(production.finished(), produced.length, context);
    let [without_tags, scripts] = produced.later.map(|later| LaterView {
        length: LengthOfAView::Measured(later.length),
        held: later
            .held
            .and_then(|growing| context.hold_pieces(growing.into_pieces()).ok()),
    });
    let style = produced.style;
    let scripts = match produced.scripts_made {
        ScriptsMade::Whole | ScriptsMade::CutShort => scripts,
        ScriptsMade::LeftForLater => LaterView {
            length: LengthOfAView::NotYetMade,
            held: None,
        },
    };
    Ok(FirstView {
        kept,
        later: LaterViews {
            without_tags: (without_tags_bound == WithoutTags::Matched).then_some(without_tags),
            scripts,
            data_uris: DataUrisFound::counted(produced.data_uris),
        },
        style,
    })
}

const INSTRUCTIONS_IN_A_UNIT: u64 = 35;
const SCRIPTS_BESIDE_THE_FIRST_VIEWS_SPEND_ONE_PART_IN: u64 = 4;
const INSTRUCTIONS_FOR_A_PAGES_SCRIPTS_BESIDE_ITS_FIRST_VIEWS: u64 = 1_000_000_000;
const INSTRUCTIONS_FOR_A_BYTE_OF_A_PAGE_WITH_THEM: u64 = 1_000;
const SCRIPTS_IN_A_PASS_OF_THEIR_OWN_SPEND_ONE_PART_IN: u64 = 2;

fn part_of_the_work_left(page: &Object<'_>, one_part_in: u64) -> ShareOfTheWork {
    page.work().left().map_or(ShareOfTheWork::All, |units| {
        ShareOfTheWork::Instructions(
            units
                .checked_div(one_part_in)
                .unwrap_or(units)
                .saturating_mul(INSTRUCTIONS_IN_A_UNIT),
        )
    })
}

fn beside_the_first_views(page: &Object<'_>) -> ShareOfTheWork {
    let enough_for_ordinary_scripts = page
        .length()
        .saturating_mul(INSTRUCTIONS_FOR_A_BYTE_OF_A_PAGE_WITH_THEM)
        .max(INSTRUCTIONS_FOR_A_PAGES_SCRIPTS_BESIDE_ITS_FIRST_VIEWS);
    match part_of_the_work_left(page, SCRIPTS_BESIDE_THE_FIRST_VIEWS_SPEND_ONE_PART_IN) {
        ShareOfTheWork::All => ShareOfTheWork::All,
        ShareOfTheWork::Instructions(part) => {
            ShareOfTheWork::Instructions(part.min(enough_for_ordinary_scripts))
        }
    }
}

fn name_what_the_scripts_left_out(produced: &ProducedView, context: &mut ModuleContext) {
    if produced.scripts_made == ScriptsMade::LeftForLater {
        return;
    }
    if produced.a_script_was_cut_by_the_decoding_allowance {
        context.reached_silently(Limit::MostDecodedScriptBytes);
    }
    if produced.a_script_was_left_out_for_its_memory {
        context.reached_silently(Limit::ScriptMemory);
    }
    if produced.scripts_made == ScriptsMade::CutShort {
        context.cut_short_by(Limit::ScanTime);
    }
}

fn kept_later_view(
    page: &Object<'_>,
    view: View,
    later: LaterView,
    context: &mut ModuleContext,
) -> Result<Option<Rc<dyn ObjectBytes>>, ModuleError> {
    let mut production = context.produce()?;
    let most_written = context.most_written_before_admission();
    let length = match (later.held, later.length) {
        (Some(held), LengthOfAView::Measured(length)) => {
            held.moved_into(production.as_mut(), most_written)?;
            length
        }
        (None, LengthOfAView::Measured(0)) => 0,
        (_, expected) => {
            let scripts = if view == View::Scripts {
                let one_part_in = SCRIPTS_IN_A_PASS_OF_THEIR_OWN_SPEND_ONE_PART_IN;
                ScriptsOfThePage::Normalised {
                    bounds: context.script_bounds(),
                    share: part_of_the_work_left(page, one_part_in),
                    once_it_is_spent: OnceTheShareIsSpent::WriteWhatIsMadeAndStop,
                }
            } else {
                ScriptsOfThePage::PassedOver
            };
            let produced_again = produce_a_view(
                page,
                view,
                Normalising::Again,
                scripts,
                production.as_mut(),
                most_written,
                &|_| None,
            )?;
            name_what_the_scripts_left_out(&produced_again, context);
            if let LengthOfAView::Measured(measured) = expected
                && produced_again.scripts_made == ScriptsMade::Whole
                && produced_again.length != measured
            {
                return Err(ModuleError::Input(InputError::ChangedWhileScanned(
                    FileChange::ProducedAgainAtAnotherLength {
                        measured,
                        produced_again: produced_again.length,
                    },
                )));
            }
            produced_again.length
        }
    };
    Ok(admitted(production.finished(), length, context))
}

fn admitted(
    kept: Rc<dyn ObjectBytes>,
    length: u64,
    context: &mut ModuleContext,
) -> Option<Rc<dyn ObjectBytes>> {
    if kept.length() < length && context.admit_a_view(length).is_err() {
        return None;
    }
    Some(kept)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Normalising {
    First { hold_without_tags: bool },
    Again,
}

const LATER_VIEWS: [View; 2] = [View::WithoutTags, View::Scripts];

struct ProducedView {
    length: u64,
    a_script_was_cut_by_the_decoding_allowance: bool,
    a_script_was_left_out_for_its_memory: bool,
    scripts_made: ScriptsMade,
    data_uris: u64,
    style: StyleDataUris,
    later: [MeasuredView; 2],
}

struct MeasuredView {
    length: u64,
    held: Option<GrowingView>,
}

#[derive(Debug, Clone, Copy)]
struct Growth {
    bytes: u64,
    left_to_read: u64,
}

struct GrowingView {
    pieces: Pieces,
    charged: Vec<ChargedRoom>,
    charged_bytes: u64,
}

impl GrowingView {
    fn new() -> Self {
        Self {
            pieces: Pieces::default(),
            charged: Vec::new(),
            charged_bytes: 0,
        }
    }

    fn grown_within(
        &mut self,
        bytes: &[u8],
        left_to_read: u64,
        charge: &dyn Fn(Growth) -> Option<ChargedRoom>,
    ) -> bool {
        let growth = self
            .pieces
            .capacity_with(bytes.length())
            .saturating_sub(self.charged_bytes);
        if growth > 0 {
            let Some(room) = charge(Growth {
                bytes: growth,
                left_to_read,
            }) else {
                return false;
            };
            self.charged.push(room);
            self.charged_bytes = self.charged_bytes.saturating_add(growth);
        }
        self.pieces.extend_from_slice(bytes);
        true
    }

    fn into_pieces(self) -> Pieces {
        drop(self.charged);
        self.pieces
    }
}

fn produce_a_view(
    page: &Object<'_>,
    view: View,
    normalising: Normalising,
    scripts_of_the_page: ScriptsOfThePage,
    production: &mut dyn Production,
    most_written: u64,
    charge: &dyn Fn(Growth) -> Option<ChargedRoom>,
) -> Result<ProducedView, ModuleError> {
    let reread = match normalising {
        Normalising::First { .. } => Reread::No,
        Normalising::Again => Reread::Yes,
    };
    let mut chunks = PageInChunks::new(page.clone(), scripts_of_the_page);
    let mut style = StyleDataWatch::default();
    let mut held = LATER_VIEWS.map(|later| match normalising {
        Normalising::First { hold_without_tags } if later != view => {
            (later != View::WithoutTags || hold_without_tags).then(GrowingView::new)
        }
        Normalising::First { .. } | Normalising::Again => None,
    });
    while chunks.normalise_a_chunk(reread)? {
        let ready = if chunks.is_finished() {
            Ready::Every
        } else {
            Ready::Settled
        };
        if chunks.scripts_made() == ScriptsMade::LeftForLater {
            let [_, scripts] = &mut held;
            *scripts = None;
        }
        write_within(production, chunks.output(view).ready(ready), most_written)?;
        hold_within(&mut chunks, &mut held, ready, charge);
        style.watch(chunks.style_text());
        for every in View::ALL {
            chunks.output(every).let_go_of(ready);
        }
        chunks.data_uri_files().let_go();
    }
    let [without_tags, scripts] = held;
    Ok(ProducedView {
        length: chunks.output(view).length(),
        a_script_was_cut_by_the_decoding_allowance: chunks
            .a_script_was_cut_by_the_decoding_allowance(),
        a_script_was_left_out_for_its_memory: chunks.a_script_was_left_out_for_its_memory(),
        scripts_made: chunks.scripts_made(),
        data_uris: chunks.data_uri_files().opened(),
        style: match (chunks.stopped_at_a_style_end(), style.holds_a_data_uri()) {
            (true, _) => StyleDataUris::CutShortAtAStyleEnd,
            (false, true) => StyleDataUris::Held,
            (false, false) => StyleDataUris::NotHeld,
        },
        later: [
            MeasuredView {
                length: chunks.output(View::WithoutTags).length(),
                held: without_tags,
            },
            MeasuredView {
                length: chunks.output(View::Scripts).length(),
                held: scripts,
            },
        ],
    })
}

fn hold_within(
    chunks: &mut PageInChunks<'_>,
    held: &mut [Option<GrowingView>; 2],
    ready: Ready,
    charge: &dyn Fn(Growth) -> Option<ChargedRoom>,
) {
    let left_to_read = chunks.left_to_read();
    let [without_tags, scripts] = held;
    let without_tags_fits = without_tags.as_mut().is_none_or(|growing| {
        let bytes = chunks.output(View::WithoutTags).ready(ready);
        growing.grown_within(bytes, left_to_read, charge)
            || (scripts.take().is_some() && growing.grown_within(bytes, left_to_read, charge))
    });
    if !without_tags_fits {
        *without_tags = None;
    }
    let scripts_fit = scripts.as_mut().is_none_or(|growing| {
        let bytes = chunks.output(View::Scripts).ready(ready);
        growing.grown_within(bytes, left_to_read, charge)
    });
    if !scripts_fit {
        *scripts = None;
    }
}

#[cfg(test)]
mod recorded_work;

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use super::*;
    use debar_matching::WorkMeter;

    use crate::byte_store::ProducedInMemory;
    use crate::held_bytes::ProducedBytesHeld;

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

    fn every_script() -> ScriptsOfThePage {
        scripts_spending(
            ShareOfTheWork::All,
            OnceTheShareIsSpent::WriteWhatIsMadeAndStop,
        )
    }

    fn scripts_spending(
        share: ShareOfTheWork,
        once_it_is_spent: OnceTheShareIsSpent,
    ) -> ScriptsOfThePage {
        ScriptsOfThePage::Normalised {
            bounds: ScriptBounds::default(),
            share,
            once_it_is_spent,
        }
    }

    fn in_chunks(page: Object<'_>) -> PageInChunks<'_> {
        PageInChunks::new(page, every_script())
    }

    fn every_view_in_one_pass(page: &Object<'_>) -> [Vec<u8>; 3] {
        let mut chunks = in_chunks(page.clone());
        while chunks.normalise_a_chunk(Reread::No).unwrap() {}
        View::ALL.map(|view| chunks.output(view).ready(Ready::Every).to_vec())
    }

    fn no_room(_: Growth) -> Option<ChargedRoom> {
        None
    }

    fn produced(
        page: &Object<'_>,
        view: View,
        normalising: Normalising,
        most_written: u64,
        charge: &dyn Fn(Growth) -> Option<ChargedRoom>,
    ) -> (Vec<u8>, ProducedView) {
        let scripts = match (normalising, view) {
            (Normalising::Again, View::WithoutComments | View::WithoutTags) => {
                ScriptsOfThePage::PassedOver
            }
            (Normalising::First { .. }, _) | (Normalising::Again, View::Scripts) => every_script(),
        };
        let mut production = ProducedInMemory::default();
        let produced = produce_a_view(
            page,
            view,
            normalising,
            scripts,
            &mut production,
            most_written,
            charge,
        )
        .unwrap();
        (production.bytes, produced)
    }

    const FIRST: Normalising = Normalising::First {
        hold_without_tags: true,
    };

    fn taken(view: MeasuredView) -> Option<Vec<u8>> {
        view.held
            .map(|growing| growing.into_pieces().into_contiguous())
    }

    fn data_uri_files_of(page: &[u8]) -> Vec<Vec<u8>> {
        let mut chunks = in_chunks(Object::held(page.to_vec(), WorkMeter::unlimited()));
        let mut files = vec![Vec::new()];
        while chunks.normalise_a_chunk(Reread::No).unwrap() {
            for bytes in chunks.data_uri_files().written() {
                let (bytes, ends) = match bytes {
                    data_uri_files::FileBytes::Ending(bytes) => (bytes, true),
                    data_uri_files::FileBytes::Continuing(bytes) => (bytes, false),
                };
                files.last_mut().unwrap().extend_from_slice(bytes);
                if ends {
                    files.push(Vec::new());
                }
            }
            chunks.data_uri_files().let_go();
        }
        files.pop();
        files
    }

    fn collected_style(page: &[u8]) -> (Option<Vec<u8>>, Vec<u8>) {
        let mut chunks = in_chunks(Object::held(page.to_vec(), WorkMeter::unlimited()));
        let mut style = Vec::new();
        while chunks.normalise_a_chunk(Reread::No).unwrap() {
            style.extend_from_slice(chunks.style_text());
        }
        let without_comments = chunks
            .output(View::WithoutComments)
            .ready(Ready::Every)
            .to_vec();
        (
            (!chunks.stopped_at_a_style_end()).then_some(style),
            without_comments,
        )
    }

    #[test]
    fn a_styles_text_is_collected_as_the_supported_format_collects_it() {
        let cases: [(&[u8], &[u8]); 9] = [
            (b"<html>\r\n<style>p\r\n{a}</style>x", b"p\r {a}"),
            (b"<html><style>ab</style>\rx", b"ab<"),
            (b"<html><style media=a>\r\nb</style>x", b" b"),
            (b"<html><style>p{a}</style>x", b"p{a}"),
            (b"<html><style>p{a}</style>   x", b"p{a}</s"),
            (b"<html><STYLE media=all>  p</STYLE>x", b"  p"),
            (b"<html><style>a</script><style>b</style>x", b"b"),
            (b"<html><style>a</style><p>c</p><style>b</style>x", b"ab"),
            (b"<html><style>abc", b"abc"),
        ];
        for (page, expected) in cases {
            assert_eq!(
                collected_style(page).0,
                Some(expected.to_vec()),
                "{}",
                String::from_utf8_lossy(page)
            );
        }
    }

    #[test]
    fn a_style_end_acted_on_less_than_its_length_into_a_chunk_stops_the_normalising() {
        let head = b"<html><style>a{b:url(data:;base64,QUJD)}".to_vec();
        let tail = b"</style>";
        let filler = 8191 - head.len() - tail.len();
        let page = [
            head.as_slice(),
            &vec![b'c'; filler],
            tail,
            b" after <b>more</b>",
        ]
        .concat();

        let (style, without_comments) = collected_style(&page);

        assert_eq!(style, None);
        assert!(without_comments.ends_with(b"</style>"));
    }

    #[test]
    fn a_quote_in_an_arguments_value_is_read_as_the_supported_format_reads_it() {
        for (argument, link) in [
            ("href=\"one'two\"", "one\"two"),
            ("href='one\"two'", "one\"two"),
            ("href=\"one<b>\"\"two'", "one<b>\"\"two"),
            ("href=\"one two\"three'", "one two\"three"),
            ("href=one\"two", "one\"two"),
        ] {
            let page = format!("<html><a {argument}>end</a>");
            let page = Object::held(page.into_bytes(), WorkMeter::unlimited());
            let [_, without_tags, _] = every_view_in_one_pass(&page);
            assert_eq!(
                String::from_utf8_lossy(&without_tags).trim(),
                format!("{link} end"),
                "{argument}"
            );
        }
    }

    #[test]
    fn a_quote_after_a_high_byte_that_starts_a_value_opens_the_quoted_value() {
        let page = Object::held(
            b"<html><a href=\xe9\"one two\">end".to_vec(),
            WorkMeter::unlimited(),
        );
        let [without_comments, _, _] = every_view_in_one_pass(&page);
        assert_eq!(without_comments, b"<html><a href=\"\xe9one two\">end");
    }

    #[test]
    fn data_uris_are_written_as_the_supported_format_writes_them() {
        let page = b"<html><img src=\"data:Text/Plain;base64,SGVsbG8gZGF0YQ==\">\
<a href=data:,Hello%20World%4%zz&amp;x>l</a><img src='data:;base64,QUJD'>\
<p x='data:a b,c\" d'>";

        assert_eq!(
            data_uri_files_of(page),
            [
                b"From html-normalise\nContent-type: text/plain;base64\n\
Content-transfer-encoding: base64\n\nSGVsbG8gZGF0YQ=="
                    .to_vec(),
                b"From html-normalise\nContent-type: \n\nHello World@zzx".to_vec(),
                b"From html-normalise\nContent-type: ;base64\n\
Content-transfer-encoding: base64\n\nQUJD"
                    .to_vec(),
                b"From html-normalise\nContent-type: a b\n\nc\"".to_vec(),
            ]
        );
    }

    #[test]
    fn a_percent_without_a_hex_digit_is_written_with_a_zero_and_escapes_a_quote_after_a_backslash()
    {
        assert_eq!(
            data_uri_files_of(b"<html><a x=\"data:,%z%\\\"y\" b>"),
            [b"From html-normalise\nContent-type: \n\n%0%0\"y".to_vec()]
        );
    }

    #[test]
    fn a_data_uri_open_at_the_end_of_the_page_is_written_up_to_the_end() {
        assert_eq!(
            data_uri_files_of(b"<html><a x=\"data:,abc"),
            [b"From html-normalise\nContent-type: \n\nabc".to_vec()]
        );
    }

    #[test]
    fn each_view_produced_by_its_own_pass_is_the_view_one_pass_normalises() {
        let page = Object::held(page(), WorkMeter::unlimited());
        let in_one_pass = every_view_in_one_pass(&page);
        for (view, expected) in View::ALL.into_iter().zip(in_one_pass) {
            for normalising in [FIRST, Normalising::Again] {
                let (bytes, produced) = produced(&page, view, normalising, u64::MAX, &no_room);
                assert_eq!(bytes, expected);
                assert_eq!(produced.length, ObjectBytes::length(expected.as_slice()));
            }
        }
    }

    #[test]
    fn the_first_pass_measures_the_later_views() {
        let page = Object::held(page(), WorkMeter::unlimited());
        let [_, without_tags, scripts] = every_view_in_one_pass(&page);

        let (_, produced) = produced(&page, View::WithoutComments, FIRST, u64::MAX, &no_room);

        let [measured_without_tags, measured_scripts] = produced.later;
        assert!(measured_without_tags.held.is_none());
        assert_eq!(
            measured_without_tags.length,
            ObjectBytes::length(without_tags.as_slice())
        );
        assert_eq!(
            measured_scripts.length,
            ObjectBytes::length(scripts.as_slice())
        );
    }

    #[test]
    fn a_view_past_the_most_written_keeps_its_start_and_measures_its_whole_length() {
        let page = Object::held(page(), WorkMeter::unlimited());
        let [without_comments, ..] = every_view_in_one_pass(&page);

        let (bytes, produced) = produced(&page, View::WithoutComments, FIRST, 100, &no_room);

        assert_eq!(bytes, without_comments[..100]);
        assert_eq!(
            produced.length,
            ObjectBytes::length(without_comments.as_slice())
        );
    }

    fn charged_within(
        held: &ProducedBytesHeld,
        most: u64,
    ) -> impl Fn(Growth) -> Option<ChargedRoom> + '_ {
        move |growth| {
            (held.bytes().saturating_add(growth.bytes) <= most)
                .then(|| ChargedRoom::charged_to(held, growth.bytes))
        }
    }

    #[test]
    fn the_views_held_beside_the_first_are_the_views_one_pass_normalises_and_are_charged() {
        let page = Object::held(page(), WorkMeter::unlimited());
        let [without_comments, without_tags, scripts] = every_view_in_one_pass(&page);
        let held = ProducedBytesHeld::default();

        let (bytes, produced) = produced(
            &page,
            View::WithoutComments,
            FIRST,
            u64::MAX,
            &charged_within(&held, u64::MAX),
        );

        assert_eq!(bytes, without_comments);
        let [held_without_tags, held_scripts] = produced.later;
        let charged = held.bytes();
        let held_without_tags = taken(held_without_tags).unwrap();
        let held_scripts = taken(held_scripts).unwrap();
        assert!(
            charged
                >= ObjectBytes::length(held_without_tags.as_slice())
                    .saturating_add(ObjectBytes::length(held_scripts.as_slice()))
        );
        assert_eq!(held_without_tags, without_tags);
        assert_eq!(held_scripts, scripts);
        assert_eq!(held.bytes(), 0);
    }

    #[test]
    fn the_scripts_are_let_go_before_the_page_without_tags_when_both_do_not_fit() {
        let page = Object::held(page(), WorkMeter::unlimited());
        let [_, without_tags, _] = every_view_in_one_pass(&page);
        let mut alone = Pieces::default();
        alone.extend_from_slice(&without_tags);
        let held = ProducedBytesHeld::default();

        let (_, produced) = produced(
            &page,
            View::WithoutComments,
            FIRST,
            u64::MAX,
            &charged_within(&held, alone.capacity()),
        );

        let [held_without_tags, held_scripts] = produced.later;
        assert!(held_scripts.held.is_none());
        assert_eq!(taken(held_without_tags), Some(without_tags));
    }

    #[test]
    fn a_script_opened_while_another_waits_to_be_written_is_given_its_room_once_it_is() {
        const STATEMENTS: usize = 200_000;
        const MOST_HELD: u64 = 1024 * 1024;
        let script = format!("<script>{}</script>", "a;".repeat(STATEMENTS));
        let left_out_of = |scripts: usize| {
            let page = format!("<html>{}", script.repeat(scripts)).into_bytes();
            let mut chunks = PageInChunks::new(
                Object::held(page, WorkMeter::unlimited()),
                ScriptsOfThePage::Normalised {
                    bounds: ScriptBounds {
                        decoding_allowance: None,
                        most_held: Some(MOST_HELD),
                    },
                    share: ShareOfTheWork::All,
                    once_it_is_spent: OnceTheShareIsSpent::WriteWhatIsMadeAndStop,
                },
            );
            while chunks.normalise_a_chunk(Reread::No).unwrap() {
                chunks.output(View::Scripts).let_go_of(Ready::Every);
            }
            chunks.a_script_was_left_out_for_its_memory()
        };

        assert!(!left_out_of(1));
        assert!(!left_out_of(3));
    }

    fn views_in_one_pass_spending(
        page: &Object<'_>,
        share: u64,
        once_it_is_spent: OnceTheShareIsSpent,
    ) -> (ScriptsMade, [Vec<u8>; 3]) {
        let scripts = scripts_spending(ShareOfTheWork::Instructions(share), once_it_is_spent);
        let mut chunks = PageInChunks::new(page.clone(), scripts);
        while chunks.normalise_a_chunk(Reread::No).unwrap() {}
        let views = View::ALL.map(|view| chunks.output(view).ready(Ready::Every).to_vec());
        (chunks.scripts_made(), views)
    }

    #[test]
    fn scripts_past_their_share_are_left_for_later_and_the_other_views_are_whole() {
        let page = Object::held(page(), WorkMeter::unlimited());
        let [without_comments, without_tags, scripts] = every_view_in_one_pass(&page);
        let later = OnceTheShareIsSpent::LeaveTheScriptsForLater;

        let (left, views) = views_in_one_pass_spending(&page, 1_000_000, later);
        let (whole, whole_views) = views_in_one_pass_spending(&page, u64::MAX, later);

        assert_eq!(left, ScriptsMade::LeftForLater);
        assert_eq!(views[..2], [without_comments.clone(), without_tags.clone()]);
        assert_eq!(whole, ScriptsMade::Whole);
        assert_eq!(whole_views, [without_comments, without_tags, scripts]);
    }

    #[test]
    fn scripts_past_their_share_in_their_own_pass_are_written_as_far_as_they_were_made() {
        const CHUNK: usize = 8_191;
        let page = Object::held(page(), WorkMeter::unlimited());
        let [.., scripts] = every_view_in_one_pass(&page);

        let (made, [.., written]) = views_in_one_pass_spending(
            &page,
            50_000_000,
            OnceTheShareIsSpent::WriteWhatIsMadeAndStop,
        );

        assert_eq!(made, ScriptsMade::CutShort);
        assert!(
            written.len() > scripts.len() / 100,
            "{} of {}",
            written.len(),
            scripts.len()
        );
        assert!(written.len() < scripts.len());
        let common = written
            .iter()
            .zip(&scripts)
            .take_while(|(written, whole)| written == whole)
            .count();
        assert!(
            common + CHUNK > written.len(),
            "{common} of {}",
            written.len()
        );
    }

    #[test]
    fn a_page_without_tags_never_matched_is_not_held() {
        let page = Object::held(page(), WorkMeter::unlimited());
        let held = ProducedBytesHeld::default();

        let (_, produced) = produced(
            &page,
            View::WithoutComments,
            Normalising::First {
                hold_without_tags: false,
            },
            u64::MAX,
            &charged_within(&held, u64::MAX),
        );

        let [held_without_tags, held_scripts] = produced.later;
        assert!(held_without_tags.held.is_none());
        assert!(held_scripts.held.is_some());
    }

    #[test]
    fn normalising_again_is_charged_as_the_first_pass_is_but_for_scripts_it_passes_over() {
        let charged_for = |view: View, normalising: Normalising| {
            let work = WorkMeter::unlimited();
            let page = Object::held(page(), work.clone());
            produced(&page, view, normalising, u64::MAX, &no_room);
            work.spent()
        };

        let the_first = charged_for(View::WithoutComments, FIRST);
        let the_scripts_again = charged_for(View::Scripts, Normalising::Again);
        let without_tags_again = charged_for(View::WithoutTags, Normalising::Again);

        assert_eq!(the_scripts_again, the_first);
        assert!(without_tags_again > 0);
        assert!(without_tags_again < the_first);
    }

    #[test]
    fn a_later_view_refused_its_room_copies_none_of_its_bytes() {
        let mut growing = GrowingView::new();

        let grown = growing.grown_within(&vec![b'a'; 1024 * 1024], 0, &no_room);

        assert!(!grown);
        assert_eq!(growing.pieces.capacity(), 0);
    }

    #[test]
    fn normalising_again_stops_when_the_work_runs_out() {
        let measuring = WorkMeter::unlimited();
        let measured = Object::held(page(), measuring.clone());
        produced(
            &measured,
            View::WithoutTags,
            Normalising::Again,
            u64::MAX,
            &no_room,
        );
        let page = Object::held(page(), WorkMeter::allowing(measuring.spent() / 2));
        let mut production = ProducedInMemory::default();

        let normalised = produce_a_view(
            &page,
            View::WithoutTags,
            Normalising::Again,
            ScriptsOfThePage::PassedOver,
            &mut production,
            u64::MAX,
            &no_room,
        );

        assert!(matches!(
            normalised,
            Err(ModuleError::Input(InputError::WorkSpent))
        ));
    }
}
