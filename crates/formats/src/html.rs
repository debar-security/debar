mod data_uri_files;
mod data_uris;
mod entities;
mod kept_text;
mod links;
mod output;
mod page_chunks;
mod page_made_again;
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
mod style_images;
mod style_text;

use std::rc::Rc;

use debar_image::ObjectKind;
use debar_matching::ByteWork;
use debar_platform::input::{FileChange, InputError, ObjectBytes};

use crate::accounts::AccountsForItself;
use crate::byte_store::{Production, released_unfinished, write_within};
use crate::context::{
    ContentBeingScanned, ModuleContext, PageReading, PageScripts, PartOutcome, ViewSizeBound,
};
use crate::facts::{Fact, LeftByASwitch, Unsupported};
use crate::held_bytes::{ChargedRoom, HeldPieces, Pieces};
use crate::html::data_uris::DataUrisOfAPage;
use crate::html::output::{Output, Ready};
use crate::html::page_chunks::{PageInChunks, Reread};
use crate::html::page_made_again::{
    Form, PageMadeAgain, WORK_OF_READING_A_BYTE_OF_A_SCRIPT_IN_BYTES,
};
use crate::html::page_normaliser::View;
use crate::html::style_images::{StyleDataWatch, StyleImages, StyleSearch};
use crate::limits::Limit;
use crate::module::{
    FormatModule, ModuleError, ModuleOutput, Part, PartBytes, PartRole, PartSource, Stage,
};
use crate::object::Object;

pub use crate::html::links::links_in;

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

    fn accounts_for_itself(&self) -> AccountsForItself<'_> {
        AccountsForItself::NotYet {
            listed_as: "web page",
        }
    }

    fn open<'o>(
        &self,
        object: Object<'o>,
        context: &mut ModuleContext,
    ) -> Result<Box<dyn PartSource<'o> + 'o>, ModuleError> {
        Ok(views_of_a_page(object, context))
    }
}

fn views_of_a_page<'o>(
    page: Object<'o>,
    context: &mut ModuleContext,
) -> Box<dyn PartSource<'o> + 'o> {
    if context
        .admit_a_view_bounded_by(ViewSizeBound::NormalisedPage, page.length())
        .is_err()
    {
        return Box::new(PageViews::Finished);
    }
    let without_tags =
        match context.admit_a_view_bounded_by(ViewSizeBound::PageWithoutTags, page.length()) {
            Ok(()) => WithoutTags::Matched,
            Err(_) => WithoutTags::BeyondItsBound,
        };
    Box::new(PageViews::WithoutCommentsNext(page, without_tags))
}

fn next_style_image<'o>(
    page: Object<'o>,
    kept: ViewBytes<'o>,
    later: LaterViews<'o>,
    images: Option<Box<StyleImages<'o>>>,
    context: &mut ModuleContext,
) -> Result<(PageViews<'o>, Option<ModuleOutput<'o>>), ModuleError> {
    let (kept, later, images) = match images {
        Some(images) => (kept, later, Some(images)),
        None => style_images_of(&page, kept, later, context)?,
    };
    let Some(mut images) = images else {
        return Ok((PageViews::WithoutCommentsKept(page, kept, later), None));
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

type ViewsAndStyleImages<'o> = (ViewBytes<'o>, LaterViews<'o>, Option<Box<StyleImages<'o>>>);

fn style_images_of<'o>(
    page: &Object<'o>,
    kept: ViewBytes<'o>,
    later: LaterViews<'o>,
    context: &mut ModuleContext,
) -> Result<ViewsAndStyleImages<'o>, ModuleError> {
    let (made_again, later) = match kept {
        ViewBytes::MadeAgain(made_again, _) => (made_again, later),
        ViewBytes::Kept(kept) => match StyleImages::of_the_page(page, context) {
            Ok(images) => return Ok((ViewBytes::Kept(kept), later, Some(Box::new(images)))),
            Err(refused) => {
                let without_tags = later.without_tags_are_matched();
                let data_uris = later.data_uris;
                drop((kept, later));
                let made_again = page_made_again(page, context, refused, |_| {})?;
                let later = LaterViews::made_again(&made_again, without_tags, data_uris);
                (made_again, later)
            }
        },
    };
    let images = StyleImages::made_again(&made_again, context).map(Box::new);
    let first = ViewBytes::MadeAgain(made_again, View::WithoutComments);
    Ok((first, later, images))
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
        ViewBytes<'o>,
        LaterViews<'o>,
        Option<Box<StyleImages<'o>>>,
    ),
    WithoutCommentsKept(Object<'o>, ViewBytes<'o>, LaterViews<'o>),
    WithoutTagsNext(Object<'o>, LaterViews<'o>),
    ScriptsAsAPageNext(Object<'o>, LaterView<'o>, DataUrisFound),
    ScriptsAsTextNext(Object<'o>, ViewBytes<'o>, DataUrisFound),
    DataUrisNext(Box<DataUrisOfAPage<'o>>),
    Finished,
}

struct LaterViews<'o> {
    without_tags: Option<LaterView<'o>>,
    scripts: LaterView<'o>,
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

struct LaterView<'o> {
    length: u64,
    residence: LaterViewResidence<'o>,
}

enum LaterViewResidence<'o> {
    Held(HeldPieces),
    MadeAgain(Rc<PageMadeAgain<'o>>),
    ProducedWhenMatched,
}

#[derive(Clone)]
enum ViewBytes<'o> {
    Kept(Rc<dyn ObjectBytes>),
    MadeAgain(Rc<PageMadeAgain<'o>>, View),
}

impl<'o> ViewBytes<'o> {
    fn matched_as(self, matched_as: ObjectKind) -> ModuleOutput<'o> {
        ModuleOutput::Part(Part {
            bytes: match self {
                Self::Kept(kept) => PartBytes::Kept(kept),
                Self::MadeAgain(page, view) => {
                    PartBytes::Regenerable(Box::new(page.form(Form::Normalised(view))))
                }
            },
            role: PartRole::View { matched_as },
        })
    }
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
                Ok(Some(kept.matched_as(ObjectKind::Html)))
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
                let scripts = match (&without_tags.residence, &scripts.residence) {
                    (LaterViewResidence::ProducedWhenMatched, LaterViewResidence::Held(_)) => {
                        LaterView {
                            length: scripts.length,
                            residence: LaterViewResidence::ProducedWhenMatched,
                        }
                    }
                    _ => scripts,
                };
                let Some(kept) = kept_later_view(&page, View::WithoutTags, without_tags, context)?
                else {
                    return Ok(None);
                };
                *self = PageViews::ScriptsAsAPageNext(page, scripts, data_uris);
                Ok(Some(kept.matched_as(ObjectKind::Html)))
            }
            PageViews::ScriptsAsAPageNext(page, scripts, data_uris) => {
                let content_left = scripts.length > 0 || data_uris == DataUrisFound::Some;
                if let Some(ended) = ended_by_the_last_view(context, content_left) {
                    return Ok(ended.record());
                }
                if scripts.length == 0 {
                    *self = data_uris_next(page, data_uris, context);
                    return self.next(context);
                }
                if context.content_switches().page_scripts == PageScripts::LeftOut {
                    *self = data_uris_next(page, data_uris, context);
                    return Ok(Some(ModuleOutput::SwitchedOff(
                        LeftByASwitch::WebPageScripts,
                    )));
                }
                let Some(kept) = kept_later_view(&page, View::Scripts, scripts, context)? else {
                    return Ok(None);
                };
                *self = PageViews::ScriptsAsTextNext(page, kept.clone(), data_uris);
                Ok(Some(kept.matched_as(ObjectKind::Html)))
            }
            PageViews::ScriptsAsTextNext(page, kept, data_uris) => {
                let left_beside_the_same_bytes_as_text = data_uris == DataUrisFound::Some;
                if let Some(ended) =
                    ended_by_the_last_view(context, left_beside_the_same_bytes_as_text)
                {
                    return Ok(ended.record());
                }
                *self = data_uris_next(page, data_uris, context);
                Ok(Some(kept.matched_as(ObjectKind::Text)))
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

impl<'o> LaterViews<'o> {
    fn made_again(
        page: &Rc<PageMadeAgain<'o>>,
        without_tags: WithoutTags,
        data_uris: DataUrisFound,
    ) -> Self {
        let later = |view| LaterView {
            length: page.length(Form::Normalised(view)),
            residence: LaterViewResidence::MadeAgain(Rc::clone(page)),
        };
        Self {
            without_tags: (without_tags == WithoutTags::Matched).then(|| later(View::WithoutTags)),
            scripts: later(View::Scripts),
            data_uris,
        }
    }

    const fn without_tags_are_matched(&self) -> WithoutTags {
        if self.without_tags.is_some() {
            WithoutTags::Matched
        } else {
            WithoutTags::BeyondItsBound
        }
    }

    fn hold_content(&self) -> bool {
        self.without_tags
            .as_ref()
            .is_some_and(|without_tags| without_tags.length > 0)
            || self.scripts.length > 0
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
            | PartOutcome::FailedOnItsOwn
            | PartOutcome::StoppedByAProgram,
        )
        | None => Some(EndedByAView::WithNothingToName),
    }
}

fn data_uris_next<'o>(
    page: Object<'o>,
    data_uris: DataUrisFound,
    context: &ModuleContext,
) -> PageViews<'o> {
    match data_uris {
        DataUrisFound::None => PageViews::Finished,
        DataUrisFound::Some => {
            PageViews::DataUrisNext(Box::new(DataUrisOfAPage::new(page, context.page_reading())))
        }
    }
}

struct FirstView<'o> {
    kept: Option<ViewBytes<'o>>,
    later: LaterViews<'o>,
    style: StyleDataUris,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum StyleDataUris {
    Held,
    NotHeld,
    CutShortAtAStyleEnd,
}

fn kept_first_view<'o>(
    page: &Object<'o>,
    without_tags_bound: WithoutTags,
    context: &mut ModuleContext,
) -> Result<FirstView<'o>, ModuleError> {
    let mut production = context.produce()?;
    let produced = produce_a_view(
        page,
        View::WithoutComments,
        Normalising::First {
            hold_without_tags: without_tags_bound == WithoutTags::Matched,
        },
        context.page_reading(),
        production.as_mut(),
        context.most_written_before_admission(),
        &|growth: Growth| context.charge_what_can_be_made_again(growth.bytes, growth.left_to_read),
    );
    let produced = match produced {
        Ok(produced) => produced,
        Err(refused) => {
            released_unfinished(production);
            return first_view_made_again(page, without_tags_bound, context, refused);
        }
    };
    if produced.a_script_was_cut_by_the_decoding_allowance {
        context.reached_silently(Limit::MostDecodedScriptBytes);
    }
    let kept = admitted(production.finished(), produced.length, context);
    let [without_tags, scripts] = produced.later.map(|later| LaterView {
        length: later.length,
        residence: later
            .held
            .and_then(|growing| context.hold_pieces(growing.into_pieces()).ok())
            .map_or(
                LaterViewResidence::ProducedWhenMatched,
                LaterViewResidence::Held,
            ),
    });
    let style = produced.style;
    Ok(FirstView {
        kept: kept.map(ViewBytes::Kept),
        later: LaterViews {
            without_tags: (without_tags_bound == WithoutTags::Matched).then_some(without_tags),
            scripts,
            data_uris: DataUrisFound::counted(produced.data_uris),
        },
        style,
    })
}

fn first_view_made_again<'o>(
    page: &Object<'o>,
    without_tags_bound: WithoutTags,
    context: &mut ModuleContext,
    refused: ModuleError,
) -> Result<FirstView<'o>, ModuleError> {
    let mut facts = PageFacts::default();
    let made_again = page_made_again(page, context, refused, |chunks| facts.note(chunks))?;
    if facts.a_script_was_cut_by_the_decoding_allowance {
        context.reached_silently(Limit::MostDecodedScriptBytes);
    }
    let data_uris = DataUrisFound::counted(facts.data_uris);
    Ok(FirstView {
        later: LaterViews::made_again(&made_again, without_tags_bound, data_uris),
        style: facts.style_data_uris(),
        kept: Some(ViewBytes::MadeAgain(made_again, View::WithoutComments)),
    })
}

fn page_made_again<'o>(
    page: &Object<'o>,
    context: &ModuleContext,
    refused: ModuleError,
    each_chunk: impl FnMut(&PageInChunks<'o>),
) -> Result<Rc<PageMadeAgain<'o>>, ModuleError> {
    let Some(memory) = context.places_kept_where_extra_content_did_not_fit(&refused) else {
        return Err(refused);
    };
    PageMadeAgain::of(page, context.page_reading(), &memory, each_chunk)?
        .map(Rc::new)
        .ok_or(refused)
}

#[derive(Default)]
struct PageFacts {
    a_script_was_cut_by_the_decoding_allowance: bool,
    data_uris: u64,
    style: StyleDataWatch,
    stopped_at_a_style_end: bool,
}

impl PageFacts {
    fn note(&mut self, chunks: &PageInChunks<'_>) {
        self.style.watch(chunks.style_text());
        self.a_script_was_cut_by_the_decoding_allowance =
            chunks.a_script_was_cut_by_the_decoding_allowance();
        self.data_uris = chunks.data_uris_opened();
        self.stopped_at_a_style_end = chunks.stopped_at_a_style_end();
    }

    fn style_data_uris(&self) -> StyleDataUris {
        match (self.stopped_at_a_style_end, self.style.holds_a_data_uri()) {
            (true, _) => StyleDataUris::CutShortAtAStyleEnd,
            (false, true) => StyleDataUris::Held,
            (false, false) => StyleDataUris::NotHeld,
        }
    }
}

fn kept_later_view<'o>(
    page: &Object<'o>,
    view: View,
    later: LaterView<'o>,
    context: &mut ModuleContext,
) -> Result<Option<ViewBytes<'o>>, ModuleError> {
    if let LaterViewResidence::MadeAgain(made_again) = later.residence {
        return Ok(Some(ViewBytes::MadeAgain(made_again, view)));
    }
    let mut production = context.produce()?;
    let most_written = context.most_written_before_admission();
    let written = match later.residence {
        LaterViewResidence::Held(held) => held
            .moved_into(production.as_mut(), most_written)
            .map_err(ModuleError::Store),
        _ if later.length == 0 => Ok(()),
        _ => produced_again_at_its_length(
            page,
            view,
            later.length,
            context.page_reading(),
            production.as_mut(),
            most_written,
        ),
    };
    if let Err(refused) = written {
        released_unfinished(production);
        let made_again = page_made_again(page, context, refused, |_| {})?;
        return Ok(Some(ViewBytes::MadeAgain(made_again, view)));
    }
    Ok(admitted(production.finished(), later.length, context).map(ViewBytes::Kept))
}

fn produced_again_at_its_length(
    page: &Object<'_>,
    view: View,
    measured: u64,
    reading: PageReading,
    production: &mut dyn Production,
    most_written: u64,
) -> Result<(), ModuleError> {
    let produced_again = produce_a_view(
        page,
        view,
        Normalising::Again,
        reading,
        production,
        most_written,
        &|_| None,
    )?
    .length;
    if produced_again != measured {
        return Err(ModuleError::Input(InputError::ChangedWhileScanned(
            FileChange::ProducedAgainAtAnotherLength {
                measured,
                produced_again,
            },
        )));
    }
    Ok(())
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
    reading: PageReading,
    production: &mut dyn Production,
    most_written: u64,
    charge: &dyn Fn(Growth) -> Option<ChargedRoom>,
) -> Result<ProducedView, ModuleError> {
    let reread = match normalising {
        Normalising::First { .. } => Reread::No,
        Normalising::Again => Reread::Yes,
    };
    let mut chunks = PageInChunks::new(
        page.clone(),
        Output::new(),
        Output::new(),
        Output::new(),
        reading,
    );
    let mut facts = PageFacts::default();
    let mut held = LATER_VIEWS.map(|later| match normalising {
        Normalising::First { hold_without_tags } if later != view => {
            (later != View::WithoutTags || hold_without_tags).then(GrowingView::new)
        }
        Normalising::First { .. } | Normalising::Again => None,
    });
    let mut decoded = 0;
    while chunks.normalise_a_chunk(reread)? {
        if reading.content == ContentBeingScanned::Extra {
            charge_text_scripts_decoded_to(
                page,
                chunks.script_bytes_decoded().saturating_sub(decoded),
            )?;
            decoded = chunks.script_bytes_decoded();
        }
        let ready = chunks.ready();
        write_within(production, chunks.output(view).ready(ready), most_written)?;
        hold_within(&mut chunks, &mut held, ready, charge);
        facts.note(&chunks);
        chunks.let_go_of_what_is(ready);
    }
    let [without_tags, scripts] = held;
    Ok(ProducedView {
        length: chunks.output(view).length(),
        a_script_was_cut_by_the_decoding_allowance: facts
            .a_script_was_cut_by_the_decoding_allowance,
        data_uris: facts.data_uris,
        style: facts.style_data_uris(),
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

fn charge_text_scripts_decoded_to(page: &Object<'_>, bytes: u64) -> Result<(), ModuleError> {
    page.work().charge_bytes_within_the_budget(
        ByteWork::ConvertedAgain,
        bytes.saturating_mul(WORK_OF_READING_A_BYTE_OF_A_SCRIPT_IN_BYTES),
    )?;
    Ok(())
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
mod tests {
    #![allow(clippy::unwrap_used)]

    use super::*;
    use debar_matching::WorkMeter;

    use crate::byte_store::ProducedInMemory;
    use crate::context::CharacterReferences;
    use crate::held_bytes::ProducedBytesHeld;

    const AS_BY_DEFAULT: PageReading = PageReading {
        content: ContentBeingScanned::Required,
        most_decoded_script_bytes: None,
        character_references: CharacterReferences::NamedAndNumeric,
    };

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

    fn every_view_in_one_pass(page: &Object<'_>) -> [Vec<u8>; 3] {
        let mut chunks = PageInChunks::new(
            page.clone(),
            Output::new(),
            Output::new(),
            Output::new(),
            AS_BY_DEFAULT,
        );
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
        let mut production = ProducedInMemory::default();
        let produced = produce_a_view(
            page,
            view,
            normalising,
            AS_BY_DEFAULT,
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
        let mut chunks = PageInChunks::new(
            Object::held(page.to_vec(), WorkMeter::unlimited()),
            Output::new(),
            Output::new(),
            Output::new(),
            AS_BY_DEFAULT,
        );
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
        let mut chunks = PageInChunks::new(
            Object::held(page.to_vec(), WorkMeter::unlimited()),
            Output::new(),
            Output::new(),
            Output::new(),
            AS_BY_DEFAULT,
        );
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
    fn normalising_again_is_charged_as_the_first_pass_is() {
        let work = WorkMeter::unlimited();
        let page = Object::held(page(), work.clone());

        produced(&page, View::WithoutComments, FIRST, u64::MAX, &no_room);
        let charged_for_the_first = work.spent();
        produced(
            &page,
            View::WithoutTags,
            Normalising::Again,
            u64::MAX,
            &no_room,
        );
        let charged_for_the_second = work.spent().saturating_sub(charged_for_the_first);

        assert!(charged_for_the_first > 0);
        assert_eq!(charged_for_the_second, charged_for_the_first);
    }

    #[test]
    fn text_a_script_decodes_to_is_charged_in_content_found_beyond_the_reference() {
        let page = format!(
            "<html><script>eval(function(p,a,c,k,e,d){{return p}}('{}',10,1,'{}'.split('|'),0,{{}}))</script>",
            "0 ".repeat(1_000),
            "w".repeat(1_000)
        );
        let [required, extra] =
            [ContentBeingScanned::Required, ContentBeingScanned::Extra].map(|content| {
                let work = WorkMeter::unlimited();
                produce_a_view(
                    &Object::held(page.clone().into_bytes(), work.clone()),
                    View::WithoutComments,
                    FIRST,
                    PageReading {
                        content,
                        ..AS_BY_DEFAULT
                    },
                    &mut ProducedInMemory::default(),
                    u64::MAX,
                    &no_room,
                )
                .unwrap();
                work.spent()
            });

        assert!(
            extra > required.saturating_add(1_000_000 / 4),
            "{extra} against {required}"
        );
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
            AS_BY_DEFAULT,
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
