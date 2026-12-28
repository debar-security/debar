mod data_uri_files;
mod data_uris;
mod encoded_scripts_of_a_page;
mod entities;
mod growing;
mod kept_text;
mod links;
mod name_table;
mod narrowed_page;
mod output;
mod page_chunks;
mod page_made_again;
mod page_normaliser;
mod script_decoders;
mod script_escapes;
mod script_memory;
mod script_normaliser;
mod script_numbered_names;
mod script_numbers;
mod script_scopes;
mod script_token_list;
mod script_token_search;
mod script_tokeniser;
mod script_tokens;
mod script_writer;
mod style_images;
mod style_text;
mod tag_arguments;
pub(crate) mod text_in_chunks;
pub(crate) mod view_work;

use std::rc::Rc;

use debar_image::ObjectKind;
use debar_matching::INSTRUCTIONS_FOR_A_UNIT_ON_THE_CORPUS;
use debar_platform::input::{FileChange, InputError, ObjectBytes};

use crate::accounts::AccountsForItself;
use crate::byte_store::{Production, StoreError, released_unfinished, write_within};
use crate::context::{ModuleContext, PageScripts, PartOutcome, ViewSizeBound};
use crate::decoder_history::RoomLent;
use crate::facts::{Fact, LeftByASwitch, Unsupported};
use crate::formats::Format;
use crate::held_bytes::{ChargedRoom, HeldPieces, Pieces};
use crate::html::data_uris::DataUrisOfAPage;
pub use crate::html::narrowed_page::{WIDE_HTML_PAGES, WidePages, narrowed_unit};
use crate::html::output::Ready;
use crate::html::page_chunks::{PageInChunks, PageReading, Reread, ScriptsOfThePage};
use crate::html::page_made_again::{Form, PageMadeAgain};
use crate::html::page_normaliser::View;
pub(crate) use crate::html::script_normaliser::ScriptBounds;
use crate::html::style_images::{StyleDataWatch, StyleImages, StyleSearch};
use crate::html::tag_arguments::ScriptTagMemory;
use crate::html::view_work::{MostToWrite, UnpackingBound, to_write_and_match};
use crate::limits::Limit;
use crate::module::{
    FormatModule, ModuleError, ModuleOutput, Part, PartBytes, PartRole, PartSource, Stage, ViewOf,
};
use crate::object::Object;

pub use crate::html::links::{LinksInAText, links_in};
use crate::where_it_ends::WhereItEnds;

pub struct HtmlPages;

pub static HTML_PAGES: HtmlPages = HtmlPages;

pub const FORMAT: Format = Format {
    name: "html",
    kinds: &[ObjectKind::Html, ObjectKind::HtmlUtf16],
    found_inside: &[],
    opened_by: &[&HTML_PAGES, &WIDE_HTML_PAGES],
    ends: WhereItEnds::NotTold {
        because: "a text is read to the end of the object",
    },
    marked_away_from_its_first_byte: None,
};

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
                drop(kept);
                let later = later.no_longer_held();
                let room = context.room_lent_to_scripts();
                let reading = PageReading {
                    references: context.content_switches().character_references,
                    content: context.content_being_scanned(),
                    scripts: later.scripts.read_with_the_other_views(context, &room),
                    script_tags: ScriptTagMemory::the_same_each_time_within(
                        context.regenerated_reading(),
                    ),
                    _room_lent_to_scripts: Some(Rc::new(room)),
                };
                let mut facts = PageFacts::default();
                let made_again =
                    page_made_again(page, reading, context, refused, |chunks| facts.note(chunks))?;
                facts.name_a_script_tag_cut_for_its_memory(context);
                let later = later.made_again_from(&made_again);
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
    WithoutTagsNext(Object<'o>, LaterViews<'o>, MatchingFrom),
    ScriptsAsAPageNext(Object<'o>, Scripts<'o>, DataUrisFound, Option<MatchingRate>),
    ScriptsLeftNext(Object<'o>, ScriptsLeft<'o>),
    ScriptsAsTextNext(Object<'o>, ViewBytes<'o>, DataUrisFound),
    DataUrisNext(
        Object<'o>,
        Box<DataUrisOfAPage<'o>>,
        Option<ScriptsLeft<'o>>,
    ),
    Finished,
}

#[derive(Debug, Clone, Copy)]
struct MatchingFrom {
    units_spent_before: u64,
    bytes: u64,
}

impl MatchingFrom {
    fn here(page: &Object<'_>, view: &ViewBytes<'_>) -> Self {
        Self {
            units_spent_before: page.work().spent(),
            bytes: view.length(),
        }
    }

    fn rate(self, page: &Object<'_>) -> MatchingRate {
        MatchingRate {
            units: page.work().spent().saturating_sub(self.units_spent_before),
            bytes: self.bytes,
        }
    }
}

struct LaterViews<'o> {
    without_tags: Option<LaterView<'o>>,
    scripts: Scripts<'o>,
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

impl<'o> LaterView<'o> {
    const fn is_held(&self) -> bool {
        matches!(self.residence, LaterViewResidence::Held(_))
    }

    fn no_longer_held(self) -> Self {
        match self.residence {
            LaterViewResidence::Held(_) => Self {
                residence: LaterViewResidence::ProducedWhenMatched,
                ..self
            },
            LaterViewResidence::MadeAgain(_) | LaterViewResidence::ProducedWhenMatched => self,
        }
    }

    fn made_again_from(page: &Rc<PageMadeAgain<'o>>, view: View) -> Self {
        Self {
            length: page.length(Form::Normalised(view)),
            residence: LaterViewResidence::MadeAgain(Rc::clone(page)),
        }
    }
}

#[derive(Clone)]
enum ViewBytes<'o> {
    Kept(Rc<dyn ObjectBytes>),
    MadeAgain(Rc<PageMadeAgain<'o>>, View),
}

impl<'o> ViewBytes<'o> {
    fn length(&self) -> u64 {
        match self {
            Self::Kept(kept) => kept.length(),
            Self::MadeAgain(page, view) => page.length(Form::Normalised(*view)),
        }
    }

    fn matched_as(self, matched_as: ObjectKind) -> ModuleOutput<'o> {
        ModuleOutput::Part(Part {
            bytes: match self {
                Self::Kept(kept) => PartBytes::Kept(kept),
                Self::MadeAgain(page, view) => {
                    PartBytes::Regenerable(Box::new(page.form(Form::Normalised(view))))
                }
            },
            role: PartRole::View {
                matched_as,
                of: ViewOf::TheObject,
            },
        })
    }
}

enum Scripts<'o> {
    Whole(LaterView<'o>),
    UnpackedInPart(ScriptsUnpackedInPart<'o>),
}

impl Scripts<'_> {
    const fn length(&self) -> u64 {
        match self {
            Self::Whole(LaterView { length, .. })
            | Self::UnpackedInPart(ScriptsUnpackedInPart {
                scripts: LaterView { length, .. },
                ..
            }) => *length,
        }
    }

    fn no_longer_held(self) -> Self {
        match self {
            Self::Whole(scripts) => Self::Whole(scripts.no_longer_held()),
            Self::UnpackedInPart(in_part) => Self::UnpackedInPart(ScriptsUnpackedInPart {
                scripts: in_part.scripts.no_longer_held(),
                ..in_part
            }),
        }
    }

    const fn read_with_the_other_views(
        &self,
        context: &ModuleContext,
        room: &RoomLent,
    ) -> ScriptsOfThePage {
        match self {
            Self::Whole(_) => ScriptsOfThePage::Normalised {
                bounds: context.script_bounds_within(room),
                unpacking: UnpackingBound::NONE,
            },
            Self::UnpackedInPart(_) => ScriptsOfThePage::PassedOver,
        }
    }
}

struct ScriptsLeft<'o> {
    unpacked_in_part: ScriptsUnpackedInPart<'o>,
    kept: Option<Rc<dyn ObjectBytes>>,
    rate: MatchingRate,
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
                let matching = MatchingFrom::here(&page, &kept);
                *self = PageViews::WithoutTagsNext(page, later, matching);
                Ok(Some(kept.matched_as(ObjectKind::Html)))
            }
            PageViews::WithoutTagsNext(page, later, matching) => {
                let rate = Some(matching.rate(&page));
                if the_last_view_ended_the_page(context) {
                    return Ok(None);
                }
                let LaterViews {
                    without_tags,
                    scripts,
                    data_uris,
                } = later;
                let Some(without_tags) = without_tags else {
                    *self = PageViews::ScriptsAsAPageNext(page, scripts, data_uris, rate);
                    return self.next(context);
                };
                let scripts = if without_tags.is_held() {
                    scripts
                } else {
                    scripts.no_longer_held()
                };
                let Some(kept) = kept_later_view(&page, View::WithoutTags, without_tags, context)?
                else {
                    return Ok(None);
                };
                *self = PageViews::ScriptsAsAPageNext(page, scripts, data_uris, rate);
                Ok(Some(kept.matched_as(ObjectKind::Html)))
            }
            PageViews::ScriptsAsAPageNext(page, scripts, data_uris, rate) => {
                self.scripts_as_a_page(page, scripts, data_uris, rate, context)
            }
            PageViews::ScriptsLeftNext(page, left) => {
                let Some(kept) = left.unpacked_further_if_it_can_be(&page, context)? else {
                    return Ok(None);
                };
                *self = PageViews::ScriptsAsTextNext(page, kept.clone(), DataUrisFound::None);
                Ok(Some(kept.matched_as(ObjectKind::Html)))
            }
            PageViews::ScriptsAsTextNext(page, kept, data_uris) => {
                if the_last_view_ended_the_page(context) {
                    return Ok(None);
                }
                *self = data_uris_next(page, data_uris, context);
                Ok(Some(kept.matched_as(ObjectKind::Text)))
            }
            PageViews::DataUrisNext(page, data_uris, None) => {
                self.data_uris_after_the_scripts(page, data_uris, context)
            }
            PageViews::DataUrisNext(page, data_uris, Some(left)) => {
                self.data_uris_before_the_scripts(page, data_uris, left, context)
            }
            PageViews::Finished => Ok(None),
        }
    }
}

impl<'o> PageViews<'o> {
    fn data_uris_after_the_scripts(
        &mut self,
        page: Object<'o>,
        mut data_uris: Box<DataUrisOfAPage<'o>>,
        context: &mut ModuleContext,
    ) -> Result<Option<ModuleOutput<'o>>, ModuleError> {
        let file = data_uris.next_file(context)?;
        Ok(file.map(|file| {
            *self = PageViews::DataUrisNext(page, data_uris, None);
            ModuleOutput::Part(file)
        }))
    }

    fn data_uris_before_the_scripts(
        &mut self,
        page: Object<'o>,
        mut data_uris: Box<DataUrisOfAPage<'o>>,
        left: ScriptsLeft<'o>,
        context: &mut ModuleContext,
    ) -> Result<Option<ModuleOutput<'o>>, ModuleError> {
        if context.last_part() != Some(PartOutcome::StoppedByWhatIsSetAside) {
            match data_uris.next_file(context) {
                Ok(None) => {}
                Err(ModuleError::Store(StoreError::Refused(limit))) => context.reached(limit),
                file => {
                    *self = PageViews::DataUrisNext(page, data_uris, Some(left));
                    return Ok(file?.map(ModuleOutput::Part));
                }
            }
        }
        context.take_up_what_was_set_aside();
        *self = PageViews::ScriptsLeftNext(page, left);
        self.next(context)
    }

    fn scripts_as_a_page(
        &mut self,
        page: Object<'o>,
        scripts: Scripts<'o>,
        data_uris: DataUrisFound,
        rate: Option<MatchingRate>,
        context: &mut ModuleContext,
    ) -> Result<Option<ModuleOutput<'o>>, ModuleError> {
        if the_last_view_ended_the_page(context) {
            return Ok(None);
        }
        if scripts.length() > 0 && context.content_switches().page_scripts == PageScripts::LeftOut {
            *self = data_uris_next(page, data_uris, context);
            return Ok(Some(ModuleOutput::SwitchedOff(
                LeftByASwitch::WebPageScripts,
            )));
        }
        let scripts = match scripts {
            Scripts::Whole(scripts) if scripts.length == 0 => {
                *self = data_uris_next(page, data_uris, context);
                return self.next(context);
            }
            Scripts::Whole(scripts) => scripts,
            Scripts::UnpackedInPart(scripts) => {
                let mut left = ScriptsLeft {
                    unpacked_in_part: scripts,
                    kept: None,
                    rate: rate.unwrap_or_default(),
                };
                *self = match data_uris {
                    DataUrisFound::Some => {
                        left.keep_while_the_data_files_are_scanned(context)?;
                        let files = Box::new(data_uris_of(&page, context));
                        PageViews::DataUrisNext(page, files, Some(left))
                    }
                    DataUrisFound::None => PageViews::ScriptsLeftNext(page, left),
                };
                return self.next(context);
            }
        };
        let Some(kept) = kept_later_view(&page, View::Scripts, scripts, context)? else {
            return Ok(None);
        };
        *self = PageViews::ScriptsAsTextNext(page, kept.clone(), data_uris);
        Ok(Some(kept.matched_as(ObjectKind::Html)))
    }
}

impl<'o> LaterViews<'o> {
    fn no_longer_held(self) -> Self {
        Self {
            without_tags: self.without_tags.map(LaterView::no_longer_held),
            scripts: self.scripts.no_longer_held(),
            data_uris: self.data_uris,
        }
    }

    fn made_again_from(self, page: &Rc<PageMadeAgain<'o>>) -> Self {
        Self {
            without_tags: self
                .without_tags
                .map(|_| LaterView::made_again_from(page, View::WithoutTags)),
            scripts: match self.scripts {
                Scripts::Whole(_) => {
                    Scripts::Whole(LaterView::made_again_from(page, View::Scripts))
                }
                unpacked_in_part @ Scripts::UnpackedInPart(_) => unpacked_in_part,
            },
            data_uris: self.data_uris,
        }
    }
}

fn the_last_view_ended_the_page(context: &ModuleContext) -> bool {
    context.last_part() != Some(PartOutcome::Scanned)
}

fn passing_over_scripts(context: &ModuleContext) -> PageReading {
    PageReading::passing_over_scripts(
        context.content_switches().character_references,
        context.content_being_scanned(),
    )
}

fn data_uris_next<'o>(
    page: Object<'o>,
    data_uris: DataUrisFound,
    context: &ModuleContext,
) -> PageViews<'o> {
    match data_uris {
        DataUrisFound::None => PageViews::Finished,
        DataUrisFound::Some => {
            let files = Box::new(data_uris_of(&page, context));
            PageViews::DataUrisNext(page, files, None)
        }
    }
}

fn data_uris_of<'o>(page: &Object<'o>, context: &ModuleContext) -> DataUrisOfAPage<'o> {
    DataUrisOfAPage::new(
        page.clone(),
        &passing_over_scripts(context),
        context.regenerated_reading(),
    )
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
    let mut units_spent_before = page.work().spent();
    let unpacking = unpacking_in_the_first_pass(page);
    let room = context.room_lent_to_scripts();
    let reading = PageReading {
        references: context.content_switches().character_references,
        content: context.content_being_scanned(),
        scripts: ScriptsOfThePage::Normalised {
            bounds: context.script_bounds_within(&room),
            unpacking,
        },
        script_tags: ScriptTagMemory::within(context.regenerated_reading()),
        _room_lent_to_scripts: Some(Rc::new(room)),
    };
    let produced = produce_a_view(
        page,
        View::WithoutComments,
        Normalising::First {
            hold_without_tags: without_tags_bound == WithoutTags::Matched,
        },
        &reading,
        production.as_mut(),
        context.most_written_before_admission(),
        &|growth: Growth| context.charge_what_can_be_made_again(growth.bytes, growth.left_to_read),
    );
    let (kept, facts, without_tags, scripts) = match produced {
        Ok(produced) => {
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
            (kept, produced.facts, without_tags, scripts)
        }
        Err(refused) => {
            released_unfinished(production);
            units_spent_before = page.work().spent();
            let mut facts = PageFacts::default();
            let reading = PageReading {
                script_tags: ScriptTagMemory::the_same_each_time_within(
                    context.regenerated_reading(),
                ),
                ..reading
            };
            let made_again =
                page_made_again(page, reading, context, refused, |chunks| facts.note(chunks))?;
            let [without_tags, scripts] =
                LATER_VIEWS.map(|view| LaterView::made_again_from(&made_again, view));
            let first = ViewBytes::MadeAgain(made_again, View::WithoutComments);
            (Some(first), facts, without_tags, scripts)
        }
    };
    let instructions_but_for_unpacking =
        instructions(page.work().spent().saturating_sub(units_spent_before))
            .saturating_sub(facts.spent_on_unpacking);
    facts.name_a_script_tag_cut_for_its_memory(context);
    let scripts = if facts.unpacking_was_stopped {
        Scripts::UnpackedInPart(ScriptsUnpackedInPart {
            scripts,
            most_to_write_their_own_tokens: facts.most_to_write_the_scripts_own_tokens,
            left_out: facts.left_out,
            instructions_but_for_unpacking,
            most_spent_on_unpacking: unpacking.instructions,
        })
    } else {
        facts.left_out.name(context);
        Scripts::Whole(scripts)
    };
    Ok(FirstView {
        kept,
        style: facts.style_data_uris(),
        later: LaterViews {
            without_tags: (without_tags_bound == WithoutTags::Matched).then_some(without_tags),
            scripts,
            data_uris: DataUrisFound::counted(facts.data_uris),
        },
    })
}

fn page_made_again<'o>(
    page: &Object<'o>,
    reading: PageReading,
    context: &ModuleContext,
    refused: ModuleError,
    each_chunk: impl FnMut(&PageInChunks<'o>),
) -> Result<Rc<PageMadeAgain<'o>>, ModuleError> {
    let Some(memory) = context.places_kept_where_extra_content_did_not_fit(&refused) else {
        return Err(refused);
    };
    PageMadeAgain::of(page, reading, &memory, each_chunk)?
        .map(Rc::new)
        .ok_or(refused)
}

#[derive(Default)]
struct PageFacts {
    left_out: ScriptsLeftOut,
    a_script_tag_was_cut_for_its_memory: bool,
    unpacking_was_stopped: bool,
    spent_on_unpacking: u64,
    most_to_write_the_scripts_own_tokens: MostToWrite,
    data_uris: u64,
    style: StyleDataWatch,
    stopped_at_a_style_end: bool,
}

impl PageFacts {
    fn note(&mut self, chunks: &PageInChunks<'_>) {
        self.style.watch(chunks.style_text());
        self.left_out = ScriptsLeftOut {
            by_the_decoding_allowance: chunks.a_script_was_cut_by_the_decoding_allowance(),
            for_their_memory: chunks.a_script_was_left_out_for_its_memory(),
        };
        self.a_script_tag_was_cut_for_its_memory = chunks.a_script_tag_was_cut_for_its_memory();
        self.unpacking_was_stopped = chunks.unpacking_was_stopped();
        self.spent_on_unpacking = chunks.spent_on_unpacking();
        self.most_to_write_the_scripts_own_tokens = chunks.most_to_write_the_scripts_own_tokens();
        self.data_uris = chunks.data_uris_opened();
        self.stopped_at_a_style_end = chunks.stopped_at_a_style_end();
    }

    fn name_a_script_tag_cut_for_its_memory(&self, context: &mut ModuleContext) {
        if self.a_script_tag_was_cut_for_its_memory {
            context.reached_silently(Limit::RegeneratedReadingMemory);
        }
    }

    fn style_data_uris(&self) -> StyleDataUris {
        match (self.stopped_at_a_style_end, self.style.holds_a_data_uri()) {
            (true, _) => StyleDataUris::CutShortAtAStyleEnd,
            (false, true) => StyleDataUris::Held,
            (false, false) => StyleDataUris::NotHeld,
        }
    }
}

const PASSES_OVER_THE_SCRIPTS: u64 = 2;
const TIMES_THE_RATE_SEEN_SET_ASIDE: u64 = 2;
const FEWEST_BYTES_A_RATE_IS_SEEN_OVER: u64 = 4 * 1024;
const UNPACKING_IN_THE_FIRST_PASS_TAKES_ONE_PART_IN: u64 = 16;
const INSTRUCTIONS_TO_UNPACK_ORDINARY_SCRIPTS: u64 = 1_000_000_000;
const INSTRUCTIONS_TO_UNPACK_ORDINARY_SCRIPTS_FOR_A_BYTE_OF_THEIR_PAGE: u64 = 1_000;

fn instructions(units: u64) -> u64 {
    units.saturating_mul(INSTRUCTIONS_FOR_A_UNIT_ON_THE_CORPUS)
}

fn unpacking_in_the_first_pass(page: &Object<'_>) -> UnpackingBound {
    let Some(left) = page.work().left() else {
        return UnpackingBound::NONE;
    };
    let ordinary = page
        .length()
        .saturating_mul(INSTRUCTIONS_TO_UNPACK_ORDINARY_SCRIPTS_FOR_A_BYTE_OF_THEIR_PAGE)
        .max(INSTRUCTIONS_TO_UNPACK_ORDINARY_SCRIPTS);
    UnpackingBound {
        instructions: ordinary.min(instructions(
            left / UNPACKING_IN_THE_FIRST_PASS_TAKES_ONE_PART_IN,
        )),
        to_match_a_byte_it_adds: 0,
    }
}

#[derive(Debug, Clone, Copy, Default)]
struct MatchingRate {
    units: u64,
    bytes: u64,
}

impl MatchingRate {
    fn instructions_set_aside_a_byte(self) -> u64 {
        let beyond_what_every_byte_costs = instructions(self.units.saturating_sub(self.bytes))
            .div_ceil(self.bytes.max(FEWEST_BYTES_A_RATE_IS_SEEN_OVER));
        INSTRUCTIONS_FOR_A_UNIT_ON_THE_CORPUS.saturating_add(
            beyond_what_every_byte_costs.saturating_mul(TIMES_THE_RATE_SEEN_SET_ASIDE),
        )
    }
}

#[derive(Debug, Clone, Copy, Default)]
struct ScriptsLeftOut {
    by_the_decoding_allowance: bool,
    for_their_memory: bool,
}

impl ScriptsLeftOut {
    fn name(self, context: &mut ModuleContext) {
        if self.by_the_decoding_allowance {
            context.reached_silently(Limit::MostDecodedScriptBytes);
        }
        if self.for_their_memory {
            context.reached_silently(Limit::ScriptMemory);
        }
    }
}

struct ScriptsUnpackedInPart<'o> {
    scripts: LaterView<'o>,
    most_to_write_their_own_tokens: MostToWrite,
    left_out: ScriptsLeftOut,
    instructions_but_for_unpacking: u64,
    most_spent_on_unpacking: u64,
}

impl<'o> ScriptsLeft<'o> {
    fn instructions_to_match_a_byte(&self) -> u64 {
        self.rate
            .instructions_set_aside_a_byte()
            .saturating_mul(PASSES_OVER_THE_SCRIPTS)
    }

    fn unpacking_in_its_own_pass(&self, page: &Object<'_>) -> UnpackingBound {
        let Some(left) = page.work().left() else {
            return UnpackingBound::NONE;
        };
        let to_match_a_byte = self.instructions_to_match_a_byte();
        let scripts = &self.unpacked_in_part;
        UnpackingBound {
            instructions: instructions(left)
                .saturating_sub(scripts.instructions_but_for_unpacking)
                .saturating_add(to_write_and_match(scripts.scripts.length, 0))
                .saturating_sub(
                    scripts
                        .most_to_write_their_own_tokens
                        .instructions_with_matching(to_match_a_byte),
                ),
            to_match_a_byte_it_adds: to_match_a_byte,
        }
    }

    fn keep_while_the_data_files_are_scanned(
        &mut self,
        context: &mut ModuleContext,
    ) -> Result<(), ModuleError> {
        self.keep_what_is_held(context)?;
        context.set_aside_for_later_views(
            self.instructions_for_them_after_the_data_files()
                .div_ceil(INSTRUCTIONS_FOR_A_UNIT_ON_THE_CORPUS),
        );
        Ok(())
    }

    fn instructions_for_them_after_the_data_files(&self) -> u64 {
        let scripts = &self.unpacked_in_part;
        let own_tokens = scripts.most_to_write_their_own_tokens;
        let (most_bytes, to_make_them_again) = match self.kept {
            Some(_) => (scripts.scripts.length, 0),
            None => (
                scripts.scripts.length.max(own_tokens.bytes),
                scripts
                    .instructions_but_for_unpacking
                    .saturating_add(own_tokens.instructions_beside_the_bytes)
                    .saturating_add(scripts.most_spent_on_unpacking),
            ),
        };
        most_bytes
            .max(FEWEST_BYTES_A_RATE_IS_SEEN_OVER)
            .saturating_mul(self.instructions_to_match_a_byte())
            .saturating_add(to_make_them_again)
    }

    fn keep_what_is_held(&mut self, context: &ModuleContext) -> Result<(), ModuleError> {
        let scripts = &mut self.unpacked_in_part.scripts;
        if !scripts.is_held() {
            return Ok(());
        }
        let residence = std::mem::replace(
            &mut scripts.residence,
            LaterViewResidence::ProducedWhenMatched,
        );
        if let LaterViewResidence::Held(held) = residence {
            let mut production = context.produce()?;
            match held.moved_into(production.as_mut(), context.most_written_before_admission()) {
                Ok(()) => self.kept = Some(production.finished()),
                Err(refused) => {
                    let refused = ModuleError::Store(refused);
                    released_unfinished(production);
                    if context
                        .places_kept_where_extra_content_did_not_fit(&refused)
                        .is_none()
                    {
                        return Err(refused);
                    }
                }
            }
        }
        Ok(())
    }

    fn unpacked_further_if_it_can_be(
        mut self,
        page: &Object<'o>,
        context: &mut ModuleContext,
    ) -> Result<Option<ViewBytes<'o>>, ModuleError> {
        let unpacking = self.unpacking_in_its_own_pass(page);
        if unpacking.instructions > self.unpacked_in_part.most_spent_on_unpacking {
            drop(self);
            return scripts_unpacked_again_within(unpacking, page, context);
        }
        self.keep_what_is_held(context)?;
        let scripts = self.unpacked_in_part.scripts;
        let kept = match (self.kept, scripts.residence) {
            (Some(kept), _) => admitted(kept, scripts.length, context),
            (None, LaterViewResidence::MadeAgain(made_again)) => {
                Some(ViewBytes::MadeAgain(made_again, View::Scripts))
            }
            (None, _) => return scripts_unpacked_again_within(unpacking, page, context),
        };
        self.unpacked_in_part.left_out.name(context);
        context.cut_short_by(Limit::ScanTime);
        Ok(kept)
    }
}

fn scripts_unpacked_again_within<'o>(
    unpacking: UnpackingBound,
    page: &Object<'o>,
    context: &mut ModuleContext,
) -> Result<Option<ViewBytes<'o>>, ModuleError> {
    let mut production = context.produce()?;
    let most_written = context.most_written_before_admission();
    let room = context.room_lent_to_scripts();
    let reading = PageReading {
        references: context.content_switches().character_references,
        content: context.content_being_scanned(),
        scripts: ScriptsOfThePage::Normalised {
            bounds: context.script_bounds_within(&room),
            unpacking,
        },
        script_tags: ScriptTagMemory::NONE,
        _room_lent_to_scripts: Some(Rc::new(room)),
    };
    let produced = produce_a_view(
        page,
        View::Scripts,
        Normalising::Again,
        &reading,
        production.as_mut(),
        most_written,
        &|_| None,
    );
    let (kept, facts) = match produced {
        Ok(produced) => (
            admitted(production.finished(), produced.length, context),
            produced.facts,
        ),
        Err(refused) => {
            released_unfinished(production);
            let mut facts = PageFacts::default();
            let made_again =
                page_made_again(page, reading, context, refused, |chunks| facts.note(chunks))?;
            (Some(ViewBytes::MadeAgain(made_again, View::Scripts)), facts)
        }
    };
    facts.left_out.name(context);
    if facts.unpacking_was_stopped {
        context.cut_short_by(Limit::ScanTime);
    }
    Ok(kept)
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
    let room = context.room_lent_to_scripts();
    let reading = PageReading {
        references: context.content_switches().character_references,
        content: context.content_being_scanned(),
        scripts: match view {
            View::Scripts => ScriptsOfThePage::Normalised {
                bounds: context.script_bounds_within(&room),
                unpacking: UnpackingBound::NONE,
            },
            View::WithoutComments | View::WithoutTags => ScriptsOfThePage::PassedOver,
        },
        script_tags: ScriptTagMemory::NONE,
        _room_lent_to_scripts: Some(Rc::new(room)),
    };
    let written = match later.residence {
        LaterViewResidence::Held(held) => held
            .moved_into(production.as_mut(), most_written)
            .map_err(ModuleError::Store),
        _ if later.length == 0 => Ok(()),
        _ => produced_again_at_its_length(
            page,
            view,
            later.length,
            &reading,
            production.as_mut(),
            most_written,
        ),
    };
    if let Err(refused) = written {
        released_unfinished(production);
        let made_again = page_made_again(page, reading, context, refused, |_| {})?;
        return Ok(Some(ViewBytes::MadeAgain(made_again, view)));
    }
    Ok(admitted(production.finished(), later.length, context))
}

fn produced_again_at_its_length(
    page: &Object<'_>,
    view: View,
    measured: u64,
    reading: &PageReading,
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
) -> Option<ViewBytes<'static>> {
    if kept.length() < length && context.admit_a_view(length).is_err() {
        return None;
    }
    Some(ViewBytes::Kept(kept))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Normalising {
    First { hold_without_tags: bool },
    Again,
}

const LATER_VIEWS: [View; 2] = [View::WithoutTags, View::Scripts];

struct ProducedView {
    length: u64,
    facts: PageFacts,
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
    reading: &PageReading,
    production: &mut dyn Production,
    most_written: u64,
    charge: &dyn Fn(Growth) -> Option<ChargedRoom>,
) -> Result<ProducedView, ModuleError> {
    let reread = match normalising {
        Normalising::First { .. } => Reread::No,
        Normalising::Again => Reread::Yes,
    };
    let mut chunks = PageInChunks::new(page.clone(), reading);
    let mut facts = PageFacts::default();
    let mut held = LATER_VIEWS.map(|later| match normalising {
        Normalising::First { hold_without_tags } if later != view => {
            (later != View::WithoutTags || hold_without_tags).then(GrowingView::new)
        }
        Normalising::First { .. } | Normalising::Again => None,
    });
    while chunks.normalise_a_chunk(reread)? {
        let ready = chunks.ready();
        write_within(production, chunks.output(view).ready(ready), most_written)?;
        hold_within(&mut chunks, &mut held, ready, charge);
        facts.note(&chunks);
        chunks.let_go_of_what_is(ready);
    }
    let [without_tags, scripts] = held;
    Ok(ProducedView {
        length: chunks.output(view).length(),
        facts,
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

    use std::fmt::Write as _;

    use super::*;
    use crate::context::{CharacterReferences, ContentBeingScanned};
    use debar_matching::WorkMeter;

    use crate::byte_store::ProducedInMemory;
    use crate::held_bytes::{BoundedMemory, ProducedBytesHeld};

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

    fn reading(scripts: ScriptsOfThePage) -> PageReading {
        PageReading {
            references: CharacterReferences::NamedAndNumeric,
            script_tags: ScriptTagMemory::within(&BoundedMemory::default()),
            content: ContentBeingScanned::Required,
            scripts,
            _room_lent_to_scripts: None,
        }
    }

    fn every_script() -> PageReading {
        unpacked_within(u64::MAX)
    }

    fn unpacked_within(instructions: u64) -> PageReading {
        reading(ScriptsOfThePage::Normalised {
            bounds: ScriptBounds::default(),
            unpacking: UnpackingBound {
                instructions,
                to_match_a_byte_it_adds: 0,
            },
        })
    }

    fn in_chunks(page: Object<'_>) -> PageInChunks<'_> {
        PageInChunks::new(page, &every_script())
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
                reading(ScriptsOfThePage::PassedOver)
            }
            (Normalising::First { .. }, _) | (Normalising::Again, View::Scripts) => every_script(),
        };
        let mut production = ProducedInMemory::default();
        let produced = produce_a_view(
            page,
            view,
            normalising,
            &scripts,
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
            chunks.give_back_its_buffers();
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

    type PageWithItsViews<'a> = (&'a [u8], &'a [u8], &'a [u8], &'a [u8]);

    fn assert_views(pages: &[PageWithItsViews<'_>]) {
        for (page, without_comments, without_tags, scripts) in pages {
            let views =
                every_view_in_one_pass(&Object::held(page.to_vec(), WorkMeter::unlimited()));
            assert_eq!(
                views.each_ref().map(|view| view.escape_ascii().to_string()),
                [without_comments, without_tags, scripts]
                    .map(|view| view.escape_ascii().to_string()),
                "{}",
                page.escape_ascii()
            );
        }
    }

    #[test]
    fn the_byte_after_a_tag_opening_in_a_script_or_a_style_is_written_as_it_stands() {
        assert_views(&[
            (
                b"<html><style>B<&quot;-->",
                b"<html><style>b<&quot;-->",
                b" ",
                b"",
            ),
            (b"<html><style>B<'-->", b"<html><style>b<'-->", b" ", b""),
            (
                b"<html><style><\xc3\xa9b",
                b"<html><style><\xc3\xa9b",
                b" \x00",
                b"",
            ),
            (
                b"<html><script>a<</script>b",
                b"<html><script>a<</script>b",
                b" ",
                b"<script>a<</script>",
            ),
        ]);
    }

    #[test]
    fn a_reference_is_hexadecimal_when_an_x_follows_nothing_but_zeros() {
        assert_views(&[
            (b"<html>a&#0x41;b", b"<html>aab", b" a b", b""),
            (b"<html>&#00X42;b", b"<html>bb", b" b", b""),
            (b"<html>&#xx43;b", b"<html>cb", b" b", b""),
            (b"<html>a&#1x41;b", b"<html>a\x01x41;b", b" a x41;b", b""),
        ]);
    }

    #[test]
    fn a_reference_too_large_for_its_radix_goes_on_as_the_supported_format_goes_on() {
        assert_views(&[
            (b"<html>&#x800000000000000;b", b"<html>b", b" b", b""),
            (
                b"<html>&#x7ffffffffffffff;b",
                b"<html>&#xffff;b",
                b" b",
                b"",
            ),
            (
                b"<html>&#x7ffffffffffffff1;b",
                b"<html>&#xfff7;b",
                b" b",
                b"",
            ),
            (
                b"<html>&#xbbbbbbbbbbbbbbb1;b",
                b"<html>&#x554f;b",
                b" b",
                b"",
            ),
            (b"<html>&#x800000000000000f;b", b"<html>\x0fb", b" b", b""),
            (
                b"<html>&#922337203685477580;b",
                b"<html>&#xcccc;b",
                b" b",
                b"",
            ),
            (
                b"<html>&#9223372036854775807;b",
                b"<html>\xcc;b",
                b" ;b",
                b"",
            ),
        ]);
    }

    #[test]
    fn a_letter_a_link_names_by_number_keeps_its_case_in_the_page_without_tags() {
        assert_views(&[(
            b"<html><a href=\"&#65;BC&#x44;\">x",
            b"<html><a href=\"abcd\">x",
            b" ABCD x",
            b"",
        )]);
    }

    #[test]
    fn two_bytes_make_a_full_stop_in_a_link_as_they_do_in_text() {
        assert_views(&[
            (
                b"<html><a href=\"a\xa1Cb\">x",
                b"<html><a href=\"a.b\">x",
                b" a.b x",
                b"",
            ),
            (
                b"<html><a href=\xa1D\xa1Ob>x",
                b"<html><a href=..b>x",
                b" ..b x",
                b"",
            ),
        ]);
    }

    #[test]
    fn the_quotes_of_a_link_are_read_as_the_supported_format_reads_them() {
        assert_views(&[
            (
                b"<html><a href=\"one<b>\"\"two'>x",
                b"<html><a href=\"one<b>\"\"two\">x",
                b" one<b>\"\"two x",
                b"",
            ),
            (
                b"<html><a href=\"a'b\">x",
                b"<html><a href=\"a\"b\">x",
                b" a\"b x",
                b"",
            ),
            (
                b"<html><a href=\xe9\"b c\">x",
                b"<html><a href=\"\xe9b c\">x",
                b" \xe9b c x",
                b"",
            ),
        ]);
    }

    #[test]
    fn a_data_uri_starts_at_the_byte_after_its_scheme_however_the_scheme_is_written() {
        assert_views(&[
            (
                b"<html><a href=\"data:",
                b"<html><a href=\"data:",
                b" ",
                b"",
            ),
            (
                b"<html><a href=\"data&#58;text/plain,hi\">x",
                b"<html><a href=\"data\">x",
                b" x",
                b"",
            ),
        ]);
        for page in [
            b"<html><a href=\"data&#58;text/plain,hi\">x".as_slice(),
            b"<html><a href=&quot;data:text/plain,hi>x",
            b"<html><a href=d&#97;ta:text/plain,hi>x",
        ] {
            assert_eq!(
                data_uri_files_of(page),
                [b"From html-normalise\nContent-type: text/plain\n\nhi".to_vec()]
            );
        }
    }

    #[test]
    fn an_argument_after_a_data_uri_that_ends_in_its_media_type_has_a_name_of_its_own() {
        assert_views(&[
            (
                b"<html><img a=data:text src=b>x",
                b"<html><img a=data src=b>x",
                b" b x",
                b"",
            ),
            (
                b"<html><img a='data:' src='b'>x",
                b"<html><img a=\"data\" src=\"b\">x",
                b" b x",
                b"",
            ),
            (
                b"<html><img a=data:,b src=b>x",
                b"<html><img a=datasrc=b>x",
                b" x",
                b"",
            ),
        ]);
    }

    #[test]
    fn a_script_is_read_up_to_the_first_byte_after_its_end_tag_that_is_not_whitespace() {
        assert_views(&[
            (
                b"<html><script>'</script>  \t\r\n x",
                b"<html><script>\"</script>x",
                b" x",
                b"<script>\"</script>      \"</script>",
            ),
            (
                b"<html><script>'</script> \n",
                b"<html><script>\"</script>",
                b" ",
                b"<script>\"</script>  \"</script>",
            ),
            (
                b"<html><script>'</script  >x",
                b"<html><script>\"</script>x",
                b" >x",
                b"<script>\"</script  \"</script>",
            ),
        ]);
    }

    #[test]
    fn a_full_stop_of_two_bytes_in_text_takes_its_lead_with_it() {
        assert_views(&[
            (
                b"<html>a\xa1Cb c\xa1Dd",
                b"<html>a.\x00b c.\x00d",
                b" a.\x00b c.\x00d",
                b"",
            ),
            (
                b"<html>a\xa1CCb\xa1D d",
                b"<html>a.\x00cb.\x00 d",
                b" a.\x00cb.\x00 d",
                b"",
            ),
        ]);
    }

    #[test]
    fn a_letter_after_a_tag_opening_in_a_script_or_a_style_is_lowercased() {
        assert_views(&[
            (
                b"<html><script>a<Bc</script>d",
                b"<html><script>a<bc</script>d",
                b" d",
                b"<script>a<bc</script>",
            ),
            (
                b"<html><style>a<Bc</style>d",
                b"<html><style>a<bc</style>d",
                b" d",
                b"",
            ),
        ]);
    }

    #[test]
    fn an_argument_named_apart_from_its_data_uri_joins_its_name_to_the_next() {
        assert_views(&[(
            b"<html><img a =data:,b src=b>x",
            b"<html><img a=datasrc=b>x",
            b" x",
            b"",
        )]);
    }

    #[test]
    fn a_line_end_beside_an_escape_or_in_a_reference_of_a_data_uri_is_data() {
        for (page, data) in [
            (
                b"<html><a href=\"data:,A%41\rB\">x".as_slice(),
                b"AA\rB".as_slice(),
            ),
            (b"<html><a href=\"data:,A%41\r\nB\">x", b"AA\r\nB"),
            (b"<html><a href=\"data:,A&#6\r5;B\">x", b"A\r5;B"),
            (b"<html><a href=\"data:,A&#65\rB\">x", b"A\rB"),
        ] {
            assert_eq!(
                data_uri_files_of(page),
                [[b"From html-normalise\nContent-type: \n\n", data].concat()],
                "{}",
                page.escape_ascii()
            );
        }
    }

    #[test]
    fn a_quote_behind_a_broken_escape_is_data_wherever_the_escape_lies_in_a_long_page() {
        let opening = b"<html><a href=\"data:,";
        for escape_at in 8184..8196 {
            let letters = vec![b'a'; escape_at - opening.len()];
            let page = [opening.as_slice(), &letters, b"%\\\"b\">x"].concat();
            assert_eq!(
                data_uri_files_of(&page),
                [[
                    b"From html-normalise\nContent-type: \n\n".as_slice(),
                    &letters,
                    b"%0\"b"
                ]
                .concat()],
                "an escape at byte {escape_at}"
            );
        }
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
    fn an_encoded_script_is_decoded_behind_what_stands_before_it_in_its_tag() {
        assert_views(&[
            (
                b"<html><script language=\"VBScript.Encode\">Dim X\n #@~^EgAAAA==.!xcrb@!4@*r#p@#@&WQMAAA==^#~@</script><i>I</i></html>",
                b"<html><script language=\"vbscript.encode\"><script language=\"vbscript\">dim x  run(\"a<b>\");</script><i>i</i></html>",
                b" i ",
                b"<script>dim x run(\"a<b>\");</script>",
            ),
        ]);
    }

    #[test]
    fn a_piece_that_holds_an_encoded_script_is_read_as_it_stands_and_again_from_its_mark() {
        assert_views(&[
            (
                b"<html><%@ language=jscript.encode %>#@~^EgAAAA==.!xcrb@!4@*r#p@#@&WQMAAA==^#~@<script>#@~^EgAAAA==.!xcrb@!4@*r#p@#@&WQMAAA==^#~@</script></html>",
                b"<html><%@ language=jscript.encode %>//~^egaaaa==.!xcrb@!4@*r#p@#@&wqmaaa==^#~@<script>#@~^egaaaa==.!xcrb@!4@*r#p@#@&wqmaaa==^#~@</script></html>run(\"a<b>\"); <script>#@~^egaaaa==.!xcrb@!4@*r#p@#@&wqmaaa==^#~@</script></html>",
                b" //~^egaaaa==.!xcrb@!4@*r#p@#@ ==^#~@ run(\"a \"); ",
                b"<script>~^egaaaa==.!xcrb!4*r p&wqmaaa==^~</script>\n<script>~^egaaaa==.!xcrb!4*r p&wqmaaa==^~</script>",
            ),
            (
                b"<html><%@ language=jscript.encode %><b>t</b>#@~^EgAAAA==.!xcrb@!4@*r#p@#@&WQMAAA==^#~@<script>v=1;</script><script language=x>",
                b"<html><%@ language=jscript.encode %><b>t</b>//~^egaaaa==.!xcrb@!4@*r#p@#@&wqmaaa==^#~@<script>v=1;</script><script language=x>run(\"a<b>\"); <script>v=1;</script><script language=x>",
                b" t //~^egaaaa==.!xcrb@!4@*r#p@#@ ==^#~@ run(\"a \"); ",
                b"<script>v=1;</script>\n<script>v=1;</script>",
            ),
            (
                b"<html><%@ language=jscript.encode %>\n#@~^EgAAAA==.!xcrb@!\n4@*r#p@#@&WQMAAA==^#~@\nT</html>",
                b"<html><%@ language=jscript.encode %>//~^egaaaa==.!xcrb@! 4@*r#p@#@&wqmaaa==^#~@ t</html>run(\"a<2b>o`x o+gebw~:$)b\xff]<swm_:>",
                b" //~^egaaaa==.!xcrb@! 4@*r#p@#@ ==^#~@ t run(\"a o`x o+gebw~:$)b\x00] ",
                b"",
            ),
        ]);
    }

    #[test]
    fn what_an_encoded_script_cuts_off_is_kept_for_what_comes_next() {
        assert_views(&[
            (
                b"<html><%@ language=jscript.encode %>x<% &eac#@~^EgAAAA==.!xcrb@!4@*r#p@#@&WQMAAA==^#~@ &ute; y &amp; z</html>",
                b"<html><%@ language=jscript.encode %>x<% &eac//~^egaaaa==.!xcrb@!4@*r#p@#@&wqmaaa==^#~@ &ute; y &amp; z</html>run(\"a<b>\"); &ute; y & z</html>",
                b" x run(\"a \"); y z ",
                b"",
            ),
            (
                b"<html><%@ language=jscript.encode %><a href=\"one\" #@~^EgAAAA==.!xcrb@!4@*r#p@#@&WQMAAA==^#~@ <a href=\"two\">t</a> <img src=x></html>",
                b"<html><%@ language=jscript.encode %><a href=\"one\" //~^egaaaa==.!xcrb@!4@*r#p@#@&wqmaaa==^#~@ <a href=\"two\">t</a><img src=x></html>run(\"a<b>\"); <a href=\"two\">t</a><img src=x></html>",
                b" one t x run(\"a \"); two t x ",
                b"",
            ),
        ]);
    }

    #[test]
    fn a_name_an_encoded_script_cuts_off_goes_on_in_the_next_entity() {
        assert_views(&[
            (
                b"<html><%@ language=jscript.encode %>#@~^EgAAAA==.!xcrb@!4@*r#p@#@&WQMAAA==^#~@ &ute; y &eac",
                b"<html><%@ language=jscript.encode %>//~^egaaaa==.!xcrb@!4@*r#p@#@&wqmaaa==^#~@ &ute; y run(\"a<b>\"); \xe9 y &eac",
                b" //~^egaaaa==.!xcrb@!4@*r#p@#@ ==^#~@ y run(\"a \"); y ",
                b"",
            ),
            (
                b"<html><%@ language=jscript.encode %>#@~^EgAAAA==.!xcrb@!4@*r#p@#@&WQMAAA==^#~@ <b>plain</b> &amp",
                b"<html><%@ language=jscript.encode %>//~^egaaaa==.!xcrb@!4@*r#p@#@&wqmaaa==^#~@ <b>plain</b>run(\"a<b>\"); <b>plain</b>&ampamp",
                b" //~^egaaaa==.!xcrb@!4@*r#p@#@ ==^#~@ plain run(\"a \"); plain ",
                b"",
            ),
            (
                b"<html><%@ language=jscript.encode %>#@~^EgAAAA==.!xcrb@!4@*r#p@#@&WQMAAA==^#~@ &x &am",
                b"<html><%@ language=jscript.encode %>//~^egaaaa==.!xcrb@!4@*r#p@#@&wqmaaa==^#~@ &x run(\"a<b>\"); &amx &am",
                b" //~^egaaaa==.!xcrb@!4@*r#p@#@ ==^#~@ run(\"a \"); ",
                b"",
            ),
        ]);
    }

    #[test]
    fn a_style_left_behind_a_piece_shortened_by_decoding_ends_the_page() {
        assert_views(&[
            (
                b"<html><%@ language=jscript.encode %>#@~^EgAAAA==.!xcrb@!4@*r#p@#@&WQMAAA==^#~@<b>t</b><style>a{b:c}",
                b"<html><%@ language=jscript.encode %>//~^egaaaa==.!xcrb@!4@*r#p@#@&wqmaaa==^#~@<b>t</b><style>a{b:c}run(\"a<b>\");<b>t</b><style>a{b:c}",
                b" //~^egaaaa==.!xcrb@!4@*r#p@#@ ==^#~@ t ",
                b"",
            ),
        ]);
    }

    #[test]
    fn a_style_that_starts_behind_what_decoding_leaves_of_its_piece_ends_the_page_there() {
        const TAKEN_AWAY_BY_DECODING: usize = 16;
        let goes_on = |style: &[u8]| {
            let page = [
                b"<html><%@ language=jscript.encode %>#@~^EgAAAA==.!xcrb@!4@*r#p@#@&WQMAAA==^#~@<style>"
                    .as_slice(),
                style,
                b" </style><p>after</p>",
                &vec![b'z'; 8191],
            ]
            .concat();
            let [without_comments, ..] =
                every_view_in_one_pass(&Object::held(page, WorkMeter::unlimited()));
            memchr::memmem::find(&without_comments, b"after").is_some()
        };

        let lengths_that_end_the_page: Vec<usize> = (1..2 * TAKEN_AWAY_BY_DECODING)
            .filter(|length| !goes_on(&vec![b'a'; *length]))
            .map(|length| length + b" ".len())
            .collect();

        assert_eq!(
            lengths_that_end_the_page,
            (2..TAKEN_AWAY_BY_DECODING).collect::<Vec<_>>()
        );
    }

    #[test]
    fn arguments_cut_off_by_encoded_scripts_share_the_room_of_a_script_tag_and_are_named_past_it() {
        const ROOM: u64 = 400_000;
        let longer_than_a_piece = vec![b'z'; 9_000];
        let read = |pieces: usize, closing: &[u8]| {
            let piece = [
                b"<x".as_slice(),
                &b" a=1".repeat(900),
                b" #@~^AAAAAA==AAAAAA==^#~@\n",
            ]
            .concat();
            let page = [
                b"<html><%@ language=jscript.encode %>".as_slice(),
                &piece.repeat(pieces),
                &longer_than_a_piece,
                b"\n",
                &piece,
                &longer_than_a_piece,
                closing,
            ]
            .concat();
            let reading = PageReading {
                script_tags: ScriptTagMemory::within(&BoundedMemory::bounded_by(Some(ROOM))),
                ..every_script()
            };
            let mut chunks =
                PageInChunks::new(Object::held(page, WorkMeter::unlimited()), &reading);
            let mut most_held = 0;
            while chunks.normalise_a_chunk(Reread::No).unwrap() {
                for view in View::ALL {
                    chunks.output(view).let_go_of(Ready::Every);
                }
                most_held = most_held.max(chunks.bytes_a_place_holds());
            }
            (chunks.a_script_tag_was_cut_for_its_memory(), most_held)
        };
        let script = b"<script language=jscript.encode>x</script>".as_slice();

        let (one_was_cut, _) = read(1, script);
        let (many_were_cut, most_held) = read(60, script);
        let (a_plain_tag_was_cut, _) = read(60, b"<b>");

        assert!(!one_was_cut);
        assert!(many_were_cut);
        assert!(!a_plain_tag_was_cut);
        assert!((ROOM / 2..ROOM * 2).contains(&most_held), "{most_held}");
    }

    #[test]
    fn data_uris_on_both_sides_of_an_encoded_script_are_written_when_each_is_handed_on_alone() {
        let page = b"<html><%@ language=jscript.encode %><img src=\"data:,one\">\
#@~^EgAAAA==.!xcrb@!4@*r#p@#@&WQMAAA==^#~@<img src=\"data:,two\">";
        let file =
            |data: &str| format!("From html-normalise\nContent-type: \n\n{data}").into_bytes();
        assert_eq!(
            data_uri_files_of(page),
            [file("one"), file("two"), file("two")]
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
    fn line_ends_right_after_the_comma_of_a_data_uri_are_read_as_text() {
        assert_eq!(
            data_uri_files_of(b"<html><a x=\"data:,\r\n\r\nb\" y=data:,\rc>"),
            [
                b"From html-normalise\nContent-type: \n\n \r\nb".to_vec(),
                b"From html-normalise\nContent-type: \n\nc".to_vec()
            ]
        );
    }

    #[test]
    fn a_data_uri_that_ends_the_page_at_its_comma_or_in_an_escape_holds_no_more() {
        assert_eq!(
            data_uri_files_of(b"<html><a x=\"data:,"),
            Vec::<Vec<u8>>::new()
        );
        assert_eq!(
            data_uri_files_of(b"<html><a x=\"data:,b%41"),
            [b"From html-normalise\nContent-type: \n\nb".to_vec()]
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
                &reading(ScriptsOfThePage::Normalised {
                    bounds: ScriptBounds {
                        decoding_allowance: None,
                        most_held: Some(MOST_HELD),
                    },
                    unpacking: UnpackingBound::NONE,
                }),
            );
            while chunks.normalise_a_chunk(Reread::No).unwrap() {
                chunks.output(View::Scripts).let_go_of(Ready::Every);
            }
            chunks.a_script_was_left_out_for_its_memory()
        };

        assert!(!left_out_of(1));
        assert!(!left_out_of(3));
    }

    fn page_of_scripts_to_unpack(scripts: usize, words: usize) -> (Vec<u8>, Vec<String>) {
        let mut page = "<html>before <b> ".to_owned();
        let mut as_they_stand = Vec::new();
        for script in 0..scripts {
            let (packed, declared) = ("0 ".repeat(words), format!("var a{script}=1;"));
            write!(
                page,
                "<script>{declared}eval(function(p,a,c,k){{}}('{packed}',9,1,'b;var z',0,0));q()</script>"
            )
            .unwrap();
            as_they_stand.push(format!(
                "<script>var n000=1;eval(function(n001,n002,n003,n004){{}}(\"{packed}\",9,1,\"b;var z\",0,0));q()</script>"
            ));
        }
        page.push_str(" after <i>");
        (page.into_bytes(), as_they_stand)
    }

    fn views_unpacked_within(page: &Object<'_>, instructions: u64) -> ([Vec<u8>; 3], bool, u64) {
        let mut chunks = PageInChunks::new(page.clone(), &unpacked_within(instructions));
        while chunks.normalise_a_chunk(Reread::No).unwrap() {}
        let views = View::ALL.map(|view| chunks.output(view).ready(Ready::Every).to_vec());
        (
            views,
            chunks.unpacking_was_stopped(),
            chunks.spent_on_unpacking(),
        )
    }

    #[test]
    fn once_unpacking_is_stopped_every_later_script_is_written_as_it_stands() {
        const SCRIPTS: usize = 12;
        for words in [10, 3_000] {
            let (page, as_they_stand) = page_of_scripts_to_unpack(SCRIPTS, words);
            let page = Object::held(page, WorkMeter::unlimited());
            let ([without_comments, without_tags, unpacked], stopped, whole) =
                views_unpacked_within(&page, u64::MAX);
            assert!(!stopped);
            let unpacked = String::from_utf8(unpacked).unwrap();
            let unpacked: Vec<&str> = unpacked.split_inclusive("</script>").collect();
            assert_eq!(unpacked.len(), SCRIPTS);

            let mut unpacked_before_the_stop = Vec::new();
            for part in 0..=40 {
                let allowed = whole / 40 * part;
                let (views, stopped, spent) = views_unpacked_within(&page, allowed);
                assert_eq!(views[..2], [without_comments.clone(), without_tags.clone()]);
                assert!(
                    spent <= allowed + whole / (u64::try_from(SCRIPTS).unwrap()),
                    "{spent} spent of {allowed}"
                );
                let written = String::from_utf8(views[2].clone()).unwrap();
                let written: Vec<&str> = written.split_inclusive("</script>").collect();
                let whole_ones = (0..SCRIPTS)
                    .take_while(|&script| written[script] == unpacked[script])
                    .count();
                assert!(stopped || whole_ones == SCRIPTS);
                for script in whole_ones..SCRIPTS {
                    assert_eq!(
                        written[script].trim_start(),
                        as_they_stand[script],
                        "script {script} within {allowed}"
                    );
                }
                unpacked_before_the_stop.push(whole_ones);
            }
            assert_eq!(unpacked_before_the_stop.first(), Some(&0));
            assert!(unpacked_before_the_stop.is_sorted());
            assert!(unpacked_before_the_stop.contains(&(SCRIPTS / 2)));
        }
    }

    #[test]
    fn what_is_set_aside_covers_writing_and_matching_what_was_unpacked() {
        const TO_MATCH_A_BYTE: u64 = 74;
        const ONE_STEP: u64 = 3_000_000;
        const PACKED: &str = "eval(function(p,a,c,k){}('";
        let nested = format!(
            "{}dF('%66unction(){{var a=1;%62(%27x%27);0');{}",
            "function(){".repeat(40),
            "}".repeat(40)
        );
        let in_two_steps = format!(
            "{PACKED}{}',9,1,'a(1.5,c)|eval(\\'\\'b=2;\\'\\')',0,0));",
            "0 1 ".repeat(2_000)
        );
        let scripts = [
            format!("{PACKED}{}',9,1,'1.1 ',0,0));", "0 ".repeat(9_000)),
            format!("{PACKED}{}',9,1,'b;var z',0,0));", "0 ".repeat(9_000)),
            format!("{PACKED}{}',9,1,'\"text\"+',0,0));", "0 ".repeat(9_000)),
            format!(
                "{PACKED}{}',9,1,'{}',0,0));",
                "0 ".repeat(200),
                ";".repeat(32)
            )
            .repeat(60),
            in_two_steps,
            nested.repeat(200),
        ];
        for (at, script) in scripts.iter().enumerate() {
            let page = format!("<html><script>{script}</script>").into_bytes();
            let made_within = |instructions_allowed: u64| {
                let work = WorkMeter::unlimited();
                let page = Object::held(page.clone(), work.clone());
                let mut production = ProducedInMemory::default();
                let produced = produce_a_view(
                    &page,
                    View::Scripts,
                    Normalising::Again,
                    &reading(ScriptsOfThePage::Normalised {
                        bounds: ScriptBounds::default(),
                        unpacking: UnpackingBound {
                            instructions: instructions_allowed,
                            to_match_a_byte_it_adds: TO_MATCH_A_BYTE,
                        },
                    }),
                    &mut production,
                    u64::MAX,
                    &no_room,
                )
                .unwrap();
                (
                    instructions(work.spent()) + produced.length * TO_MATCH_A_BYTE,
                    produced,
                )
            };
            let (as_it_stands, _) = made_within(0);
            let (whole, _) = made_within(u64::MAX);
            for part in 1..=20 {
                let allowed = (whole - as_it_stands) / 20 * part;
                let (needed, _) = made_within(allowed);
                assert!(
                    needed <= as_it_stands + allowed + ONE_STEP,
                    "script {at}: {needed} needed, {as_it_stands} and {allowed} set aside"
                );
            }
        }
    }

    const LONG_TEXT_BYTES: usize = 40_000;

    fn scripts_unpacked_in_every_way() -> [(&'static str, String); 8] {
        const LAYERS: usize = 6;
        let long = "a".repeat(LONG_TEXT_BYTES);
        let half = "a".repeat(LONG_TEXT_BYTES / 2);
        let quoted = |text: &str| text.replace('\\', "\\\\").replace('\'', "\\x27");
        let evaluated = |text: &str| format!(";eval('{}');", quoted(text));
        let shifted = |text: &str| {
            let text = text.replace('%', "%2525").replace('\'', "%2527");
            format!(";dF('{text}0');")
        };
        let packed = |text: &str, words: &str| {
            format!(
                "eval(function(p,a,c,k){{}}('{}',10,1,'{}',0,0));",
                quoted(text),
                quoted(words)
            )
        };
        let packed_for_a_name =
            |text: &str| format!("function f(p,a,c,k){{}}f('{}',10,1,'',0,0);", quoted(text));
        let packed_in_two_calls = |text: &str| {
            let (first, second) = text.split_at(text.len() / 2);
            format!(
                "function f(p,a,c,k){{}}f('{}',10,1,'',0,0);f('{}',10,1,'',0,0);",
                quoted(first),
                quoted(second)
            )
        };
        let in_layers = |layer: &dyn Fn(&str) -> String| {
            (0..LAYERS).fold(format!("x='{long}';"), |text, _| layer(&text))
        };
        [
            ("strings evaluated", in_layers(&evaluated)),
            ("strings shifted", in_layers(&shifted)),
            ("text packed", in_layers(&|text| packed(text, ""))),
            ("words packed", in_layers(&|text| packed("0", text))),
            ("text packed for a name", in_layers(&packed_for_a_name)),
            ("text packed in two calls", in_layers(&packed_in_two_calls)),
            (
                "strings joined as they are unpacked",
                evaluated(&format!("x='{half}'+'{half}';")).repeat(LAYERS),
            ),
            (
                "text that grows after a comment was dropped",
                evaluated(&format!(
                    "/*{long}*/{}",
                    packed(&"0 ".repeat(LAYERS), &long)
                )),
            ),
        ]
    }

    #[allow(clippy::arithmetic_side_effects)]
    fn scripts_made_within(
        script: &str,
        instructions_allowed: u64,
        to_match_a_byte_it_adds: u64,
    ) -> (u64, ProducedView) {
        let work = WorkMeter::unlimited();
        let page = format!("<html><script>{script}</script>").into_bytes();
        let produced = produce_a_view(
            &Object::held(page, work.clone()),
            View::Scripts,
            Normalising::Again,
            &reading(ScriptsOfThePage::Normalised {
                bounds: ScriptBounds::default(),
                unpacking: UnpackingBound {
                    instructions: instructions_allowed,
                    to_match_a_byte_it_adds,
                },
            }),
            &mut ProducedInMemory::default(),
            u64::MAX,
            &no_room,
        )
        .unwrap();
        let to_match_it = produced.length * to_match_a_byte_it_adds;
        (instructions(work.spent()) + to_match_it, produced)
    }

    #[test]
    fn unpacking_needs_room_for_its_steps_and_for_the_text_written_in_the_end() {
        const TO_MATCH_A_BYTE: u64 = 74;
        const PARTS_OF_A_TEXT: u64 = 8;
        let after_short_names = format!(
            "eval(function(p,a,c,k){{}}('0 0 0 0 0 0 ',10,1,'{}',{},0));",
            "a".repeat(LONG_TEXT_BYTES),
            "a+".repeat(LONG_TEXT_BYTES / 20)
        );
        let joined = format!(
            ";eval('{}\\x27c\\x27');",
            "\\x27abcdefgh\\x27+".repeat(LONG_TEXT_BYTES / 8)
        );
        for (name, script) in scripts_unpacked_in_every_way().into_iter().chain([
            (
                "text that grows where short names were dropped",
                after_short_names,
            ),
            ("strings joined into one", joined),
        ]) {
            let made_within = |instructions_allowed: u64| {
                scripts_made_within(&script, instructions_allowed, TO_MATCH_A_BYTE)
            };

            let (as_it_stands, standing) = made_within(0);
            let (needed, whole) = made_within(u64::MAX);
            let kept_back_beyond_what_stands = to_write_and_match(
                standing.facts.most_to_write_the_scripts_own_tokens.bytes - standing.length,
                TO_MATCH_A_BYTE,
            );
            let unpacking = needed - as_it_stands - kept_back_beyond_what_stands;
            let part_of_a_text =
                u64::try_from(LONG_TEXT_BYTES).unwrap() * TO_MATCH_A_BYTE / PARTS_OF_A_TEXT;
            let (_, with_room) = made_within(unpacking + part_of_a_text);
            let (_, without_room) = made_within(unpacking - part_of_a_text);

            assert!(
                whole.length > u64::try_from(LONG_TEXT_BYTES).unwrap(),
                "{name}: {} bytes",
                whole.length
            );
            assert!(
                whole.facts.spent_on_unpacking > PARTS_OF_A_TEXT * part_of_a_text,
                "{name}: {} instructions",
                whole.facts.spent_on_unpacking
            );
            assert!(!with_room.facts.unpacking_was_stopped, "{name}");
            assert_eq!(with_room.length, whole.length, "{name}");
            assert!(without_room.facts.unpacking_was_stopped, "{name}");
        }
    }

    #[test]
    fn the_most_the_scripts_own_tokens_take_is_known_once_they_are_unpacked() {
        const PARTS_OF_WHAT_THEY_TAKE: u64 = 8;
        let junk = "1.5 name 'text' ".repeat(2_000);
        let long_name = "w".repeat(200);
        let shrinking = [
            (
                "words never used",
                format!(
                    "eval(function(p,a,c,k){{}}('b',10,1,'{}',0,0));",
                    "w".repeat(LONG_TEXT_BYTES)
                ),
            ),
            (
                "arguments never read",
                format!("eval(function(p,a,c,k){{}}('b',10,1,'',{junk},0));"),
            ),
            (
                "a comment",
                format!(";eval('/*{}*/a');b", "w".repeat(LONG_TEXT_BYTES)),
            ),
            (
                "a string of many joined",
                format!(";eval('{}\\x27c\\x27');b", "\\x27abc\\x27+".repeat(500)),
            ),
            (
                "a long name declared by what is unpacked",
                format!(
                    "{}eval('var {long_name};');",
                    format!("{long_name};").repeat(500)
                ),
            ),
        ];
        for (name, script) in scripts_unpacked_in_every_way().into_iter().chain(shrinking) {
            let (_, standing) = scripts_made_within(&script, 0, 0);
            let (_, unpacked) = scripts_made_within(&script, u64::MAX, 0);
            let most = unpacked.facts.most_to_write_the_scripts_own_tokens.bytes;

            assert_ne!(unpacked.length, standing.length, "{name}");
            assert_eq!(
                standing.facts.most_to_write_the_scripts_own_tokens,
                unpacked.facts.most_to_write_the_scripts_own_tokens,
                "{name}"
            );
            assert!(
                most >= standing.length,
                "{name}: {most} for {}",
                standing.length
            );
            assert!(
                most <= standing.length + standing.length / PARTS_OF_WHAT_THEY_TAKE,
                "{name}: {most} for {}",
                standing.length
            );
        }
    }

    #[test]
    fn names_are_counted_as_the_page_holds_them_where_unpacking_undeclares_them() {
        let long_name = "w".repeat(200);
        let script = format!(
            "function f({long_name}){{eval('}}');{}",
            format!("{long_name};").repeat(500)
        );
        let (_, standing) = scripts_made_within(&script, 0, 0);
        let (_, unpacked) = scripts_made_within(&script, u64::MAX, 0);

        assert!(unpacked.length > 10 * standing.length);
        assert!(standing.facts.most_to_write_the_scripts_own_tokens.bytes >= unpacked.length);
    }

    #[test]
    fn what_a_script_left_out_for_its_memory_gave_back_is_known() {
        const MOST_HELD: u64 = 1_000_000;
        let shrinking = format!(
            "eval(function(p,a,c,k){{}}('b',10,1,'{}',0,0));",
            "w".repeat(LONG_TEXT_BYTES)
        );
        let growing = format!(
            "eval(function(p,a,c,k){{}}('{}',10,1,'1.5;1.5;1.5;1.5;1.5;1.5;',0,0));",
            "0 ".repeat(LONG_TEXT_BYTES)
        );
        let page = format!("<html><script>{shrinking}{growing}</script>").into_bytes();
        let produced = produce_a_view(
            &Object::held(page, WorkMeter::unlimited()),
            View::Scripts,
            Normalising::Again,
            &reading(ScriptsOfThePage::Normalised {
                bounds: ScriptBounds {
                    most_held: Some(MOST_HELD),
                    ..ScriptBounds::default()
                },
                unpacking: UnpackingBound::NONE,
            }),
            &mut ProducedInMemory::default(),
            u64::MAX,
            &no_room,
        )
        .unwrap();

        assert!(produced.facts.left_out.for_their_memory);
        assert_eq!(produced.length, 0);
        assert!(
            produced.facts.most_to_write_the_scripts_own_tokens.bytes
                >= u64::try_from(LONG_TEXT_BYTES).unwrap()
        );
    }

    fn scripts_left(
        length: u64,
        most_to_write_their_own_tokens: MostToWrite,
        instructions_but_for_unpacking: u64,
        most_spent_on_unpacking: u64,
    ) -> ScriptsLeft<'static> {
        ScriptsLeft {
            unpacked_in_part: ScriptsUnpackedInPart {
                scripts: LaterView {
                    length,
                    residence: LaterViewResidence::ProducedWhenMatched,
                },
                most_to_write_their_own_tokens,
                left_out: ScriptsLeftOut::default(),
                instructions_but_for_unpacking,
                most_spent_on_unpacking,
            },
            rate: MatchingRate::default(),
            kept: None,
        }
    }

    #[test]
    fn unpacking_in_its_own_pass_leaves_what_the_scripts_own_tokens_can_take() {
        const LEFT: u64 = 10_000_000;
        const BUT_FOR_UNPACKING: u64 = 1_000;
        let page = Object::held(Vec::new(), WorkMeter::allowing(LEFT));
        for (length, bytes, instructions_beside_the_bytes) in [
            (50_000, 50_000, 0),
            (1_000, 50_000, 10_000),
            (50_000, 1_000, 10_000),
        ] {
            let left = scripts_left(
                length,
                MostToWrite {
                    instructions_beside_the_bytes,
                    bytes,
                },
                BUT_FOR_UNPACKING + to_write_and_match(length, 0),
                0,
            );

            assert_eq!(
                left.unpacking_in_its_own_pass(&page).instructions,
                instructions(LEFT)
                    - BUT_FOR_UNPACKING
                    - instructions_beside_the_bytes
                    - to_write_and_match(bytes, left.instructions_to_match_a_byte())
            );
        }
    }

    #[test]
    fn data_files_leave_what_the_scripts_take_unpacked_in_part_or_as_they_stand() {
        const BUT_FOR_UNPACKING: u64 = 1_000;
        const BESIDE_THE_BYTES: u64 = 10_000;
        const UNPACKING: u64 = 100_000;
        const LONGER: u64 = 2 * FEWEST_BYTES_A_RATE_IS_SEEN_OVER;
        const SHORTER: u64 = LONGER - 1;
        for (length, bytes) in [(LONGER, SHORTER), (SHORTER, LONGER)] {
            let left = scripts_left(
                length,
                MostToWrite {
                    instructions_beside_the_bytes: BESIDE_THE_BYTES,
                    bytes,
                },
                BUT_FOR_UNPACKING,
                UNPACKING,
            );

            assert_eq!(
                left.instructions_for_them_after_the_data_files(),
                LONGER * left.instructions_to_match_a_byte()
                    + BUT_FOR_UNPACKING
                    + BESIDE_THE_BYTES
                    + UNPACKING
            );
        }
    }

    #[test]
    fn unpacking_is_stopped_inside_one_long_call() {
        const WORDS: usize = 200_000;
        let (page, as_it_stands) = page_of_scripts_to_unpack(1, WORDS);
        let page = Object::held(page, WorkMeter::unlimited());
        let ([.., unpacked], _, whole) = views_unpacked_within(&page, u64::MAX);
        for part in 1..20 {
            let allowed = whole / 20 * part;
            let ([.., written], stopped, spent) = views_unpacked_within(&page, allowed);
            assert!(stopped);
            assert!(written == as_it_stands[0].as_bytes() || (part > 10 && written == unpacked));
            assert!(spent <= allowed + whole / 20, "{spent} spent of {allowed}");
        }
    }

    #[test]
    fn what_a_stopped_call_declared_is_forgotten() {
        const STATEMENTS: usize = 40_000;
        let unpacked = format!("var b;function f(c){{{}", "1;".repeat(STATEMENTS));
        let page = format!("<html><script>var a;eval('{unpacked}');a;b;c;f</script>");
        let page = Object::held(page.into_bytes(), WorkMeter::unlimited());
        let (_, stopped, whole) = views_unpacked_within(&page, u64::MAX);
        assert!(!stopped);

        for part in 1..20 {
            let ([.., written], stopped, _) = views_unpacked_within(&page, whole / 20 * part);

            assert!(stopped);
            assert_eq!(
                String::from_utf8(written).unwrap(),
                format!("<script>var n000;eval(\"{unpacked}\");n000;b;c;f</script>"),
                "{part} parts in 20"
            );
        }
    }

    #[test]
    fn unpacking_in_the_first_pass_takes_no_more_than_ordinary_scripts_do_whatever_is_left() {
        let bound_within = |bytes: usize, units: u64| {
            let page = Object::held(vec![b'a'; bytes], WorkMeter::allowing(units));
            unpacking_in_the_first_pass(&page).instructions
        };

        assert_eq!(bound_within(10, u64::MAX / 1_024), 1_000_000_000);
        assert_eq!(bound_within(4_000_000, u64::MAX / 1_024), 4_000_000 * 1_000);
        assert_eq!(
            bound_within(10, 1_600),
            100 * INSTRUCTIONS_FOR_A_UNIT_ON_THE_CORPUS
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
            &PageReading::passing_over_scripts(
                CharacterReferences::NamedAndNumeric,
                ContentBeingScanned::Required,
            ),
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
