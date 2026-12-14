mod data_uri_files;
mod data_uris;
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
mod style_watch;

use std::rc::Rc;

use debar_image::ObjectKind;
use debar_platform::input::{FileChange, InputError, ObjectBytes};

use crate::byte_store::{Production, write_within};
use crate::context::{ModuleContext, PartOutcome};
use crate::facts::{Fact, Unsupported};
use crate::held_bytes::{ChargedRoom, HeldPieces, Pieces};
use crate::html::data_uris::DataUrisOfAPage;
use crate::html::output::{Output, Ready};
use crate::html::page_chunks::{PageInChunks, Reread};
use crate::html::page_normaliser::View;
use crate::limits::Limit;
use crate::module::{
    FormatModule, ModuleError, ModuleOutput, Part, PartBytes, PartRole, PartSource, Stage,
};
use crate::object::Object;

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
        Ok(Box::new(PageViews::WithoutCommentsNext(object)))
    }
}

fn exceeds(length: u64, largest: Option<u64>) -> bool {
    largest.is_some_and(|largest| length > largest)
}

enum PageViews<'o> {
    WithoutCommentsNext(Object<'o>),
    WithoutCommentsKept(Object<'o>, Rc<dyn ObjectBytes>, LaterViews),
    WithoutTagsNext(Object<'o>, LaterViews),
    ScriptsAsAPageNext(Object<'o>, LaterView, DataUrisFound),
    ScriptsAsTextNext(Object<'o>, Rc<dyn ObjectBytes>, DataUrisFound),
    DataUrisNext(Box<DataUrisOfAPage<'o>>),
    Finished,
}

struct LaterViews {
    without_tags: LaterView,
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

struct LaterView {
    length: u64,
    held: Option<HeldPieces>,
}

impl<'o> PartSource<'o> for PageViews<'o> {
    fn next(
        &mut self,
        context: &mut ModuleContext,
    ) -> Result<Option<ModuleOutput<'o>>, ModuleError> {
        match std::mem::replace(self, PageViews::Finished) {
            PageViews::WithoutCommentsNext(page) => {
                let FirstView { kept, later, style } = kept_first_view(&page, context)?;
                let Some(kept) = kept else {
                    return Ok(None);
                };
                if style == StyleDataUris::Held {
                    *self = PageViews::WithoutCommentsKept(page, kept, later);
                    return Ok(Some(ModuleOutput::Fact(Fact::Unsupported(
                        Unsupported::WebPageStyleDataUri,
                    ))));
                }
                *self = PageViews::WithoutTagsNext(page, later);
                Ok(Some(view_part(kept, ObjectKind::Html)))
            }
            PageViews::WithoutCommentsKept(page, kept, later) => {
                *self = PageViews::WithoutTagsNext(page, later);
                Ok(Some(view_part(kept, ObjectKind::Html)))
            }
            PageViews::WithoutTagsNext(page, later) => {
                if context.last_part() != Some(PartOutcome::Scanned) {
                    return Ok(None);
                }
                let LaterViews {
                    without_tags,
                    scripts,
                    data_uris,
                } = later;
                if exceeds(page.length(), context.largest_page_without_tags()) {
                    *self = PageViews::ScriptsAsAPageNext(page, scripts, data_uris);
                    return self.next(context);
                }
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
                if context.last_part() != Some(PartOutcome::Scanned) {
                    return Ok(None);
                }
                if scripts.length == 0 {
                    *self = data_uris_next(page, data_uris, context);
                    return self.next(context);
                }
                let Some(kept) = kept_later_view(&page, View::Scripts, scripts, context)? else {
                    return Ok(None);
                };
                *self = PageViews::ScriptsAsTextNext(page, Rc::clone(&kept), data_uris);
                Ok(Some(view_part(kept, ObjectKind::Html)))
            }
            PageViews::ScriptsAsTextNext(page, kept, data_uris) => {
                if context.last_part() != Some(PartOutcome::Scanned) {
                    return Ok(None);
                }
                *self = data_uris_next(page, data_uris, context);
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

fn data_uris_next<'o>(
    page: Object<'o>,
    data_uris: DataUrisFound,
    context: &ModuleContext,
) -> PageViews<'o> {
    match data_uris {
        DataUrisFound::None => PageViews::Finished,
        DataUrisFound::Some => PageViews::DataUrisNext(Box::new(DataUrisOfAPage::new(
            page,
            context.most_decoded_script_bytes(),
        ))),
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum StyleDataUris {
    Held,
    NotHeld,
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

fn kept_first_view(
    page: &Object<'_>,
    context: &mut ModuleContext,
) -> Result<FirstView, ModuleError> {
    let mut production = context.produce()?;
    let without_tags_matched = !exceeds(page.length(), context.largest_page_without_tags());
    let produced = produce_a_view(
        page,
        View::WithoutComments,
        Normalising::First {
            hold_without_tags: without_tags_matched,
        },
        context.most_decoded_script_bytes(),
        production.as_mut(),
        context.most_written_before_admission(),
        &|growth: Growth| {
            let room_beside_the_first_view = growth.bytes.saturating_add(growth.left_to_read);
            (context.room_to_produce() >= room_beside_the_first_view)
                .then(|| context.charge(growth.bytes))
                .flatten()
        },
    )?;
    if produced.a_script_was_cut_by_the_decoding_allowance {
        context.reached_silently(Limit::MostDecodedScriptBytes);
    }
    let kept = admitted(production.finished(), produced.length, context);
    let [without_tags, scripts] = produced.later.map(|later| LaterView {
        length: later.length,
        held: later
            .held
            .and_then(|growing| context.hold_pieces(growing.into_pieces()).ok()),
    });
    let style = if produced.style_holds_a_data_uri {
        StyleDataUris::Held
    } else {
        StyleDataUris::NotHeld
    };
    Ok(FirstView {
        kept,
        later: LaterViews {
            without_tags,
            scripts,
            data_uris: DataUrisFound::counted(produced.data_uris),
        },
        style,
    })
}

fn kept_later_view(
    page: &Object<'_>,
    view: View,
    later: LaterView,
    context: &mut ModuleContext,
) -> Result<Option<Rc<dyn ObjectBytes>>, ModuleError> {
    let mut production = context.produce()?;
    let most_written = context.most_written_before_admission();
    match later.held {
        Some(held) => held.moved_into(production.as_mut(), most_written)?,
        None if later.length == 0 => {}
        None => {
            let produced_again = produce_a_view(
                page,
                view,
                Normalising::Again,
                context.most_decoded_script_bytes(),
                production.as_mut(),
                most_written,
                &|_| None,
            )?
            .length;
            if produced_again != later.length {
                return Err(ModuleError::Input(InputError::ChangedWhileScanned(
                    FileChange::ProducedAgainAtAnotherLength {
                        measured: later.length,
                        produced_again,
                    },
                )));
            }
        }
    }
    Ok(admitted(production.finished(), later.length, context))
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
    style_holds_a_data_uri: bool,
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
    decoding_allowance: Option<u64>,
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
        decoding_allowance,
    );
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
        write_within(production, chunks.output(view).ready(ready), most_written)?;
        hold_within(&mut chunks, &mut held, ready, charge);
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
        data_uris: chunks.data_uri_files().opened(),
        style_holds_a_data_uri: chunks.style_holds_a_data_uri(),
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

    fn every_view_in_one_pass(page: &Object<'_>) -> [Vec<u8>; 3] {
        let mut chunks = PageInChunks::new(
            page.clone(),
            Output::new(),
            Output::new(),
            Output::new(),
            None,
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
            None,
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
            None,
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

    fn style_holds_a_data_uri(page: &[u8]) -> bool {
        let mut chunks = PageInChunks::new(
            Object::held(page.to_vec(), WorkMeter::unlimited()),
            Output::new(),
            Output::new(),
            Output::new(),
            None,
        );
        while chunks.normalise_a_chunk(Reread::No).unwrap() {}
        chunks.style_holds_a_data_uri()
    }

    #[test]
    fn a_page_whose_style_may_hold_a_data_uri_in_any_spelling_is_noticed() {
        let mut across_chunks = b"<html><style>p { background: url(".to_vec();
        across_chunks.resize(8187, b'a');
        across_chunks.extend_from_slice(b" \\64\r\nata:image/png;base64,QUJD) }</style>");
        let pages: [&[u8]; 10] = [
            b"<html><style>p { background: url(data:image/png;base64,QUJD) }</style>",
            b"<html><STYLE media=all>p { background: url(DATA:image/png;base64,QUJD) }</STYLE>",
            b"<html><style>p { background: url(\\64\rata:image/png;base64,QUJD) }</style>",
            b"<html><style>p { background: url(\\64\nata:image/png;base64,QUJD) }</style>",
            b"<html><svg><style>p { fill: url(&#100;ata:image/png;base64,QUJD) }</style></svg>",
            b"<html><style>p { } </script> p { background: url(x) }</style>",
            b"<html><style><![CDATA[ p > a { } </style> ]]> p { }</style>",
            b"<html><svg:style>p { }</svg:style>",
            b"<html><style>\\64 ata:image/png;base64,QUJD</style>",
            &across_chunks,
        ];
        for page in pages {
            assert!(
                style_holds_a_data_uri(page),
                "{}",
                String::from_utf8_lossy(page)
            );
        }
    }

    #[test]
    fn a_style_is_watched_over_the_bytes_the_chunk_reader_steps_over() {
        let mut page = b"<html><style>".to_vec();
        page.resize(8013, b'a');
        page.extend_from_slice(b" data:");
        page.extend_from_slice(&[0; 5]);
        page.resize(page.len() + 500, b'c');
        page.extend_from_slice(b"</style>");

        assert!(style_holds_a_data_uri(&page));
    }

    #[test]
    fn a_style_opened_just_before_the_bytes_the_chunk_reader_steps_over_is_watched() {
        let mut page = b"<html>".to_vec();
        page.resize(8006, b'a');
        page.extend_from_slice(b" <style> data:");
        page.extend_from_slice(&[0; 5]);
        page.resize(page.len() + 500, b'c');
        page.extend_from_slice(b"</style>");

        assert!(style_holds_a_data_uri(&page));
    }

    #[test]
    fn a_style_is_watched_to_the_end_tag_that_closes_it_in_a_browser() {
        let pages: [&[u8]; 4] = [
            b"<html><style></sty\0le>p { background: url(data:image/png;base64,QUJD) }</style>",
            b"<html><style></styles>p { background: url(data:image/png;base64,QUJD) }</style>",
            b"<html><style/>p { background: url(data:image/png;base64,QUJD) }</style>",
            b"<html><style\nmedia=\"a>b\">p { background: url(data:image/png;base64,QUJD) }",
        ];
        for page in pages {
            assert!(
                style_holds_a_data_uri(page),
                "{}",
                String::from_utf8_lossy(page)
            );
        }
    }

    #[test]
    fn a_page_ending_inside_its_style_is_watched_to_its_last_byte() {
        assert!(style_holds_a_data_uri(
            b"<html><style>p { background: url(data\\3a"
        ));
    }

    #[test]
    fn a_page_whose_style_holds_no_data_uri_is_not_noticed() {
        let pages: [&[u8]; 4] = [
            b"<html><style>p { background: url(image.png) }</style><p>data: none</p>",
            b"<html><style><!-- p { color: red } --></style>\n<link rel=x>",
            b"<html><style>/*<![CDATA[*/ p { content: \"\\201C\" } /*]]>*/</style>&amp;",
            b"<html><style>p { }</style><script>var x = 'data:';</script>",
        ];
        for page in pages {
            assert!(
                !style_holds_a_data_uri(page),
                "{}",
                String::from_utf8_lossy(page)
            );
        }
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
            None,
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
