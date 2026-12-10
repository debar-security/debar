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

use std::rc::Rc;

use debar_image::ObjectKind;
use debar_platform::input::ObjectBytes;

use crate::byte_store::{Production, write_within};
use crate::context::{ModuleContext, PartOutcome};
use crate::held_bytes::HeldBytes;
use crate::html::output::Output;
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
    WithoutTagsNext(Object<'o>, LaterViews),
    ScriptsAsAPageNext(Object<'o>, Option<HeldBytes>),
    ScriptsAsTextNext(Rc<dyn ObjectBytes>),
    Finished,
}

struct LaterViews {
    without_tags: Option<HeldBytes>,
    scripts: Option<HeldBytes>,
}

impl<'o> PartSource<'o> for PageViews<'o> {
    fn next(
        &mut self,
        context: &mut ModuleContext,
    ) -> Result<Option<ModuleOutput<'o>>, ModuleError> {
        match std::mem::replace(self, PageViews::Finished) {
            PageViews::WithoutCommentsNext(page) => {
                let (kept, later) = kept_first_view(&page, context)?;
                let Some(kept) = kept else {
                    return Ok(None);
                };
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
                } = later;
                if exceeds(page.length(), context.largest_page_without_tags()) {
                    *self = PageViews::ScriptsAsAPageNext(page, scripts);
                    return self.next(context);
                }
                let Some(kept) = kept_later_view(&page, View::WithoutTags, without_tags, context)?
                else {
                    return Ok(None);
                };
                *self = PageViews::ScriptsAsAPageNext(page, scripts);
                Ok(Some(view_part(kept, ObjectKind::Html)))
            }
            PageViews::ScriptsAsAPageNext(page, scripts) => {
                if context.last_part() != Some(PartOutcome::Scanned) {
                    return Ok(None);
                }
                let Some(kept) = kept_later_view(&page, View::Scripts, scripts, context)?
                    .filter(|kept| kept.length() > 0)
                else {
                    return Ok(None);
                };
                *self = PageViews::ScriptsAsTextNext(Rc::clone(&kept));
                Ok(Some(view_part(kept, ObjectKind::Html)))
            }
            PageViews::ScriptsAsTextNext(kept) => {
                if context.last_part() != Some(PartOutcome::Scanned) {
                    return Ok(None);
                }
                Ok(Some(view_part(kept, ObjectKind::Text)))
            }
            PageViews::Finished => Ok(None),
        }
    }
}

fn view_part<'o>(kept: Rc<dyn ObjectBytes>, matched_as: ObjectKind) -> ModuleOutput<'o> {
    ModuleOutput::Part(Part {
        bytes: PartBytes::Kept(kept),
        role: PartRole::View { matched_as },
    })
}

fn kept_first_view(
    page: &Object<'_>,
    context: &mut ModuleContext,
) -> Result<(Option<Rc<dyn ObjectBytes>>, LaterViews), ModuleError> {
    let mut production = context.produce()?;
    let produced = produce_a_view(
        page,
        View::WithoutComments,
        Normalising::First {
            most_held_beside: context.room_to_produce_a_part(),
        },
        context.most_decoded_script_bytes(),
        production.as_mut(),
        context.most_written_before_admission(),
    )?;
    if produced.a_script_was_cut_by_the_decoding_allowance {
        context.reached_silently(Limit::MostDecodedScriptBytes);
    }
    let kept = admitted(production.finished(), produced.length, context);
    let [without_tags, scripts] = produced
        .held_beside
        .map(|held| held.and_then(|bytes| context.hold(bytes).ok()));
    Ok((
        kept,
        LaterViews {
            without_tags,
            scripts,
        },
    ))
}

fn kept_later_view(
    page: &Object<'_>,
    view: View,
    held: Option<HeldBytes>,
    context: &mut ModuleContext,
) -> Result<Option<Rc<dyn ObjectBytes>>, ModuleError> {
    let mut production = context.produce()?;
    let most_written = context.most_written_before_admission();
    let length = match held {
        Some(held) => {
            let length = held.length();
            held.moved_into(production.as_mut(), most_written)?;
            length
        }
        None => {
            produce_a_view(
                page,
                view,
                Normalising::Again,
                context.most_decoded_script_bytes(),
                production.as_mut(),
                most_written,
            )?
            .length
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
    First { most_held_beside: u64 },
    Again,
}

const VIEWS_HELD_BESIDE_THE_FIRST: [View; 2] = [View::WithoutTags, View::Scripts];

struct ProducedView {
    length: u64,
    a_script_was_cut_by_the_decoding_allowance: bool,
    held_beside: [Option<Vec<u8>>; 2],
}

fn produce_a_view(
    page: &Object<'_>,
    view: View,
    normalising: Normalising,
    decoding_allowance: Option<u64>,
    production: &mut dyn Production,
    most_written: u64,
) -> Result<ProducedView, ModuleError> {
    let (read, reread, most_held_beside) = match normalising {
        Normalising::First { most_held_beside } => (page.clone(), Reread::No, most_held_beside),
        Normalising::Again => (page.clone(), Reread::Yes, 0),
    };
    let mut chunks = PageInChunks::new(
        read,
        Output::kept(),
        Output::kept(),
        Output::kept(),
        decoding_allowance,
    );
    let others = View::ALL.into_iter().filter(|other| *other != view);
    let holding_beside = view == View::WithoutComments && most_held_beside > 0;
    if !holding_beside {
        for other in others.clone() {
            chunks.output(other).stop_keeping();
        }
    }
    let mut length = 0u64;
    while chunks.normalise_a_chunk(reread)? {
        if holding_beside {
            keep_beside_within(&mut chunks, most_held_beside);
        }
        for other in others.clone() {
            chunks.output(other).let_go_of_settled_bytes();
        }
        let settled = if chunks.is_finished() {
            chunks.output(view).take_all()
        } else {
            chunks.output(view).take_settled()
        };
        length = length.saturating_add(ObjectBytes::length(settled.as_slice()));
        write_within(production, &settled, most_written)?;
    }
    let held_beside = VIEWS_HELD_BESIDE_THE_FIRST.map(|other| {
        let output = chunks.output(other);
        (other != view && output.is_kept()).then(|| output.take_all())
    });
    Ok(ProducedView {
        length,
        a_script_was_cut_by_the_decoding_allowance: chunks
            .a_script_was_cut_by_the_decoding_allowance(),
        held_beside,
    })
}

fn keep_beside_within(chunks: &mut PageInChunks<'_>, most_held: u64) {
    let mut held = VIEWS_HELD_BESIDE_THE_FIRST
        .into_iter()
        .map(|other| {
            let output = chunks.output(other);
            if output.is_kept() {
                output.held_length()
            } else {
                0
            }
        })
        .fold(0u64, u64::saturating_add);
    for other in VIEWS_HELD_BESIDE_THE_FIRST.into_iter().rev() {
        if held <= most_held {
            return;
        }
        let output = chunks.output(other);
        if output.is_kept() {
            held = held.saturating_sub(output.held_length());
            output.stop_keeping();
        }
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use super::*;
    use debar_matching::WorkMeter;
    use debar_platform::input::InputError;

    use crate::byte_store::ProducedInMemory;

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
            Output::kept(),
            Output::kept(),
            Output::kept(),
            None,
        );
        while chunks.normalise_a_chunk(Reread::No).unwrap() {}
        View::ALL.map(|view| chunks.output(view).take_all())
    }

    fn produced(
        page: &Object<'_>,
        view: View,
        normalising: Normalising,
        most_written: u64,
    ) -> (Vec<u8>, ProducedView) {
        let mut production = ProducedInMemory::default();
        let produced =
            produce_a_view(page, view, normalising, None, &mut production, most_written).unwrap();
        (production.bytes, produced)
    }

    #[test]
    fn each_view_produced_by_its_own_pass_is_the_view_one_pass_normalises() {
        let page = Object::held(page(), WorkMeter::unlimited());
        let in_one_pass = every_view_in_one_pass(&page);
        for (view, expected) in View::ALL.into_iter().zip(in_one_pass) {
            for normalising in [
                Normalising::First {
                    most_held_beside: 0,
                },
                Normalising::Again,
            ] {
                let (bytes, produced) = produced(&page, view, normalising, u64::MAX);
                assert_eq!(bytes, expected);
                assert_eq!(produced.length, ObjectBytes::length(expected.as_slice()));
            }
        }
    }

    #[test]
    fn a_view_past_the_most_written_keeps_its_start_and_measures_its_whole_length() {
        let page = Object::held(page(), WorkMeter::unlimited());
        let [without_comments, ..] = every_view_in_one_pass(&page);

        let (bytes, produced) = produced(
            &page,
            View::WithoutComments,
            Normalising::First {
                most_held_beside: 0,
            },
            100,
        );

        assert_eq!(bytes, without_comments[..100]);
        assert_eq!(
            produced.length,
            ObjectBytes::length(without_comments.as_slice())
        );
    }

    #[test]
    fn normalising_again_is_charged_as_the_first_pass_is() {
        let work = WorkMeter::unlimited();
        let page = Object::held(page(), work.clone());

        produced(
            &page,
            View::WithoutComments,
            Normalising::First {
                most_held_beside: u64::MAX,
            },
            u64::MAX,
        );
        let charged_for_the_first = work.spent();
        produced(&page, View::WithoutTags, Normalising::Again, u64::MAX);
        let charged_for_the_second = work.spent().saturating_sub(charged_for_the_first);

        assert!(charged_for_the_first > 0);
        assert_eq!(charged_for_the_second, charged_for_the_first);
    }

    #[test]
    fn normalising_again_stops_when_the_work_runs_out() {
        let measuring = WorkMeter::unlimited();
        let measured = Object::held(page(), measuring.clone());
        produced(&measured, View::WithoutTags, Normalising::Again, u64::MAX);
        let work = WorkMeter::allowing(measuring.spent() / 2);
        let page = Object::held(page(), work);
        let mut production = ProducedInMemory::default();

        let normalised = produce_a_view(
            &page,
            View::WithoutTags,
            Normalising::Again,
            None,
            &mut production,
            u64::MAX,
        );

        assert!(matches!(
            normalised,
            Err(ModuleError::Input(InputError::WorkSpent))
        ));
    }

    #[test]
    fn the_views_held_beside_the_first_are_the_views_one_pass_normalises() {
        let page = Object::held(page(), WorkMeter::unlimited());
        let [without_comments, without_tags, scripts] = every_view_in_one_pass(&page);

        let (bytes, produced) = produced(
            &page,
            View::WithoutComments,
            Normalising::First {
                most_held_beside: u64::MAX,
            },
            u64::MAX,
        );

        assert_eq!(bytes, without_comments);
        let [held_without_tags, held_scripts] = produced.held_beside;
        assert_eq!(held_without_tags, Some(without_tags));
        assert_eq!(held_scripts, Some(scripts));
    }

    #[test]
    fn the_scripts_are_let_go_before_the_page_without_tags_when_both_do_not_fit() {
        let page = Object::held(page(), WorkMeter::unlimited());
        let [_, without_tags, _] = every_view_in_one_pass(&page);
        let without_tags_length = ObjectBytes::length(without_tags.as_slice());

        let (_, produced) = produced(
            &page,
            View::WithoutComments,
            Normalising::First {
                most_held_beside: without_tags_length,
            },
            u64::MAX,
        );

        let [held_without_tags, held_scripts] = produced.held_beside;
        assert_eq!(held_without_tags, Some(without_tags));
        assert!(held_scripts.is_none());
    }
}
