use std::rc::Rc;

use debar_platform::input::{InputError, ObjectBytes};

use crate::context::PageReading;
use crate::held_bytes::BoundedMemory;
use crate::html::output::Ready;
use crate::html::page_chunks::{ChunkPlace, PageInChunks, Reread};
use crate::html::page_normaliser::View;
use crate::made_again::{MadeAgain, MadeFromPlaces, Making, Places, Start};
use crate::object::Object;

pub struct PageMadeAgain<'o> {
    page: Object<'o>,
    reading: PageReading,
    places: Places<PagePlace>,
    without_comments: MeasuredForm,
    without_tags: MeasuredForm,
    scripts: MeasuredForm,
}

#[derive(Debug, Clone, Copy, Default)]
struct MeasuredForm {
    length: u64,
    longest_piece: u64,
    most_state_bytes: u64,
}

struct PagePlace {
    chunk: ChunkPlace,
    last_outside_a_script: usize,
}

impl<'o> PageMadeAgain<'o> {
    pub fn of(
        page: &Object<'o>,
        reading: PageReading,
        memory: &BoundedMemory,
        mut each_chunk: impl FnMut(&PageInChunks<'o>),
    ) -> Result<Option<Self>, InputError> {
        let mut chunks = PageInChunks::over(page.clone(), reading);
        let mut places = Places::within(memory);
        let mut last_outside_a_script = 0;
        let mut measured = [MeasuredForm::default(); 3];
        loop {
            let bytes_held = chunks.bytes_a_place_holds();
            if places.wants_one_at(chunks.next_chunk_at(), bytes_held) {
                let chunk = chunks.place();
                if !chunk.is_in_a_script() {
                    last_outside_a_script = places.count();
                }
                let place = PagePlace {
                    chunk,
                    last_outside_a_script,
                };
                if !places.fits(chunks.next_chunk_at(), place, bytes_held) {
                    return Ok(None);
                }
            }
            if !chunks.normalise_a_chunk(Reread::Yes)? {
                break;
            }
            let ready = chunks.ready();
            for (view, form) in View::ALL.into_iter().zip(&mut measured) {
                form.measure(&mut chunks, view, ready);
            }
            each_chunk(&chunks);
            chunks.let_go_of_what_is(ready);
        }
        let [without_comments, without_tags, scripts] = measured;
        Ok(Some(Self {
            page: page.clone(),
            reading,
            places,
            without_comments,
            without_tags,
            scripts,
        }))
    }

    pub fn view(self: &Rc<Self>, view: View) -> MadeAgain<ViewMadeAgain<'o>> {
        MadeAgain::new(ViewMadeAgain {
            page: Rc::clone(self),
            view,
        })
    }

    pub const fn length(&self, view: View) -> u64 {
        self.measured(view).length
    }

    const fn measured(&self, view: View) -> &MeasuredForm {
        match view {
            View::WithoutComments => &self.without_comments,
            View::WithoutTags => &self.without_tags,
            View::Scripts => &self.scripts,
        }
    }
}

impl MeasuredForm {
    fn measure(&mut self, chunks: &mut PageInChunks<'_>, view: View, ready: Ready) {
        self.length = chunks.output(view).length();
        self.longest_piece = self
            .longest_piece
            .max(ObjectBytes::length(chunks.output(view).ready(ready)));
        self.most_state_bytes = self.most_state_bytes.max(chunks.most_bytes_held(view));
    }
}

pub struct ViewMadeAgain<'o> {
    page: Rc<PageMadeAgain<'o>>,
    view: View,
}

pub struct MakingAView<'o> {
    chunks: PageInChunks<'o>,
    view: View,
}

impl<'o> MadeFromPlaces for ViewMadeAgain<'o> {
    type Making = MakingAView<'o>;

    fn length(&self) -> u64 {
        self.page.length(self.view)
    }

    fn start_for(&self, offset: u64) -> Option<Start> {
        let places = &self.page.places;
        let last = places.last_made_up_to(offset, |place| place.chunk.made_before(self.view))?;
        let place = match self.view {
            View::WithoutComments | View::WithoutTags => last,
            View::Scripts => places.place(last)?.last_outside_a_script,
        };
        Some(Start {
            place,
            made_before_it: places.place(place)?.chunk.made_before(self.view),
        })
    }

    fn making_from(&self, place: usize) -> Option<MakingAView<'o>> {
        let place = self.page.places.place(place)?;
        Some(MakingAView {
            chunks: PageInChunks::resumed_at(
                self.page.page.clone(),
                self.page.reading,
                &place.chunk,
                self.view,
            ),
            view: self.view,
        })
    }

    fn most_state_bytes(&self) -> u64 {
        let measured = self.page.measured(self.view);
        measured
            .most_state_bytes
            .saturating_add(measured.longest_piece.saturating_mul(2))
    }
}

impl Making for MakingAView<'_> {
    fn next_piece(&mut self, into: &mut Vec<u8>) -> Result<bool, InputError> {
        let made_before = into.len();
        while into.len() == made_before {
            if !self.chunks.normalise_a_chunk(Reread::Yes)? {
                return Ok(false);
            }
            let ready = self.chunks.ready();
            into.extend_from_slice(self.chunks.output(self.view).ready(ready));
            self.chunks.let_go_of_what_is(ready);
        }
        Ok(true)
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use debar_matching::WorkMeter;

    use super::*;
    use crate::context::CharacterReferences;

    const PIECES_OF_PAGES: [&str; 40] = [
        "<html>",
        "<P class='C1' ID=\"two\" checked>",
        "</p>",
        "Word words  and\tmore ",
        "caf\u{e9} \u{3002}\u{ff0e} ",
        "&amp; &#65; &#x41; &unknown; &",
        "<!-- comment > with <b> -->",
        "<!--",
        "-->",
        "<script>",
        "<script language=JScript.Encode src=\"A.js\">",
        "</script>",
        "var a1 = 'S' + \"T\"; function f(b, c) { return b.d + c; } ",
        "eval('var x = 1;');",
        "unescape('%41%42')",
        "<style>",
        "</style>",
        "p{background:url(data:image/png;base64,QUJD)}",
        "<img src=\"data:text/plain;base64,QUJDREVG\">",
        "<a href=\"data:text/plain,plain words\">",
        "<a href=http://A.example/x title='T'>",
        "</a>",
        "<img src='http://B.example/P.gif'>",
        "\r\n",
        "\n\n",
        "\0",
        "<",
        ">",
        "=",
        "\"",
        "'",
        "/",
        "{",
        "}",
        "<br/>",
        "<%@ page %>",
        "\u{a1}C",
        " a=b",
        "&#",
        "long_word_without_a_break_in_it",
    ];

    fn numbers(seed: u64) -> impl FnMut(usize) -> usize {
        let mut state = seed.wrapping_add(1).wrapping_mul(0x9e37_79b9_7f4a_7c15);
        move |below| {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            usize::try_from(state >> 33)
                .unwrap()
                .checked_rem(below)
                .unwrap()
        }
    }

    fn random_page(seed: u64, length: usize) -> Vec<u8> {
        let mut number = numbers(seed);
        let mut page = b"<html>".to_vec();
        while page.len() < length {
            let piece = PIECES_OF_PAGES[number(PIECES_OF_PAGES.len())].as_bytes();
            let times = if number(200) == 0 { number(20_000) } else { 1 };
            for _ in 0..times {
                page.extend_from_slice(piece);
            }
        }
        page
    }

    fn reading() -> PageReading {
        PageReading {
            most_decoded_script_bytes: None,
            character_references: CharacterReferences::NamedAndNumeric,
        }
    }

    fn unbounded() -> BoundedMemory {
        BoundedMemory::bounded_by(None)
    }

    fn assert_made_again_as_in_one_pass(name: &str, page: &[u8]) {
        let page = Object::held(page.to_vec(), WorkMeter::unlimited());
        let mut chunks = PageInChunks::over(page.clone(), reading());
        while chunks.normalise_a_chunk(Reread::No).unwrap() {}
        let made_again = Rc::new(
            PageMadeAgain::of(&page, reading(), &unbounded(), |_| {})
                .unwrap()
                .unwrap(),
        );
        for view in View::ALL {
            let whole = chunks.output(view).ready(Ready::Every).to_vec();
            let form = made_again.view(view);
            assert_eq!(
                form.length(),
                ObjectBytes::length(whole.as_slice()),
                "{name}: {view:?}"
            );
            let mut read = vec![0; whole.len()];
            form.read_at(0, &mut read).unwrap();
            assert!(read == whole, "{name}: {view:?}, read whole");
            let mut number = numbers(7);
            for wanted in [1, 300, 70_000, 200_000] {
                for _ in 0..12 {
                    let start = number(whole.len().max(1));
                    let end = start.saturating_add(wanted).min(whole.len());
                    let expected = &whole[start..end];
                    let mut bytes = vec![0; expected.len()];
                    form.read_at(u64::try_from(start).unwrap(), &mut bytes)
                        .unwrap();
                    assert!(bytes == expected, "{name}: {view:?}, {start}..{end}");
                }
            }
            let mut beyond = vec![0; whole.len().saturating_add(1)];
            assert!(form.read_at(0, &mut beyond).is_err());
        }
    }

    #[test]
    fn every_view_made_again_from_any_place_is_the_view_one_pass_makes() {
        for seed in 0..24 {
            assert_made_again_as_in_one_pass(&format!("seed {seed}"), &random_page(seed, 400_000));
        }
    }

    #[test]
    fn a_view_whose_places_lie_far_apart_is_made_again() {
        let words = "words and words ".repeat(30_000);
        for (name, page) in [
            ("no page", String::new()),
            ("words", words.clone()),
            ("a comment never closed", format!("<html><!--{words}")),
            ("a script never closed", format!("<html><script>{words}")),
            (
                "a script longer than what is kept of a view",
                format!("<html>{words}<script>{words}</script>{words}<script>a</script>"),
            ),
            (
                "a tag of very many arguments",
                format!("<html><a {}>{words}", "b=c ".repeat(100_000)),
            ),
            (
                "a style stopped at its end",
                format!("<html>{words}<style>a</style>\r{words}"),
            ),
            (
                "one data URI",
                format!(
                    "<html><img src=\"data:a/b;base64,{}\">",
                    "QUJD".repeat(100_000)
                ),
            ),
            ("one word", format!("<html>{}", "w".repeat(400_000))),
        ] {
            assert_made_again_as_in_one_pass(name, page.as_bytes());
        }
    }

    #[test]
    fn a_page_whose_places_do_not_fit_is_refused_and_leaves_nothing_charged() {
        let page = Object::held(random_page(1, 400_000), WorkMeter::unlimited());
        let within = |most| {
            let memory = BoundedMemory::bounded_by(Some(most));
            let page = PageMadeAgain::of(&page, reading(), &memory, |_| {}).unwrap();
            let held = memory.held();
            drop(page);
            (held, memory.held())
        };
        let (held, held_after) = within(u64::MAX);
        assert!(held > 0);
        assert_eq!(held_after, 0);
        assert_eq!(within(held), (held, 0));
        assert_eq!(within(held - 1), (0, 0));
    }

    #[test]
    fn places_hold_a_small_share_of_the_page_whatever_it_holds() {
        const PAGE: usize = 2_000_000;
        for piece in [
            "words ",
            "<a b='c' d=\"e\">",
            "<a href='x",
            " b=c",
            "<script>a</script>",
            "&amp",
            "<img src=\"data:",
        ] {
            let page = format!("<html><a {}", piece.repeat(PAGE / piece.len()));
            let page = Object::held(page.into_bytes(), WorkMeter::unlimited());
            let memory = unbounded();
            let made_again = PageMadeAgain::of(&page, reading(), &memory, |_| {}).unwrap();
            assert!(
                memory.held() < page.length() / 8,
                "{piece}: {}",
                memory.held()
            );
            drop(made_again);
        }
    }
}
