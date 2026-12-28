use std::rc::Rc;

use debar_platform::input::{InputError, ObjectBytes};

use crate::held_bytes::BoundedMemory;
use crate::html::page_chunks::{ChunkPlace, PageInChunks, PageReading, Reread};
use crate::html::page_normaliser::View;
use crate::html::style_images::StyleCharacters;
use crate::made_again::{MadeAgain, MadeFromPlaces, Making, Places, Start};
use crate::object::Object;

const BYTES_A_PIECE_IS_COPIED_THROUGH: u64 = 4;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Form {
    Normalised(View),
    Style,
}

impl Form {
    const ALL: [Self; 4] = [
        Self::Normalised(View::WithoutComments),
        Self::Normalised(View::WithoutTags),
        Self::Normalised(View::Scripts),
        Self::Style,
    ];

    const fn view_read(self) -> View {
        match self {
            Self::Normalised(view) => view,
            Self::Style => View::WithoutComments,
        }
    }
}

pub struct PageMadeAgain<'o> {
    page: Object<'o>,
    reading: PageReading,
    places: Places<PagePlace>,
    measured: [MeasuredForm; 4],
}

#[derive(Debug, Clone, Copy, Default)]
struct MeasuredForm {
    length: u64,
    longest_piece: u64,
    most_state_bytes: u64,
}

struct PagePlace {
    chunk: ChunkPlace,
    style: StyleCharacters,
    style_made_before: u64,
}

impl PagePlace {
    const fn made_before(&self, form: Form) -> u64 {
        match form {
            Form::Normalised(view) => self.chunk.made_before(view),
            Form::Style => self.style_made_before,
        }
    }
}

impl<'o> PageMadeAgain<'o> {
    pub fn of(
        page: &Object<'o>,
        reading: PageReading,
        memory: &BoundedMemory,
        mut each_chunk: impl FnMut(&PageInChunks<'o>),
    ) -> Result<Option<Self>, InputError> {
        let mut making = MakingAForm {
            chunks: PageInChunks::new(page.clone(), &reading),
            style: StyleCharacters::default(),
            form: Form::Style,
        };
        let mut places = Places::within(memory);
        let mut measured = [MeasuredForm::default(); 4];
        let mut style = Vec::new();
        while !making.chunks.is_finished() {
            let [.., style_measured] = &measured;
            let bytes_held = making.chunks.bytes_a_place_holds();
            let at = making.chunks.next_chunk_at();
            if places.wants_one_at(at, bytes_held)
                && let Some(chunk) = making.chunks.place()
            {
                let place = PagePlace {
                    chunk,
                    style: making.style.clone(),
                    style_made_before: style_measured.length,
                };
                if !places.the_first_fits(at, place, bytes_held) {
                    return Ok(None);
                }
            }
            making.normalise_a_chunk()?;
            if let Some(scripts) = making.chunks.scripts_behind_the_awaited_script() {
                for place in places
                    .latest_first()
                    .take_while(|place| place.chunk.awaits_the_end_of_a_script())
                {
                    place.chunk.goes_on_with(&scripts);
                }
            }
            style.clear();
            making.write_what_is_ready_of_the_style(&mut style);
            let ready = making.chunks.ready();
            for (form, measured) in Form::ALL.into_iter().zip(&mut measured) {
                let piece = match form {
                    Form::Normalised(view) => {
                        ObjectBytes::length(making.chunks.output(view).ready(ready))
                    }
                    Form::Style => ObjectBytes::length(style.as_slice()),
                };
                measured.grows_by(piece, making.chunks.most_bytes_held(form.view_read()));
            }
            each_chunk(&making.chunks);
            making.chunks.let_go_of_what_is(ready);
        }
        Ok(Some(Self {
            page: page.clone(),
            reading: PageReading {
                script_tags: reading.script_tags.charged_by_its_reader(),
                ..reading
            },
            places,
            measured,
        }))
    }

    pub fn form(self: &Rc<Self>, form: Form) -> MadeAgain<FormOfAPage<'o>> {
        MadeAgain::new(FormOfAPage {
            page: Rc::clone(self),
            form,
        })
    }

    pub const fn length(&self, form: Form) -> u64 {
        self.measured(form).length
    }

    const fn measured(&self, form: Form) -> &MeasuredForm {
        let [without_comments, without_tags, scripts, style] = &self.measured;
        match form {
            Form::Normalised(View::WithoutComments) => without_comments,
            Form::Normalised(View::WithoutTags) => without_tags,
            Form::Normalised(View::Scripts) => scripts,
            Form::Style => style,
        }
    }
}

impl MeasuredForm {
    fn grows_by(&mut self, piece: u64, state_bytes: u64) {
        self.length = self.length.saturating_add(piece);
        self.longest_piece = self.longest_piece.max(piece);
        self.most_state_bytes = self.most_state_bytes.max(state_bytes);
    }
}

pub struct FormOfAPage<'o> {
    page: Rc<PageMadeAgain<'o>>,
    form: Form,
}

pub struct MakingAForm<'o> {
    chunks: PageInChunks<'o>,
    style: StyleCharacters,
    form: Form,
}

impl<'o> MadeFromPlaces for FormOfAPage<'o> {
    type Making = MakingAForm<'o>;

    fn length(&self) -> u64 {
        self.page.length(self.form)
    }

    fn start_for(&self, offset: u64) -> Option<Start> {
        let places = &self.page.places;
        let place = places.last_made_up_to(offset, |place| place.made_before(self.form))?;
        Some(Start {
            place,
            made_before_it: places.place(place)?.made_before(self.form),
        })
    }

    fn making_from(&self, place: usize) -> Option<MakingAForm<'o>> {
        let place = self.page.places.place(place)?;
        Some(MakingAForm {
            chunks: PageInChunks::resumed_at(
                self.page.page.clone(),
                &self.page.reading,
                &place.chunk,
                self.form.view_read(),
            ),
            style: place.style.clone(),
            form: self.form,
        })
    }

    fn most_state_bytes(&self) -> u64 {
        let measured = self.page.measured(self.form);
        measured.most_state_bytes.saturating_add(
            measured
                .longest_piece
                .saturating_mul(BYTES_A_PIECE_IS_COPIED_THROUGH),
        )
    }
}

impl MakingAForm<'_> {
    fn normalise_a_chunk(&mut self) -> Result<bool, InputError> {
        let normalised = self.chunks.normalise_a_chunk(Reread::Yes)?;
        self.chunks.charge_keeping_the_style_text();
        Ok(normalised)
    }

    fn write_what_is_ready_of_the_style(&mut self, into: &mut Vec<u8>) {
        self.style.follow(self.chunks.style_text(), into);
        if self.chunks.is_finished() {
            self.style.end(into);
        }
    }
}

impl Making for MakingAForm<'_> {
    fn next_piece(&mut self, into: &mut Vec<u8>) -> Result<bool, InputError> {
        let made_before = into.len();
        while into.len() == made_before {
            if !self.normalise_a_chunk()? {
                return Ok(false);
            }
            let ready = self.chunks.ready();
            match self.form {
                Form::Normalised(view) => {
                    let piece = self.chunks.output(view).ready(ready);
                    into.reserve_exact(piece.len());
                    into.extend_from_slice(piece);
                }
                Form::Style => self.write_what_is_ready_of_the_style(into),
            }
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
    use crate::context::{CharacterReferences, ContentBeingScanned};
    use crate::html::output::Ready;
    use crate::html::page_chunks::ScriptsOfThePage;
    use crate::html::script_normaliser::ScriptBounds;
    use crate::html::tag_arguments::ScriptTagMemory;
    use crate::html::view_work::UnpackingBound;

    const PIECES_OF_PAGES: [&str; 41] = [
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
        "eval(function(p,a,c,k,e,d){return p}('0 1=\\'2 0\\';',10,3,'var|x|hello'.split('|'),0,{}))",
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
        reading_scripts_within(ScriptBounds::default(), UnpackingBound::NONE)
    }

    fn reading_scripts_within(bounds: ScriptBounds, unpacking: UnpackingBound) -> PageReading {
        PageReading {
            references: CharacterReferences::NamedAndNumeric,
            content: ContentBeingScanned::Required,
            scripts: ScriptsOfThePage::Normalised { bounds, unpacking },
            _room_lent_to_scripts: None,
            script_tags: ScriptTagMemory::the_same_each_time_within(&unbounded()),
        }
    }

    fn unbounded() -> BoundedMemory {
        BoundedMemory::bounded_by(None)
    }

    fn assert_made_again_as_in_one_pass(name: &str, page: &[u8]) {
        const ROOM_FOR_FEW_PLACES: u64 = 64 * 1024;
        for memory in [
            unbounded(),
            BoundedMemory::bounded_by(Some(ROOM_FOR_FEW_PLACES)),
        ] {
            assert_made_again_within(&memory, reading(), name, page);
        }
    }

    struct OnePass {
        forms: [Vec<u8>; 4],
        left_a_script_out: bool,
        stopped_unpacking: bool,
    }

    fn one_pass_over(page: &Object<'_>, reading: &PageReading) -> OnePass {
        let mut chunks = PageInChunks::new(page.clone(), reading);
        let mut characters = StyleCharacters::default();
        let mut views = View::ALL.map(|_| Vec::new());
        let mut style = Vec::new();
        while chunks.normalise_a_chunk(Reread::No).unwrap() {
            characters.follow(chunks.style_text(), &mut style);
            let ready = chunks.ready();
            for (view, made) in View::ALL.into_iter().zip(&mut views) {
                made.extend_from_slice(chunks.output(view).ready(ready));
            }
            chunks.let_go_of_what_is(ready);
        }
        characters.end(&mut style);
        let [without_comments, without_tags, scripts] = views;
        OnePass {
            forms: [without_comments, without_tags, scripts, style],
            left_a_script_out: chunks.a_script_was_left_out_for_its_memory(),
            stopped_unpacking: chunks.unpacking_was_stopped(),
        }
    }

    fn assert_made_again_within(
        memory: &BoundedMemory,
        reading: PageReading,
        name: &str,
        page: &[u8],
    ) -> OnePass {
        let page = Object::held(page.to_vec(), WorkMeter::unlimited());
        let one_pass = one_pass_over(&page, &reading);
        let made_again = Rc::new(
            PageMadeAgain::of(&page, reading, memory, |_| {})
                .unwrap()
                .unwrap(),
        );
        for (of_the_page, whole) in Form::ALL.into_iter().zip(&one_pass.forms) {
            let form = made_again.form(of_the_page);
            assert_eq!(
                form.length(),
                ObjectBytes::length(whole.as_slice()),
                "{name}: {of_the_page:?}"
            );
            let mut read = vec![0; whole.len()];
            form.read_at(0, &mut read).unwrap();
            assert!(read == *whole, "{name}: {of_the_page:?}, read whole");
            let mut number = numbers(7);
            for wanted in [1, 300, 70_000, 200_000] {
                for _ in 0..12 {
                    let start = number(whole.len().max(1));
                    let end = start.saturating_add(wanted).min(whole.len());
                    let expected = &whole[start..end];
                    let mut bytes = vec![0; expected.len()];
                    form.read_at(u64::try_from(start).unwrap(), &mut bytes)
                        .unwrap();
                    assert!(bytes == expected, "{name}: {of_the_page:?}, {start}..{end}");
                }
            }
            let from_places = FormOfAPage {
                page: Rc::clone(&made_again),
                form: of_the_page,
            };
            for place in 0..made_again.places.count() {
                let from = made_again.places.place(place).unwrap();
                let from = usize::try_from(from.made_before(of_the_page)).unwrap();
                let mut making = from_places.making_from(place).unwrap();
                let mut made = Vec::new();
                while making.next_piece(&mut made).unwrap() {}
                assert!(
                    made == whole[from..],
                    "{name}: {of_the_page:?}, from place {place}"
                );
            }
            let mut beyond = vec![0; whole.len().saturating_add(1)];
            assert!(form.read_at(0, &mut beyond).is_err());
        }
        one_pass
    }

    #[test]
    fn every_view_made_again_from_any_place_is_the_view_one_pass_makes() {
        for seed in 0..24 {
            assert_made_again_as_in_one_pass(&format!("seed {seed}"), &random_page(seed, 400_000));
        }
    }

    fn random_scripts(seed: u64, length: usize) -> Vec<u8> {
        let packed = |words: usize| {
            format!(
                "eval(function(p,a,c,k,e,d){{return p}}('{}',10,2,'a|bcd'.split('|'),0,{{}}));",
                "0 1;".repeat(words)
            )
        };
        let mut number = numbers(seed);
        let mut page = String::from("<html>");
        while page.len() < length {
            let size = [1, 40, 3_000, 9_000][number(4)];
            let size = number(size).saturating_add(1);
            let text = match number(5) {
                0 => packed(size),
                1 => format!("var a = '{}';", "w".repeat(size)),
                2 => "function f(b) { return b + 1.5; } ".repeat(size / 10),
                3 => format!("x = '{}", "<script>".repeat(size / 8)),
                _ => "names and names ".repeat(size / 4),
            };
            page.extend(["words <script>", &text, "</script>"]);
        }
        page.into_bytes()
    }

    #[test]
    fn scripts_that_wait_are_left_out_or_stop_unpacking_are_made_again_as_in_one_pass() {
        let bytes_of_memory = [None, Some(150_000), Some(300_000), Some(1_000_000)];
        let instructions = [u64::MAX, 3_000_000, 60_000_000];
        let mut left_out = 0;
        let mut stopped = 0;
        for seed in 0..5 {
            let page = random_scripts(seed, 400_000);
            for most_held in bytes_of_memory {
                for instructions in instructions {
                    let reading = reading_scripts_within(
                        ScriptBounds {
                            most_held,
                            decoding_allowance: None,
                        },
                        UnpackingBound {
                            instructions,
                            to_match_a_byte_it_adds: 30,
                        },
                    );
                    let name = format!("seed {seed}, {most_held:?}, {instructions}");
                    let one_pass = assert_made_again_within(&unbounded(), reading, &name, &page);
                    left_out += u32::from(one_pass.left_a_script_out);
                    stopped += u32::from(one_pass.stopped_unpacking);
                }
            }
        }
        assert!(left_out > 10 && stopped > 10, "{left_out}, {stopped}");
    }

    #[test]
    fn scripts_behind_a_long_one_leave_it_its_memory_wherever_a_reading_goes_on() {
        let within = |most_held| {
            reading_scripts_within(
                ScriptBounds {
                    most_held: Some(most_held),
                    decoding_allowance: None,
                },
                UnpackingBound::NONE,
            )
        };
        let names = |count: usize| {
            let names = (0..count).fold(String::new(), |names, name| {
                names + "n" + &name.to_string() + ";"
            });
            format!("<script>{names}</script>")
        };
        let mut with_scripts_left_out = 0;
        for tokens in (36_800..40_400).step_by(400) {
            let page = format!(
                "<html><script>{}</script>{}{} words",
                "a;".repeat(tokens),
                names(400),
                names(500)
            );
            let object = Object::held(page.clone().into_bytes(), WorkMeter::unlimited());
            let written = |most_held| {
                let [_, _, scripts, _] = one_pass_over(&object, &within(most_held)).forms;
                scripts.len()
            };
            let whole = written(u64::MAX);
            for most_held in (165_000..270_000).step_by(6_000) {
                if (page.len() / 2..whole).contains(&written(most_held)) {
                    let name = format!("{tokens} tokens within {most_held}");
                    assert_made_again_within(
                        &unbounded(),
                        within(most_held),
                        &name,
                        page.as_bytes(),
                    );
                    with_scripts_left_out += 1;
                }
            }
        }
        assert!(with_scripts_left_out > 10, "{with_scripts_left_out}");
    }

    fn packed(name: &str, words: usize, word: usize) -> String {
        format!(
            "<script>eval(function(p,a,c,k,e,d){{return p}}('{}',10,1,'{name}{}'.split('|'),0,{{}}));</script>",
            "0 ".repeat(words),
            ";b".repeat(word)
        )
    }

    #[test]
    fn packed_scripts_behind_one_written_whole_leave_it_its_memory_wherever_a_reading_goes_on() {
        const BYTES_OF_A_CHUNK: usize = 8 * 1024;
        let mut left_out = 0;
        for chunks_before_it in 0..9 {
            let page = format!(
                "<html>{}<script>a='{}'</script>{}{}{}<script>last=1</script> words",
                "w".repeat(chunks_before_it * BYTES_OF_A_CHUNK),
                "w".repeat(57_500),
                packed("x", 200, 25),
                packed("y", 700, 35),
                packed("z", 700, 35)
            );
            for most_held in (275_000..450_000).step_by(25_000) {
                let bounds = ScriptBounds {
                    most_held: Some(most_held),
                    decoding_allowance: None,
                };
                let reading = reading_scripts_within(bounds, UnpackingBound::NONE);
                let name = format!("{chunks_before_it} chunks before it, within {most_held}");
                let one_pass =
                    assert_made_again_within(&unbounded(), reading, &name, page.as_bytes());
                left_out += u32::from(one_pass.left_a_script_out);
            }
        }
        assert!(left_out > 10, "{left_out}");
    }

    #[test]
    fn what_unpacking_has_left_is_what_it_had_when_the_script_ended() {
        let mut stopped = 0;
        for tokens in [20_000, 28_000, 31_000, 34_000] {
            let first = format!("<script>{}</script>", "a;".repeat(tokens));
            let page = format!(
                "<html>{}{first}{}{}{}<script>last=1</script> words",
                " ".repeat(8191 * 9 - 6 - first.len()),
                packed("x", 300, 10),
                packed("y", 400, 20),
                packed("z", 400, 20)
            );
            for doubled in 0..14 {
                let unpacking = UnpackingBound {
                    instructions: 30_000 << doubled,
                    to_match_a_byte_it_adds: 30,
                };
                let reading = reading_scripts_within(ScriptBounds::default(), unpacking);
                let name = format!("{tokens} tokens, {}", unpacking.instructions);
                let one_pass =
                    assert_made_again_within(&unbounded(), reading, &name, page.as_bytes());
                stopped += u32::from(one_pass.stopped_unpacking);
            }
        }
        assert!(stopped > 3, "{stopped}");
    }

    fn most_held_for_the_scripts_of(page: String, bounds: ScriptBounds) -> u64 {
        let page = Object::held(page.into_bytes(), WorkMeter::unlimited());
        let reading = reading_scripts_within(bounds, UnpackingBound::NONE);
        let mut chunks = PageInChunks::new(page, &reading);
        while chunks.normalise_a_chunk(Reread::No).unwrap() {
            chunks.let_go_of_what_is(chunks.ready());
        }
        chunks
            .most_bytes_held(View::Scripts)
            .saturating_sub(chunks.most_bytes_held(View::WithoutTags))
    }

    #[test]
    fn a_script_read_while_another_waits_is_counted_beside_it() {
        let held = |scripts: &str| {
            let page = format!("<html>{scripts} words");
            most_held_for_the_scripts_of(page, ScriptBounds::default())
        };
        let waiting = format!("<script>{}</script>", "a;".repeat(80_000));
        let read_meanwhile = packed("x", 1_000, 200);
        let each_alone = [held(&waiting), held(&read_meanwhile)];
        let both = held(&(waiting + &read_meanwhile));
        let most_alone = each_alone[0].max(each_alone[1]);
        assert!(
            both > most_alone + 300_000,
            "{each_alone:?} alone, {both} for both"
        );
    }

    #[test]
    fn a_script_is_counted_with_what_it_held_written_or_left_out() {
        let long = format!("<script>{}</script>", "a;".repeat(200_000));
        let unpacked = packed("x", 3_000, 200);
        for (name, script, most_held, left_out) in [
            ("written", &long, 1_000_000, false),
            ("left out", &long, 500_000, true),
            ("left out unpacked", &unpacked, 500_000, true),
        ] {
            let bounds = ScriptBounds {
                most_held: Some(most_held),
                decoding_allowance: None,
            };
            let page = format!("<html>{script} words");
            let object = Object::held(page.clone().into_bytes(), WorkMeter::unlimited());
            let reading = reading_scripts_within(bounds, UnpackingBound::NONE);
            let one_pass = one_pass_over(&object, &reading);
            assert_eq!(one_pass.left_a_script_out, left_out, "{name}");
            let held = most_held_for_the_scripts_of(page, bounds);
            assert!(held > 250_000, "{name}: {held}");
        }
    }

    #[test]
    fn a_style_whose_characters_places_and_the_end_split_is_made_again() {
        let mut page = format!("<html><style>{}", "\u{20ac}".repeat(100_000)).into_bytes();
        page.pop();
        assert_made_again_as_in_one_pass("characters of three bytes", &page);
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
        let (held_within_less, held_after) = within(held);
        assert!(held_within_less > 0 && held_within_less <= held / 4);
        assert_eq!(held_after, 0);
        assert_eq!(within(100), (0, 0));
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

    fn work_of_reading_backwards(page: &[u8], form: Form) -> u64 {
        const READ: u64 = 4096;

        let work = WorkMeter::unlimited();
        let page = Object::held(page.to_vec(), work.clone());
        let made_again = Rc::new(
            PageMadeAgain::of(&page, reading(), &unbounded(), |_| {})
                .unwrap()
                .unwrap(),
        );
        let form = made_again.form(form);
        let before = work.spent();
        let mut end = form.length();
        while end > 0 {
            let start = end.saturating_sub(READ);
            let mut bytes = vec![0; usize::try_from(end.saturating_sub(start)).unwrap()];
            form.read_at(start, &mut bytes).unwrap();
            end = start;
        }
        work.spent().saturating_sub(before)
    }

    #[test]
    fn reading_a_form_backwards_costs_twice_as_much_when_the_page_is_twice_as_long() {
        let short_script = format!("<script>{}</script>", "a='b'+c;".repeat(250));
        let long_script = format!("<script>{}</script>", "a='b'+c;".repeat(12_500));
        let tag = format!("<a {}>x</a>", "b=c ".repeat(20_000));
        for (name, begins, repeated, form) in [
            (
                "scripts of 2 KB",
                "",
                &short_script,
                Form::Normalised(View::Scripts),
            ),
            (
                "scripts of 100 KB",
                "",
                &long_script,
                Form::Normalised(View::Scripts),
            ),
            (
                "long tags",
                "",
                &tag,
                Form::Normalised(View::WithoutComments),
            ),
            (
                "words",
                "",
                &"some words ".to_owned(),
                Form::Normalised(View::WithoutTags),
            ),
            (
                "style",
                "",
                &"<style>a{url(data:a/b;base64,QUJD)}</style>        ".to_owned(),
                Form::Style,
            ),
            (
                "one tag",
                "<a",
                &" b=c".to_owned(),
                Form::Normalised(View::WithoutComments),
            ),
            (
                "one script tag in a plain language",
                "<script language=javascript",
                &" b=c".to_owned(),
                Form::Normalised(View::WithoutComments),
            ),
        ] {
            let page = |length: usize| {
                format!("<html>{begins}{}", repeated.repeat(length / repeated.len())).into_bytes()
            };
            let once = work_of_reading_backwards(&page(1_000_000), form);
            let twice = work_of_reading_backwards(&page(2_000_000), form);
            assert!(once > 0);
            assert!(
                twice.saturating_mul(10) <= once.saturating_mul(23),
                "{name}: {once} and {twice}"
            );
        }
    }

    #[test]
    fn making_a_form_again_is_charged_for_the_page_and_more_for_its_scripts() {
        let work_of_making = |page: String| {
            let work = WorkMeter::unlimited();
            let page = Object::held(page.into_bytes(), work.clone());
            PageMadeAgain::of(&page, reading(), &unbounded(), |_| {})
                .unwrap()
                .unwrap();
            work.spent()
        };
        let words = work_of_making(format!("<html>{}", "a='b'+c; ".repeat(100_000)));
        let script = work_of_making(format!("<html><script>{}", "a='b'+c; ".repeat(100_000)));
        assert!(words > 900_000 / 2, "{words}");
        assert!(script > words.saturating_mul(3), "{script} against {words}");
        let packed = work_of_making(format!(
            "<html>{}",
            script_packing(&"0 ".repeat(2_000), 200)
        ));
        let decoded = work_of_making(format!("<html>{}", script_packing(&"0 ".repeat(2_000), 1)));
        assert!(
            packed > decoded.saturating_mul(4),
            "{packed} against {decoded}"
        );
        let tags = work_of_making(format!("<html>{}", "<a><b><i>".repeat(100_000)));
        assert!(tags > words.saturating_mul(3), "{tags} against {words}");
        let style = work_of_making(format!("<html><style>{}", "a{b:c}   ".repeat(100_000)));
        let text = work_of_making(format!("<html><stylo>{}", "a{b:c}   ".repeat(100_000)));
        assert!(style > text, "{style} against {text}");
    }

    fn script_packing(words: &str, bytes_of_each_word: usize) -> String {
        format!(
            "<script>eval(function(p,a,c,k,e,d){{return p}}('{words}',10,1,'{}'.split('|'),0,{{}}))</script>",
            "w".repeat(bytes_of_each_word)
        )
    }

    #[test]
    fn a_script_that_holds_a_place_open_leaves_the_next_place_behind_it() {
        let script = format!("<script>{}</script>", "a='b'+c;".repeat(20_000));
        let page = Object::held(
            format!("<html>{}", script.repeat(4)).into_bytes(),
            WorkMeter::unlimited(),
        );
        let made_again = PageMadeAgain::of(&page, reading(), &unbounded(), |_| {})
            .unwrap()
            .unwrap();
        let places: Vec<u64> = (0..made_again.places.count())
            .filter_map(|place| made_again.places.place(place))
            .map(|place| place.made_before(Form::Normalised(View::Scripts)))
            .collect();
        assert!(places.is_sorted());
        assert_eq!(
            places
                .iter()
                .collect::<std::collections::BTreeSet<_>>()
                .len(),
            5
        );
    }

    #[test]
    fn reading_far_ahead_makes_only_what_lies_behind_the_nearest_place() {
        let work = WorkMeter::unlimited();
        let page = Object::held(
            format!("<html>{}", "some words ".repeat(400_000)).into_bytes(),
            work.clone(),
        );
        let made_again = Rc::new(
            PageMadeAgain::of(&page, reading(), &unbounded(), |_| {})
                .unwrap()
                .unwrap(),
        );
        let whole = work.spent();
        let form = made_again.form(Form::Normalised(View::WithoutTags));
        form.read_at(0, &mut [0; 16]).unwrap();
        form.read_at(form.length().saturating_sub(16), &mut [0; 16])
            .unwrap();
        assert!(work.spent().saturating_sub(whole) < whole / 10);
    }

    #[test]
    fn an_encoded_script_tag_is_written_again_with_every_argument_it_has() {
        let written = |page: &str| {
            let page = Object::held(page.as_bytes().to_vec(), WorkMeter::unlimited());
            let mut chunks = PageInChunks::new(page, &reading());
            while chunks.normalise_a_chunk(Reread::No).unwrap() {}
            let written = chunks
                .output(View::WithoutComments)
                .ready(Ready::Every)
                .to_vec();
            String::from_utf8(written).unwrap()
        };
        let encoded = written("<script a=B b language=JScript.Encode language=x c='D'>x");
        assert!(
            encoded.contains("<script a=\"b\" b language=\"javascript\" language=\"x\" c=\"d\">"),
            "{encoded}"
        );
        let plain = written("<script a=B language=x language=JScript.Encode c='D'>x");
        assert_eq!(plain.matches("<script").count(), 1, "{plain}");
    }

    #[test]
    fn a_script_tag_cut_for_its_memory_is_made_again_cut_at_the_same_argument() {
        const ROOM_FOR_HALF_THE_ARGUMENTS: u64 = 8 * 20_000 * 20;
        let page = [
            b"<html><script language=jscript.encode ".as_slice(),
            &b"defer=\"deferred\" ".repeat(40_000),
            b">x</script>after",
        ]
        .concat();
        let shared = BoundedMemory::bounded_by(Some(ROOM_FOR_HALF_THE_ARGUMENTS));
        let within_the_room = PageReading {
            script_tags: ScriptTagMemory::the_same_each_time_within(&shared),
            ..reading()
        };

        let whole = assert_made_again_within(&unbounded(), reading(), "a whole tag", &page);
        let cut = assert_made_again_within(&unbounded(), within_the_room, "a cut tag", &page);

        let ([whole, ..], [cut, ..]) = (&whole.forms, &cut.forms);
        assert!(cut.len() < whole.len());
        assert!(cut.len() > page.len());
        assert_eq!(shared.held(), 0);
    }

    fn encoded_script_tag(arguments: usize, letters_at_its_end: usize) -> String {
        const ARGUMENT: &str = "defer=\"deferred\" ";
        format!(
            "<script language=jscript.encode {}{}>",
            ARGUMENT.repeat(arguments),
            "b ".repeat(letters_at_its_end)
        )
    }

    #[test]
    fn a_page_is_made_again_from_places_noted_behind_tags_written_again_in_part() {
        const ARGUMENTS_WRITTEN_IN_TWO_PARTS: usize = 4_100;
        let page = (0..12).fold(String::from("<html>"), |page, tag| {
            page + &encoded_script_tag(ARGUMENTS_WRITTEN_IN_TWO_PARTS, tag)
                + &format!("x{tag}=1;</script>")
                + &format!("words behind tag {tag} ").repeat(300)
        });
        assert_made_again_as_in_one_pass("tags written again in part", page.as_bytes());
    }

    #[test]
    fn a_tag_written_again_in_part_costs_the_same_wherever_it_ends_in_what_is_read_at_once() {
        const ARGUMENTS_WRITTEN_IN_TWO_PARTS: usize = 4_700;
        const LETTERS_MORE: usize = 256;
        const MOST_APART: u64 = 1_200;
        let work_with = |letters: usize| {
            let page =
                encoded_script_tag(ARGUMENTS_WRITTEN_IN_TWO_PARTS, letters) + "x</script>after";
            let work = WorkMeter::unlimited();
            let page = Object::held(page.into_bytes(), work.clone());
            let _ = one_pass_over(&page, &reading());
            work.spent()
        };
        let costs: Vec<u64> = (0..40)
            .map(|times| work_with(times * LETTERS_MORE))
            .collect();
        let of_the_letters: Vec<u64> = costs.windows(2).map(|costs| costs[1] - costs[0]).collect();
        let least = of_the_letters.iter().min().unwrap();
        let most = of_the_letters.iter().max().unwrap();
        assert!(most - least <= MOST_APART, "{of_the_letters:?}");
    }

    #[test]
    fn places_are_charged_for_the_arguments_a_script_tag_holds_open() {
        let charged = |arguments: &str| {
            let page = format!(
                "<html><script {} language=JScript.Encode b=\"{}\">",
                arguments,
                "x".repeat(400_000)
            );
            let page = Object::held(page.into_bytes(), WorkMeter::unlimited());
            let memory = unbounded();
            let made_again = PageMadeAgain::of(&page, reading(), &memory, |_| {})
                .unwrap()
                .unwrap();
            let each = u64::try_from(size_of::<PagePlace>()).unwrap();
            let places = u64::try_from(made_again.places.count()).unwrap();
            assert!(memory.held() >= places.saturating_mul(each));
            memory.held()
        };
        let value = "v".repeat(1000);
        let long_values = charged(&format!("a={value} ").repeat(20));
        assert!(long_values >= 20_000, "{long_values}");
        assert!(long_values > charged("a=v "));
    }
}
