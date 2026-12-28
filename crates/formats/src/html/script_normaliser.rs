use std::collections::VecDeque;
use std::ops::Range;

use debar_matching::PageStep;

use crate::html::script_escapes::unescaped;
use crate::html::script_numbered_names::NumberedNames;
use crate::html::script_scopes::{Declaring, GLOBAL, Scopes};
use crate::html::script_token_list::TokenList;
use crate::html::script_tokeniser::{Lexeme, PLUS, Tokeniser};
use crate::html::script_tokens::{ScopeId, ScriptText, Token};
use crate::html::script_writer::{ScriptWriter, to_write};
use crate::html::view_work::{MostToWrite, ShareOfUnpackedText, ViewWork};

pub const UNESCAPE: &[u8] = b"unescape";
const TOKENS_OF_AN_UNESCAPE_CALL: usize = 4;
const LEXEMES_BETWEEN_LOOKS_AT_THE_MEMORY: usize = 1024;
const UNPACKED_BYTES_READ_AT_ONCE: usize = 8 * 1024;

#[derive(Debug, Clone, Copy, Default)]
pub struct ScriptBounds {
    pub decoding_allowance: Option<u64>,
    pub most_held: Option<u64>,
}

pub enum ScriptEnd {
    Finished(Box<FinishedScript>),
    LeftOutForItsMemory {
        most_to_write_its_own_tokens: Option<MostToWrite>,
        most_held: u64,
    },
}

pub struct FinishedScript {
    pub writer: ScriptWriter,
    pub held: u64,
    pub most_held: u64,
    pub cut_by_the_decoding_allowance: bool,
    pub most_to_write_its_own_tokens: Option<MostToWrite>,
}

pub struct Script {
    pub tokeniser: Tokeniser,
    pub tokens: TokenList,
    pub text: ScriptText,
    pub scopes: Scopes,
    pub current: ScopeId,
    pub decoding_allowance: Option<u64>,
    pub cut_by_the_decoding_allowance: bool,
    pub open_parentheses: usize,
    pub most_held: Option<u64>,
    pub left_out_for_its_memory: bool,
    pub work: ViewWork,
    most_held_so_far: u64,
    unpacked_bytes_read_at_once: usize,
}

impl Script {
    pub fn new(bounds: ScriptBounds, work: ViewWork) -> Self {
        Self {
            tokeniser: Tokeniser::new(),
            tokens: TokenList::new(work.clone()),
            text: ScriptText::new(work.clone()),
            scopes: Scopes::new(),
            current: GLOBAL,
            decoding_allowance: bounds.decoding_allowance,
            cut_by_the_decoding_allowance: false,
            open_parentheses: 0,
            most_held: bounds.most_held,
            left_out_for_its_memory: false,
            work,
            most_held_so_far: 0,
            unpacked_bytes_read_at_once: UNPACKED_BYTES_READ_AT_ONCE,
        }
    }

    pub fn read(&mut self, piece: &[u8]) {
        self.read_part_of(piece, 0..piece.len());
    }

    pub fn read_part_of(&mut self, text: &[u8], part: Range<usize>) -> usize {
        if self.left_out_for_its_memory {
            return part.end;
        }
        let mut tokens = self.taken_tokens();
        let read_to = self.tokenise(text, part, &mut tokens, 0, None);
        if !self.left_out_for_its_memory {
            self.tokens = tokens;
            self.leave_out_if_past_its_memory(self.most_held_to_its_end());
        }
        read_to
    }

    pub fn taken_tokens(&mut self) -> TokenList {
        std::mem::replace(&mut self.tokens, TokenList::new(self.work.clone()))
    }

    pub fn leave_out_if_past_its_memory(&mut self, held: u64) {
        self.most_held_so_far = self.most_held_so_far.max(held);
        if self.most_held.is_some_and(|most| held > most) {
            self.leave_out();
        }
    }

    fn leave_out(&mut self) {
        self.left_out_for_its_memory = true;
        self.tokeniser = Tokeniser::new();
        self.tokens = TokenList::new(self.work.clone());
        self.text = ScriptText::new(self.work.clone());
        self.scopes = Scopes::new();
        self.open_parentheses = 0;
    }

    pub fn finish(mut self) -> ScriptEnd {
        if let Some(quote) = self.tokeniser.open_quote() {
            self.read(&[quote]);
        }
        self.close_open_parentheses();
        self.leave_out_if_past_its_memory(self.most_held_to_its_end());
        self.fold_unescape_calls();
        let most_to_write_its_own_tokens = self.unpack();
        self.ready_to_write(most_to_write_its_own_tokens)
    }

    fn unpack(&mut self) -> Option<MostToWrite> {
        self.may_hold_a_call_to_decode().then(|| {
            let most = self.most_to_write_its_own_tokens();
            self.decode();
            most
        })
    }

    fn ready_to_write(mut self, most_to_write_its_own_tokens: Option<MostToWrite>) -> ScriptEnd {
        let held = self.most_held_with(&self.tokens);
        self.leave_out_if_past_its_memory(held);
        if self.left_out_for_its_memory {
            return ScriptEnd::LeftOutForItsMemory {
                most_to_write_its_own_tokens,
                most_held: self.most_held_so_far,
            };
        }
        let distinct_names = self.text.distinct_names();
        let names = NumberedNames::of(self.scopes, distinct_names, self.work.clone());
        ScriptEnd::Finished(Box::new(FinishedScript {
            writer: ScriptWriter::new(self.tokens.into_tokens(), self.text, names, self.work),
            held,
            most_held: self.most_held_so_far,
            cut_by_the_decoding_allowance: self.cut_by_the_decoding_allowance,
            most_to_write_its_own_tokens,
        }))
    }

    pub fn tokenise_unpacked(
        &mut self,
        decoded: &[u8],
        held_beside: u64,
        share: &mut ShareOfUnpackedText,
    ) -> TokenList {
        let mut fresh = TokenList::new(self.work.clone());
        let mut at = 0usize;
        while at < decoded.len() && !self.work.ran_out() && !self.left_out_for_its_memory {
            let end = at
                .saturating_add(self.unpacked_bytes_read_at_once)
                .min(decoded.len());
            at = self.tokenise(decoded, at..end, &mut fresh, held_beside, Some(share));
        }
        fresh
    }

    fn tokenise(
        &mut self,
        text: &[u8],
        slice: Range<usize>,
        into: &mut TokenList,
        held_beside: u64,
        share: Option<&mut ShareOfUnpackedText>,
    ) -> usize {
        self.work.take(PageStep::ScriptByteTokenised, slice.len());
        let room = self
            .most_held
            .map(|most_held| most_held.saturating_sub(held_beside));
        let Self {
            tokeniser,
            text: script_text,
            scopes,
            current,
            open_parentheses,
            work,
            ..
        } = self;
        let mut recording = Recording {
            into,
            text: script_text,
            scopes,
            current,
            open_parentheses,
            room,
            most_held_so_far: 0,
            lexemes_to_the_next_look: LEXEMES_BETWEEN_LOOKS_AT_THE_MEMORY,
            past_its_room: false,
            work,
            share,
        };
        let read_to = tokeniser.read(text, slice, &mut |lexeme| {
            recording.record_within_its_room(lexeme);
        });
        recording.look_at_the_memory();
        let most_held = recording.most_held_so_far.saturating_add(held_beside);
        let past_its_room = recording.past_its_room;
        self.most_held_so_far = self.most_held_so_far.max(most_held);
        if past_its_room {
            self.leave_out();
        }
        read_to
    }

    fn close_open_parentheses(&mut self) {
        for _ in 0..self.open_parentheses {
            self.tokens.push(Token::Punctuation(b')'));
        }
    }

    fn fold_unescape_calls(&mut self) {
        if !self.text.holds_the_name(UNESCAPE) {
            return;
        }
        let mut waiting = VecDeque::with_capacity(TOKENS_OF_AN_UNESCAPE_CALL);
        let mut folded = TokenList::new(self.work.clone());
        for token in self.taken_tokens().into_tokens() {
            waiting.push_back(token);
            if waiting.len() < TOKENS_OF_AN_UNESCAPE_CALL {
                continue;
            }
            if let Some(text) = unescaped_call(&waiting, &self.text) {
                waiting.clear();
                self.work.take(PageStep::ScriptByteDecoded, text.len());
                folded.push(Token::String(self.text.store(&text)));
            } else if let Some(first) = waiting.pop_front() {
                folded.push(first);
            }
        }
        for token in waiting {
            folded.push(token);
        }
        self.tokens = folded;
    }
}

fn unescaped_call(tokens: &VecDeque<Token>, text: &ScriptText) -> Option<Vec<u8>> {
    let (Some(Token::Name(name)), Some(opening), Some(Token::String(argument))) =
        (tokens.front(), tokens.get(1), tokens.get(2))
    else {
        return None;
    };
    (text.name_text(*name) == UNESCAPE && opening.is_punctuation(b'('))
        .then(|| unescaped(text.text(*argument)))
}

struct Recording<'s> {
    into: &'s mut TokenList,
    text: &'s mut ScriptText,
    scopes: &'s mut Scopes,
    current: &'s mut ScopeId,
    open_parentheses: &'s mut usize,
    room: Option<u64>,
    most_held_so_far: u64,
    lexemes_to_the_next_look: usize,
    past_its_room: bool,
    work: &'s ViewWork,
    share: Option<&'s mut ShareOfUnpackedText>,
}

impl Recording<'_> {
    fn record_within_its_room(&mut self, lexeme: Lexeme<'_>) {
        if self.past_its_room || self.work.ran_out() {
            return;
        }
        self.record(lexeme);
        self.lexemes_to_the_next_look = self.lexemes_to_the_next_look.saturating_sub(1);
        if self.lexemes_to_the_next_look == 0 {
            self.lexemes_to_the_next_look = LEXEMES_BETWEEN_LOOKS_AT_THE_MEMORY;
            self.look_at_the_memory();
        }
    }

    fn look_at_the_memory(&mut self) {
        let held = self.most_held();
        self.most_held_so_far = self.most_held_so_far.max(held);
        self.past_its_room |= self.room.is_some_and(|room| held > room);
    }

    fn most_held(&self) -> u64 {
        self.text
            .held()
            .saturating_add(self.scopes.most_held_to_number(self.text.distinct_names()))
            .saturating_add(self.into.most_held_in_order())
    }

    fn record(&mut self, lexeme: Lexeme<'_>) {
        let token = match lexeme {
            Lexeme::Var => {
                self.set_declaring(Declaring::VariableName);
                Token::Var
            }
            Lexeme::Function => {
                let function = self.scopes.open_function(*self.current);
                *self.current = function;
                Token::Function(function)
            }
            Lexeme::Name(name) => self.name(name),
            Lexeme::String(content) => {
                if self.fold_into_the_string_before(content) {
                    self.remember_the_last_token(false);
                    return;
                }
                Token::String(self.text.store(content))
            }
            Lexeme::Integer(value) => {
                self.work.take(PageStep::IntegerConverted, 1);
                Token::Integer(value)
            }
            Lexeme::Float(value) => {
                self.work.take(PageStep::FloatConverted, 1);
                Token::Float(value)
            }
            Lexeme::Keyword(keyword) => Token::Keyword(keyword),
            Lexeme::Operator(operator) => {
                self.work.take(PageStep::OperatorFound, 1);
                Token::Operator(operator)
            }
            Lexeme::Punctuation(b'}') => {
                self.closing_brace();
                return;
            }
            Lexeme::Punctuation(byte) => {
                self.punctuation(byte);
                Token::Punctuation(byte)
            }
        };
        self.push(token);
        self.remember_the_last_token(token.is_punctuation(b'.'));
    }

    fn name(&mut self, name: &[u8]) -> Token {
        let current = *self.current;
        let Some(scope) = self.scopes.scope(current) else {
            return Token::Name(self.text.name(name));
        };
        if scope.after_a_dot {
            self.work.take(PageStep::MemberNameRead, 1);
            return Token::MemberName(self.text.store(name));
        }
        let declaring = scope.declaring;
        let id = self.text.name(name);
        match declaring {
            Declaring::VariableName | Declaring::Parameters => {
                self.scopes.declare(current, id);
                if let Some(scope) = self.scopes.scope(current) {
                    scope.declaring = Declaring::VariableInitialiser;
                    scope.bracket_depth = 0;
                }
            }
            Declaring::FunctionName => {
                self.scopes.declare(current, id);
                if let Some(scope) = self.scopes.scope(current) {
                    scope.declaring = Declaring::ParameterListNext;
                }
            }
            Declaring::Nothing | Declaring::VariableInitialiser | Declaring::ParameterListNext => {}
        }
        Token::Name(id)
    }

    fn fold_into_the_string_before(&mut self, content: &[u8]) -> bool {
        let Some([Token::String(before), Token::Operator(operator)]) = self.into.last_two() else {
            return false;
        };
        if operator != PLUS {
            return false;
        }
        let folded = self.text.extend(before, content);
        self.into.replace_the_last_two(Token::String(folded));
        if let Some(share) = &mut self.share {
            share.uncover_a_token(to_write(Token::Operator(PLUS), self.text, self.scopes));
            share.cover_more_text(content.len());
        }
        true
    }

    fn punctuation(&mut self, byte: u8) {
        let Some(scope) = self.scopes.scope(*self.current) else {
            return;
        };
        match byte {
            b'(' if matches!(
                scope.declaring,
                Declaring::FunctionName | Declaring::ParameterListNext
            ) =>
            {
                scope.declaring = Declaring::Parameters;
            }
            b')' if scope.declaring == Declaring::ParameterListNext => {
                scope.declaring = Declaring::Nothing;
            }
            b'{' => {
                if matches!(
                    scope.declaring,
                    Declaring::FunctionName | Declaring::ParameterListNext | Declaring::Parameters
                ) {
                    scope.declaring = Declaring::Nothing;
                }
                scope.brace_depth = scope.brace_depth.saturating_add(1);
            }
            b'[' => scope.bracket_depth = scope.bracket_depth.saturating_add(1),
            b']' => scope.bracket_depth = scope.bracket_depth.saturating_sub(1),
            b',' if scope.declaring == Declaring::VariableInitialiser
                && scope.outside_brackets_and_braces() =>
            {
                scope.declaring = Declaring::VariableName;
            }
            b';' if scope.outside_brackets_and_braces() => {
                scope.declaring = Declaring::Nothing;
            }
            _ => {}
        }
    }

    fn closing_brace(&mut self) {
        let current = *self.current;
        let parent = self.scopes.parent(current);
        let closes_the_function = self.scopes.scope(current).is_some_and(|scope| {
            scope.brace_depth = scope.brace_depth.saturating_sub(1);
            scope.brace_depth == 0
        }) && parent.is_some();
        self.push(Token::Punctuation(b'}'));
        if let (true, Some(parent)) = (closes_the_function, parent) {
            self.push(Token::FunctionEnd);
            *self.current = parent;
        }
        self.remember_the_last_token(false);
    }

    fn set_declaring(&mut self, declaring: Declaring) {
        if let Some(scope) = self.scopes.scope(*self.current) {
            scope.declaring = declaring;
        }
    }

    fn remember_the_last_token(&mut self, is_a_dot: bool) {
        if let Some(scope) = self.scopes.scope(*self.current) {
            scope.after_a_dot = is_a_dot;
        }
    }

    fn push(&mut self, token: Token) {
        if token.is_punctuation(b'(') {
            *self.open_parentheses = self.open_parentheses.saturating_add(1);
        } else if token.is_punctuation(b')') {
            *self.open_parentheses = self.open_parentheses.saturating_sub(1);
        }
        self.cover_writing(token);
        self.into.push(token);
    }

    fn cover_writing(&mut self, token: Token) {
        if let Some(share) = &mut self.share {
            share.cover_a_token(to_write(token, self.text, self.scopes));
        }
    }
}

#[cfg(test)]
mod tests {
    use debar_matching::{INSTRUCTIONS_FOR_A_UNIT_ON_THE_CORPUS, WorkMeter};

    use super::*;
    use crate::html::output::{Output, Ready};
    use crate::html::script_writer::Written;
    use crate::html::view_work::UnpackingBound;

    fn written(script: &str, allowance: Option<u64>) -> (String, bool) {
        written_reading_what_is_unpacked_by(UNPACKED_BYTES_READ_AT_ONCE, script, allowance)
    }

    fn written_reading_what_is_unpacked_by(
        unpacked_bytes_read_at_once: usize,
        script: &str,
        allowance: Option<u64>,
    ) -> (String, bool) {
        let work = ViewWork::charged_to(WorkMeter::unlimited());
        let bounds = ScriptBounds {
            decoding_allowance: allowance,
            most_held: None,
        };
        let mut reading = Script::new(bounds, work.clone());
        reading.unpacked_bytes_read_at_once = unpacked_bytes_read_at_once;
        reading.read(script.as_bytes());
        let mut output = Output::new(work);
        let ScriptEnd::Finished(finished) = reading.finish() else {
            return (String::new(), false);
        };
        let FinishedScript {
            mut writer,
            cut_by_the_decoding_allowance,
            ..
        } = *finished;
        while writer.write_a_piece(&mut output) == Written::InPart {}
        (
            String::from_utf8_lossy(output.ready(Ready::Every)).into_owned(),
            cut_by_the_decoding_allowance,
        )
    }

    #[test]
    fn names_are_numbered_by_the_functions_they_are_declared_in_wherever_decoding_puts_them() {
        for (script, expected) in [
            (
                "var a;function f(b){eval('function(c){');b;c;a}function g(b){b;f}c;a",
                "<script>var n000;function n001(n002){afunction(c){n002;c;n000}function n003(n004){n004;f}c;</script>",
            ),
            (
                "function f(b){b;dF('wbs!c<c<g1');b}var b;b;dF('b1')",
                "<script>function n000(n001){n001;n001}var n003;n003;var n003;n003;</script>",
            ),
            (
                "var a,b;function f(a){a;b;var a;a}a;b",
                "<script>var n000,n001;function n002(n004){n004;n001;var n004;n004}n000;</script>",
            ),
            (
                "eval(function(p,a,c,k,e,d){return p}('0 1=2;1',9,3,'var|total|7'.split('|'),0,{}));total;q",
                "<script>eval(function(n000,n001,n002,n003,n004,n005){return n000}(qvar total=7;));total;</script>",
            ),
        ] {
            assert_eq!(
                written(script, None),
                (expected.to_owned(), false),
                "{script}"
            );
        }
    }

    #[test]
    fn a_function_appended_from_one_function_after_another_leaves_the_first_for_its_own() {
        let (script, _) = written(
            "function z(){}function f(a){dF('function(b){b;a;c}0')}function g(c){dF('function(d){d;c;a}0')}",
            None,
        );
        assert_eq!(
            script,
            "<script>function n000(){}function n001(n002){}function n003(n004){}\
             function(n005){n005;n002;c}function(n006){n006;n004;a}</script>"
        );
    }

    #[test]
    fn a_packed_function_is_unpacked_in_a_script_that_evaluates_nothing() {
        let (script, _) = written(
            "function x(p,a,c,k,e,d){return p}x('0 1=2;1',9,3,'var|total|7'.split('|'),0,{});q",
            None,
        );
        assert_eq!(
            script,
            "<script>function n000(n001,n002,n003,n004,n005,n006){return n001}\
             x(qvar total=7;);</script>"
        );
    }

    #[test]
    fn a_script_written_in_many_pieces_is_written_whole() {
        const STATEMENTS: usize = 100_000;
        let long = "x".repeat(3 * 64 * 1024 + 5);
        let script = format!(
            "{}'{long}';{}",
            "a;".repeat(STATEMENTS),
            "b;".repeat(STATEMENTS)
        );

        let (written, _) = written(&script, None);

        assert_eq!(
            written,
            format!("<script>{}</script>", script.replace('\'', "\""))
        );
    }

    const PACKER: &str = "function(p,a,c,k){}";

    struct Random(u64);

    impl Random {
        fn below(&mut self, bound: usize) -> usize {
            self.0 ^= self.0 << 13;
            self.0 ^= self.0 >> 7;
            self.0 ^= self.0 << 17;
            usize::try_from(self.0 >> 33)
                .unwrap()
                .checked_rem(bound)
                .unwrap()
        }

        fn code(&mut self, pieces: usize) -> String {
            (0..pieces)
                .map(|_| PIECES_OF_CODE[self.below(PIECES_OF_CODE.len())])
                .collect()
        }
    }

    const PIECES_OF_CODE: [&str; 72] = [
        "/*",
        "*/",
        "/* x */",
        "/*/",
        "//",
        "// y\n",
        "/",
        "*",
        "\n",
        " ",
        "'",
        "'",
        "\"",
        "\"",
        "'a'+'b'",
        "'c\\'d'",
        "\"e\\\\\"",
        "\\'",
        "\\\"",
        "\\\\",
        "\\",
        "\\n",
        "\\x41",
        "\\x4",
        "\\x",
        "\\u0041",
        "\\u00e9",
        "\\u12",
        "\\u",
        "\\0",
        "%41",
        "%u0042",
        "%4",
        "+",
        "=",
        "===",
        ">>>=",
        ">>>",
        "<<",
        "!==",
        "&&",
        "-",
        "?",
        ":",
        "1",
        "27",
        "1.5",
        "1.5e",
        "1.5e+3",
        "1.5e3",
        "1..2",
        "0x1F",
        "var ",
        "var",
        "function f(a){",
        "}",
        "{",
        "(",
        ")",
        "[",
        "]",
        ",",
        ";",
        ".",
        "a",
        "b",
        "foo",
        "eval('b;')",
        "unescape('%62')",
        "return ",
        "\0",
        "\u{e9}",
    ];

    fn quoted(code: &str) -> String {
        format!("'{}'", code.replace('\\', "\\\\").replace('\'', "\\x27"))
    }

    #[test]
    fn what_is_unpacked_is_read_the_same_however_few_of_its_bytes_are_read_at_once() {
        const SCRIPTS: usize = 6_000;
        let mut random = Random(0x9e37_79b9_7f4a_7c15);
        for _ in 0..SCRIPTS {
            let pieces = random.below(24) + 1;
            let code = random.code(pieces);
            let unpacking = match random.below(3) {
                0 => format!("eval({});", quoted(&code)),
                1 => format!("eval({});", quoted(&format!("eval({});", quoted(&code)))),
                _ => format!("eval({PACKER}({},9,1,'a|b',0,0));", quoted(&code)),
            };
            let script = format!("var a;{unpacking}{}", random.code(3));
            let whole = written_reading_what_is_unpacked_by(usize::MAX, &script, None);
            for at_once in [1, 2, 3, 5, 7, 16] {
                assert_eq!(
                    written_reading_what_is_unpacked_by(at_once, &script, None),
                    whole,
                    "{script:?} {at_once} bytes at once"
                );
            }
        }
    }

    fn random_scripts_to_unpack(random: &mut Random) -> String {
        const PAGE_NAMES: [&str; 3] = ["a", "foo", "a_long_name_of_the_page"];
        let uses = format!("{};", PAGE_NAMES[random.below(PAGE_NAMES.len())]);
        let used_again = uses.repeat(random.below(12));
        let unpacking = (0..=random.below(3)).map(|_| {
            let pieces = random.below(24).saturating_add(1);
            let code = match random.below(3) {
                0 => format!("var {uses}{}", random.code(pieces)),
                _ => random.code(pieces),
            };
            let junk = random.code(3);
            match random.below(7) {
                0 => format!(";eval({});{junk}", quoted(&code)),
                1 => format!(";eval({PACKER}({},9,1,'a|b',0,0));{junk}", quoted(&code)),
                2 => format!(";eval({PACKER}('0 1',9,1,{},{junk},0));", quoted(&code)),
                3 => format!(
                    ";eval({});",
                    quoted(&format!("{junk};eval({});", quoted(&code)))
                ),
                4 => format!(
                    "function f(foo,a){{eval({PACKER}({},9,1,'',0,}}));{used_again}",
                    quoted(&code)
                ),
                5 => format!(
                    ";eval('function f(a,foo,b,c,d,e,g,h){{');{};",
                    format!(";eval(';function(){{{uses}}};;');function(){{{uses}}};;")
                        .repeat(random.below(12))
                ),
                _ => format!("dF('{}0');", code.replace('\'', "%2527")),
            }
        });
        let unpacking: String = unpacking.collect();
        format!("{used_again}{unpacking}{used_again}")
    }

    fn assert_what_is_kept_back_and_set_aside_covers(script: &str) {
        const NO_UNPACKING: u64 = 0;
        const EVERY_UNPACKING: u64 = u64::MAX / 4;
        const UNITS_A_PAYMENT_IS_ROUNDED_UP_BY: u64 = 1;
        const BYTES_OF_AN_EMPTY_SCRIPT: u64 = 17;
        for (instructions, to_match_a_byte) in [
            (NO_UNPACKING, 5),
            (NO_UNPACKING, 1_000),
            (EVERY_UNPACKING, 5),
            (EVERY_UNPACKING, 1_000),
        ] {
            let meter = WorkMeter::unlimited();
            let work = ViewWork::unpacking_within(
                meter.clone(),
                UnpackingBound {
                    instructions,
                    to_match_a_byte_it_adds: to_match_a_byte,
                },
            );
            let units_spent = || {
                work.paid().unwrap();
                meter.spent()
            };
            let mut reading = Script::new(ScriptBounds::default(), work.clone());
            reading.read(script.as_bytes());
            let Some(own_tokens) = reading.unpack() else {
                continue;
            };
            let covered = own_tokens
                .instructions_with_matching(to_match_a_byte)
                .saturating_add_signed(work.set_aside_of(instructions));

            let units_before = units_spent();
            let ScriptEnd::Finished(mut finished) = reading.ready_to_write(Some(own_tokens)) else {
                panic!("left out: {script:?}");
            };
            let mut output = Output::new(work.clone());
            while finished.writer.write_a_piece(&mut output) == Written::InPart {}
            assert_eq!(output.length(), finished.writer.bytes_written());
            assert!(
                output.length() > BYTES_OF_AN_EMPTY_SCRIPT || instructions > NO_UNPACKING,
                "nothing written of {script:?}"
            );
            let whole_units = units_spent()
                .saturating_sub(units_before)
                .saturating_sub(UNITS_A_PAYMENT_IS_ROUNDED_UP_BY);
            let writing = whole_units.saturating_mul(INSTRUCTIONS_FOR_A_UNIT_ON_THE_CORPUS);
            let matching = output.length().saturating_mul(to_match_a_byte);
            let needed = writing.saturating_add(matching);

            assert!(covered >= needed, "{covered} for {needed}: {script:?}");
        }
    }

    #[test]
    fn what_is_kept_back_and_set_aside_covers_writing_and_matching_a_script_unpacked_or_not() {
        const SCRIPTS: usize = 20_000;
        let mut random = Random(0x2545_f491_4f6c_dd1d);
        for _ in 0..SCRIPTS {
            assert_what_is_kept_back_and_set_aside_covers(&random_scripts_to_unpack(&mut random));
        }
    }

    #[test]
    fn what_is_set_aside_covers_a_digit_more_in_every_name_once_unpacking_declares_many() {
        const DECLARED: usize = 10_001;
        let declared: Vec<String> = (0..DECLARED).map(|at| format!("v{at}")).collect();
        let declared = declared.join(",");
        let uses = "a;".repeat(200_000);

        assert_what_is_kept_back_and_set_aside_covers(&format!("eval('var {declared},a;');{uses}"));
    }

    #[test]
    fn a_packed_script_is_unpacked_no_further_than_the_decoding_allowance() {
        let packed = format!(
            "eval(function(p,a,c,k,e,d){{return p}}('{}',9,1,'{}'.split('|'),0,{{}}));",
            "0 ".repeat(50_000),
            "x".repeat(50_000)
        );

        let (script, cut) = written(&packed, Some(1_000));

        assert!(cut);
        assert!(script.len() < 1_000, "{} bytes", script.len());
    }
}
