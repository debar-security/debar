use std::collections::VecDeque;

use crate::html::script_escapes::unescaped;
use crate::html::script_scopes::{Declaring, GLOBAL, Scopes};
use crate::html::script_token_list::TokenList;
use crate::html::script_tokeniser::{Lexeme, PLUS, Tokeniser};
use crate::html::script_tokens::{ScopeId, ScriptText, Token};
use crate::html::script_writer::ScriptWriter;

const UNESCAPE: &[u8] = b"unescape";
const TOKENS_OF_AN_UNESCAPE_CALL: usize = 4;

pub struct FinishedScript {
    pub writer: ScriptWriter,
    pub cut_by_the_decoding_allowance: bool,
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
}

impl Script {
    pub fn new(decoding_allowance: Option<u64>) -> Self {
        Self {
            tokeniser: Tokeniser::new(),
            tokens: TokenList::default(),
            text: ScriptText::new(),
            scopes: Scopes::new(),
            current: GLOBAL,
            decoding_allowance,
            cut_by_the_decoding_allowance: false,
            open_parentheses: 0,
        }
    }

    pub fn read(&mut self, piece: &[u8]) {
        let mut tokens = std::mem::take(&mut self.tokens);
        self.tokenise(piece, &mut tokens);
        self.tokens = tokens;
    }

    pub fn finish(mut self) -> FinishedScript {
        if let Some(quote) = self.tokeniser.open_quote() {
            self.read(&[quote]);
        }
        self.close_open_parentheses();
        self.fold_unescape_calls();
        self.decode();
        let names = self.scopes.into_names_in_view(self.text.distinct_names());
        FinishedScript {
            writer: ScriptWriter::new(self.tokens.into_tokens(), self.text, names),
            cut_by_the_decoding_allowance: self.cut_by_the_decoding_allowance,
        }
    }

    pub fn tokenise(&mut self, piece: &[u8], into: &mut TokenList) {
        let Self {
            tokeniser,
            text,
            scopes,
            current,
            open_parentheses,
            ..
        } = self;
        let mut recording = Recording {
            into,
            text,
            scopes,
            current,
            open_parentheses,
        };
        tokeniser.read(piece, &mut |lexeme| recording.record(lexeme));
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
        let mut folded = TokenList::default();
        for token in std::mem::take(&mut self.tokens).into_tokens() {
            waiting.push_back(token);
            if waiting.len() < TOKENS_OF_AN_UNESCAPE_CALL {
                continue;
            }
            if let Some(unescaped) = unescaped_call(&waiting, &self.text) {
                waiting.clear();
                folded.push(Token::String(self.text.store(&unescaped)));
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
}

impl Recording<'_> {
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
            Lexeme::Integer(value) => Token::Integer(value),
            Lexeme::Float(value) => Token::Float(value),
            Lexeme::Keyword(keyword) => Token::Keyword(keyword),
            Lexeme::Operator(operator) => Token::Operator(operator),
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
        self.into.push(token);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::html::output::{Output, Ready};
    use crate::html::script_writer::Written;

    fn written(script: &str, allowance: Option<u64>) -> (String, bool) {
        let mut reading = Script::new(allowance);
        reading.read(script.as_bytes());
        let FinishedScript {
            mut writer,
            cut_by_the_decoding_allowance,
        } = reading.finish();
        let mut output = Output::new();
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
