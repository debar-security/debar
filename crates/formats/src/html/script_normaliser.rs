use debar_platform::input::ObjectBytes as _;

use crate::html::script_escapes::unescaped;
use crate::html::script_memory::ScriptSizes;
use crate::html::script_scopes::{Declaring, GLOBAL, Scopes};
use crate::html::script_tokeniser::{Lexeme, PLUS, Tokeniser};
use crate::html::script_tokens::{ScopeId, ScriptText, Token};
use crate::html::script_writer::write_tokens;

#[derive(Debug, Clone, Copy, Default)]
pub struct ScriptBounds {
    pub decoding_allowance: Option<u64>,
    pub most_held: Option<u64>,
}

pub enum ScriptEnd {
    Finished(FinishedScript),
    LeftOutForItsMemory,
}

pub struct FinishedScript {
    pub written: Vec<u8>,
    pub cut_by_the_decoding_allowance: bool,
}

pub struct Script {
    pub tokeniser: Tokeniser,
    pub tokens: Vec<Token>,
    pub text: ScriptText,
    pub scopes: Scopes,
    pub current: ScopeId,
    pub decoding_allowance: Option<u64>,
    pub cut_by_the_decoding_allowance: bool,
    pub most_held: Option<u64>,
    pub left_out_for_its_memory: bool,
    pub sizes: ScriptSizes,
}

impl Script {
    pub fn new(bounds: ScriptBounds) -> Self {
        Self {
            tokeniser: Tokeniser::new(),
            tokens: Vec::new(),
            text: ScriptText::new(),
            scopes: Scopes::new(),
            current: GLOBAL,
            decoding_allowance: bounds.decoding_allowance,
            cut_by_the_decoding_allowance: false,
            most_held: bounds.most_held,
            left_out_for_its_memory: false,
            sizes: ScriptSizes::default(),
        }
    }

    pub fn read(&mut self, piece: &[u8]) {
        if self.left_out_for_its_memory {
            return;
        }
        let mut tokens = std::mem::take(&mut self.tokens);
        self.tokenise(piece, &mut tokens);
        self.tokens = tokens;
        self.leave_out_if_past_its_memory(self.most_held_to_its_end());
    }

    pub fn leave_out_if_past_its_memory(&mut self, held: u64) {
        if self.most_held.is_some_and(|most| held > most) {
            self.left_out_for_its_memory = true;
            self.tokens = Vec::new();
            self.text = ScriptText::new();
            self.scopes = Scopes::new();
        }
    }

    pub fn finish(mut self, written_before: bool) -> ScriptEnd {
        if let Some(quote) = self.tokeniser.open_quote() {
            self.read(&[quote]);
        }
        self.close_open_parentheses();
        self.leave_out_if_past_its_memory(self.most_held_to_its_end());
        self.fold_unescape_calls();
        self.decode();
        if self.left_out_for_its_memory {
            return ScriptEnd::LeftOutForItsMemory;
        }
        ScriptEnd::Finished(FinishedScript {
            written: write_tokens(&self.tokens, &self.text, &self.scopes, written_before),
            cut_by_the_decoding_allowance: self.cut_by_the_decoding_allowance,
        })
    }

    pub fn tokenise(&mut self, piece: &[u8], into: &mut Vec<Token>) {
        self.sizes.bytes_read = self.sizes.bytes_read.saturating_add(piece.length());
        let Self {
            tokeniser,
            text,
            scopes,
            current,
            sizes,
            ..
        } = self;
        let mut recording = Recording {
            into,
            text,
            scopes,
            current,
            uses_of_names: &mut sizes.uses_of_names,
        };
        tokeniser.read(piece, &mut |lexeme| recording.record(lexeme));
    }

    fn close_open_parentheses(&mut self) {
        let mut open = 0usize;
        for token in &self.tokens {
            if token.is_punctuation(b'(') {
                open = open.saturating_add(1);
            } else if token.is_punctuation(b')') {
                open = open.saturating_sub(1);
            }
        }
        self.tokens
            .extend(std::iter::repeat_n(Token::Punctuation(b')'), open));
    }

    fn fold_unescape_calls(&mut self) {
        let tokens = std::mem::take(&mut self.tokens);
        let mut folded = Vec::with_capacity(tokens.len());
        let mut at = 0usize;
        while let Some(&token) = tokens.get(at) {
            if let Some(unescaped) = unescape_call_at(&tokens, at, &self.text) {
                folded.push(Token::String(self.text.store(&unescaped)));
                at = at.saturating_add(4);
            } else {
                folded.push(token);
                at = at.saturating_add(1);
            }
        }
        self.tokens = folded;
    }
}

fn unescape_call_at(tokens: &[Token], at: usize, text: &ScriptText) -> Option<Vec<u8>> {
    let call = tokens.get(at..at.checked_add(4)?)?;
    let [Token::Name(name), opening, Token::String(argument), _] = call else {
        return None;
    };
    (text.name_text(*name) == b"unescape" && opening.is_punctuation(b'('))
        .then(|| unescaped(text.text(*argument)))
}

struct Recording<'s> {
    into: &'s mut Vec<Token>,
    text: &'s mut ScriptText,
    scopes: &'s mut Scopes,
    current: &'s mut ScopeId,
    uses_of_names: &'s mut u64,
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
        *self.uses_of_names = self.uses_of_names.saturating_add(1);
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
            Declaring::Nothing | Declaring::VariableInitialiser | Declaring::ParameterListNext => {
                self.scopes.use_name(current, id);
            }
        }
        Token::Name(id)
    }

    fn fold_into_the_string_before(&mut self, content: &[u8]) -> bool {
        let length = self.into.len();
        let Some([Token::String(before), Token::Operator(operator)]) = length
            .checked_sub(2)
            .and_then(|start| self.into.get(start..))
        else {
            return false;
        };
        if *operator != PLUS {
            return false;
        }
        let folded = self.text.extend(*before, content);
        self.into.pop();
        if let Some(last) = self.into.last_mut() {
            *last = Token::String(folded);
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
        self.into.push(token);
    }
}
