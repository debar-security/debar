use crate::xml_attributes::{Attributes, is_space};

const DECLARATION: &str = "<?xml";
const DECLARATION_END: &str = "?>";
const ENCODING: &str = "encoding";
const STANDALONE: &str = "standalone";
const YES: &str = "yes";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DeclarationNotWritten;

#[derive(Default)]
pub struct Declaration {
    pub encoding: Option<String>,
    pub is_standalone: bool,
}

impl Declaration {
    pub fn of(document: &[u8]) -> Result<Self, DeclarationNotWritten> {
        let Some(statements) = statements_at_the_start_of(document) else {
            return Ok(Self::default());
        };
        let mut declaration = Self::default();
        let mut statements = Attributes {
            unread: &statements,
        };
        for (name, value) in statements.by_ref() {
            match name {
                ENCODING => declaration.encoding = Some(value.to_owned()),
                STANDALONE => declaration.is_standalone = value == YES,
                _ => {}
            }
        }
        if statements.unread.trim_matches(is_space).is_empty() {
            Ok(declaration)
        } else {
            Err(DeclarationNotWritten)
        }
    }
}

fn statements_at_the_start_of(document: &[u8]) -> Option<String> {
    let declaration = document
        .trim_ascii_start()
        .strip_prefix(DECLARATION.as_bytes())?;
    let end = declaration
        .windows(DECLARATION_END.len())
        .position(|bytes| bytes == DECLARATION_END.as_bytes())?;
    let statements = String::from_utf8_lossy(declaration.get(..end)?).into_owned();
    statements.starts_with(is_space).then_some(statements)
}
