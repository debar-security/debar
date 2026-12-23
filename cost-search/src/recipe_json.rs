use std::fmt;

use serde_json::{Value, json};

use crate::assembling::EVERY_ASSEMBLY;
use crate::recipe::{Code, EVERY_CODE, NumberForm, Numbering, Part, Piece, Recipe, Times};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NotARecipe(String);

impl fmt::Display for NotARecipe {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "not a recipe: {}", self.0)
    }
}

impl std::error::Error for NotARecipe {}

#[must_use]
pub fn recipe_to_json(recipe: &Recipe) -> Value {
    json!({
        "assembly": format!("{:?}", recipe.assembly),
        "parts": recipe.parts.iter().map(|part| json!({
            "name": pieces_to_json(&part.name),
            "contents": pieces_to_json(&part.contents),
            "times": times_to_json(part.times),
        })).collect::<Vec<_>>(),
    })
}

fn pieces_to_json(pieces: &[Piece]) -> Value {
    pieces
        .iter()
        .map(|piece| match piece {
            Piece::Literal(bytes) => json!(escaped(bytes)),
            Piece::Number(numbering) => numbering_to_json(*numbering),
            Piece::Repeated { body, times } => {
                json!({"repeated": pieces_to_json(body), "times": times_to_json(*times)})
            }
            Piece::Nested {
                open,
                core,
                close,
                times,
            } => json!({
                "open": pieces_to_json(open),
                "core": pieces_to_json(core),
                "close": pieces_to_json(close),
                "times": times_to_json(*times),
            }),
            Piece::Coded { code, body } => {
                json!({"coded": format!("{code:?}"), "body": pieces_to_json(body)})
            }
        })
        .collect()
}

fn times_to_json(times: Times) -> Value {
    match times {
        Times::Fixed(count) => json!({"fixed": count}),
        Times::Scaled(share) => json!({"scaled": share}),
    }
}

fn numbering_to_json(numbering: Numbering) -> Value {
    let (form, width) = match numbering.written_as {
        NumberForm::Decimal => ("decimal", 0),
        NumberForm::Letters => ("letters", 0),
        NumberForm::Hexadecimal { digits } => ("hexadecimal", digits),
        NumberForm::LittleEndian { bytes } => ("little-endian", bytes),
        NumberForm::BigEndian { bytes } => ("big-endian", bytes),
    };
    json!({"number": form, "width": width, "first": numbering.first, "step": numbering.step})
}

fn escaped(bytes: &[u8]) -> String {
    bytes.escape_ascii().to_string()
}

pub fn recipe_from_json(value: &Value) -> Result<Recipe, NotARecipe> {
    let assembly = text(value, "assembly")?;
    Ok(Recipe {
        assembly: *named(&EVERY_ASSEMBLY, assembly)?,
        parts: list(value, "parts")?
            .iter()
            .map(|part| {
                Ok(Part {
                    name: pieces(part, "name")?,
                    contents: pieces(part, "contents")?,
                    times: times(part)?,
                })
            })
            .collect::<Result<_, NotARecipe>>()?,
    })
}

fn named<'n, T: fmt::Debug>(every: &'n [T], name: &str) -> Result<&'n T, NotARecipe> {
    every
        .iter()
        .find(|one| format!("{one:?}") == name)
        .ok_or_else(|| NotARecipe(format!("{name} is not known")))
}

fn field<'v>(value: &'v Value, name: &str) -> Result<&'v Value, NotARecipe> {
    value
        .get(name)
        .ok_or_else(|| NotARecipe(format!("{name} is missing from {value}")))
}

fn text<'v>(value: &'v Value, name: &str) -> Result<&'v str, NotARecipe> {
    field(value, name)?
        .as_str()
        .ok_or_else(|| NotARecipe(format!("{name} is not text")))
}

fn list<'v>(value: &'v Value, name: &str) -> Result<&'v Vec<Value>, NotARecipe> {
    field(value, name)?
        .as_array()
        .ok_or_else(|| NotARecipe(format!("{name} is not a list")))
}

fn count<T: TryFrom<u64>>(value: &Value, name: &str) -> Result<T, NotARecipe> {
    field(value, name)?
        .as_u64()
        .and_then(|count| T::try_from(count).ok())
        .ok_or_else(|| NotARecipe(format!("{name} is not a count it can take")))
}

fn times(value: &Value) -> Result<Times, NotARecipe> {
    let times = field(value, "times")?;
    if times.get("scaled").is_some() {
        Ok(Times::Scaled(count(times, "scaled")?))
    } else {
        Ok(Times::Fixed(count(times, "fixed")?))
    }
}

fn pieces(value: &Value, name: &str) -> Result<Vec<Piece>, NotARecipe> {
    list(value, name)?.iter().map(piece).collect()
}

fn piece(value: &Value) -> Result<Piece, NotARecipe> {
    if let Some(literal) = value.as_str() {
        return Ok(Piece::Literal(unescaped(literal)?));
    }
    if value.get("number").is_some() {
        return Ok(Piece::Number(numbering(value)?));
    }
    if value.get("repeated").is_some() {
        return Ok(Piece::Repeated {
            body: pieces(value, "repeated")?,
            times: times(value)?,
        });
    }
    if value.get("coded").is_some() {
        let code: &Code = named(&EVERY_CODE, text(value, "coded")?)?;
        return Ok(Piece::Coded {
            code: *code,
            body: pieces(value, "body")?,
        });
    }
    Ok(Piece::Nested {
        open: pieces(value, "open")?,
        core: pieces(value, "core")?,
        close: pieces(value, "close")?,
        times: times(value)?,
    })
}

fn numbering(value: &Value) -> Result<Numbering, NotARecipe> {
    let width = count(value, "width")?;
    let written_as = match text(value, "number")? {
        "decimal" => NumberForm::Decimal,
        "letters" => NumberForm::Letters,
        "hexadecimal" => NumberForm::Hexadecimal { digits: width },
        "little-endian" => NumberForm::LittleEndian { bytes: width },
        "big-endian" => NumberForm::BigEndian { bytes: width },
        other => return Err(NotARecipe(format!("{other} is not a form of number"))),
    };
    Ok(Numbering {
        written_as,
        first: count(value, "first")?,
        step: count(value, "step")?,
    })
}

fn unescaped(text: &str) -> Result<Vec<u8>, NotARecipe> {
    let refused = || NotARecipe(format!("{text:?} has an escape it does not take"));
    let mut bytes = Vec::new();
    let mut characters = text.bytes();
    while let Some(byte) = characters.next() {
        if byte != b'\\' {
            bytes.push(byte);
            continue;
        }
        bytes.push(match characters.next().ok_or_else(refused)? {
            b'n' => b'\n',
            b'r' => b'\r',
            b't' => b'\t',
            b'x' => {
                let digits: Vec<u8> = characters.by_ref().take(2).collect();
                std::str::from_utf8(&digits)
                    .ok()
                    .and_then(|digits| u8::from_str_radix(digits, 16).ok())
                    .ok_or_else(refused)?
            }
            quoted @ (b'\\' | b'\'' | b'"') => quoted,
            _ => return Err(refused()),
        });
    }
    Ok(bytes)
}
