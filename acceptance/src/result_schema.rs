use regex_automata::meta::Regex;
use serde_json::{Map, Value};

use crate::{Failure, Outcome, workspace_root};

pub const RESULT_LINE_SCHEMA: &str = "specs/scan-result-line.schema.json";

const ANNOTATIONS: [&str; 5] = ["$schema", "$id", "title", "description", "$defs"];

pub fn result_line_schema() -> Outcome<Value> {
    let path = workspace_root().join(RESULT_LINE_SCHEMA);
    Ok(serde_json::from_slice(&std::fs::read(path)?)?)
}

pub fn matches_the_result_line_schema(record: &Value) -> Outcome<()> {
    let schema = result_line_schema()?;
    matches_the_schema(&schema, record).map_err(|reason| {
        Failure(format!(
            "a result line does not match {RESULT_LINE_SCHEMA}: {record}: {reason}"
        ))
    })
}

pub fn result_lines(output: &[u8]) -> Outcome<Vec<Value>> {
    output
        .split(|byte| *byte == b'\n')
        .filter(|line| !line.is_empty())
        .map(result_line)
        .collect()
}

pub fn result_line(line: &[u8]) -> Outcome<Value> {
    let record = serde_json::from_slice(line)?;
    matches_the_result_line_schema(&record)?;
    Ok(record)
}

pub fn matches_the_schema(schema: &Value, instance: &Value) -> Result<(), String> {
    Validation { root: schema }.check(schema, instance, "")
}

struct Validation<'s> {
    root: &'s Value,
}

impl Validation<'_> {
    fn check(&self, schema: &Value, instance: &Value, at: &str) -> Result<(), String> {
        let keywords = schema
            .as_object()
            .ok_or_else(|| format!("the schema at {at} is not an object"))?;
        for (keyword, value) in keywords {
            if ANNOTATIONS.contains(&keyword.as_str()) {
                continue;
            }
            self.check_keyword(keywords, keyword, value, instance, at)?;
        }
        Ok(())
    }

    fn check_keyword(
        &self,
        keywords: &Map<String, Value>,
        keyword: &str,
        value: &Value,
        instance: &Value,
        at: &str,
    ) -> Result<(), String> {
        match keyword {
            "$ref" => self.check(self.referenced(value)?, instance, at),
            "type" => holds_type(value, instance, at),
            "enum" => {
                let choices = value.as_array().ok_or("enum is not an array")?;
                if choices.contains(instance) {
                    Ok(())
                } else {
                    Err(format!("{at} is {instance}, none of {value}"))
                }
            }
            "const" if value == instance => Ok(()),
            "const" => Err(format!("{at} is {instance}, not {value}")),
            "pattern" => matches_pattern(value, instance, at),
            "minLength" => holds_min_length(value, instance, at),
            "required" => holds_required(value, instance, at),
            "properties" => self.check_properties(value, instance, at),
            "additionalProperties" => {
                self.check_additional_properties(keywords, value, instance, at)
            }
            "items" => self.check_items(value, instance, at),
            "oneOf" => self.check_one_of(value, instance, at),
            "anyOf" => self.check_any_of(value, instance, at),
            "not" => match self.check(value, instance, at) {
                Ok(()) => Err(format!("{at} matches what `not` refuses: {value}")),
                Err(_) => Ok(()),
            },
            unsupported => Err(format!(
                "the schema uses {unsupported}, which this validator does not check"
            )),
        }
    }

    fn referenced(&self, reference: &Value) -> Result<&Value, String> {
        let reference = reference.as_str().ok_or("$ref is not text")?;
        let pointer = reference
            .strip_prefix('#')
            .ok_or_else(|| format!("$ref {reference} is not inside the schema"))?;
        self.root
            .pointer(pointer)
            .ok_or_else(|| format!("$ref {reference} names nothing"))
    }

    fn check_properties(&self, value: &Value, instance: &Value, at: &str) -> Result<(), String> {
        let properties = value.as_object().ok_or("properties is not an object")?;
        let Some(fields) = instance.as_object() else {
            return Ok(());
        };
        for (field, held) in fields {
            if let Some(property) = properties.get(field) {
                self.check(property, held, &format!("{at}/{field}"))?;
            }
        }
        Ok(())
    }

    fn check_additional_properties(
        &self,
        keywords: &Map<String, Value>,
        value: &Value,
        instance: &Value,
        at: &str,
    ) -> Result<(), String> {
        let Some(fields) = instance.as_object() else {
            return Ok(());
        };
        let named = keywords.get("properties").and_then(Value::as_object);
        for (field, held) in fields {
            if named.is_some_and(|named| named.contains_key(field)) {
                continue;
            }
            match value {
                Value::Bool(false) => {
                    return Err(format!(
                        "{at} holds {field}, which the schema does not name"
                    ));
                }
                Value::Bool(true) => {}
                schema => self.check(schema, held, &format!("{at}/{field}"))?,
            }
        }
        Ok(())
    }

    fn check_items(&self, value: &Value, instance: &Value, at: &str) -> Result<(), String> {
        let Some(items) = instance.as_array() else {
            return Ok(());
        };
        for (index, item) in items.iter().enumerate() {
            self.check(value, item, &format!("{at}/{index}"))?;
        }
        Ok(())
    }

    fn check_one_of(&self, value: &Value, instance: &Value, at: &str) -> Result<(), String> {
        let branches = value.as_array().ok_or("oneOf is not an array")?;
        let matched = branches
            .iter()
            .filter(|branch| self.check(branch, instance, at).is_ok())
            .count();
        if matched == 1 {
            Ok(())
        } else {
            Err(format!(
                "{at} matches {matched} of the {} shapes oneOf allows, not exactly one",
                branches.len()
            ))
        }
    }

    fn check_any_of(&self, value: &Value, instance: &Value, at: &str) -> Result<(), String> {
        let branches = value.as_array().ok_or("anyOf is not an array")?;
        if branches
            .iter()
            .any(|branch| self.check(branch, instance, at).is_ok())
        {
            Ok(())
        } else {
            Err(format!("{at} matches none of anyOf"))
        }
    }
}

fn holds_type(value: &Value, instance: &Value, at: &str) -> Result<(), String> {
    let named = value.as_str().ok_or("type is not text")?;
    let holds = match named {
        "object" => instance.is_object(),
        "array" => instance.is_array(),
        "string" => instance.is_string(),
        "boolean" => instance.is_boolean(),
        "integer" => instance.is_u64() || instance.is_i64(),
        "number" => instance.is_number(),
        "null" => instance.is_null(),
        other => return Err(format!("type {other} is not a JSON type")),
    };
    if holds {
        Ok(())
    } else {
        Err(format!("{at} is {instance}, not of type {named}"))
    }
}

fn matches_pattern(value: &Value, instance: &Value, at: &str) -> Result<(), String> {
    let pattern = value.as_str().ok_or("pattern is not text")?;
    let Some(text) = instance.as_str() else {
        return Ok(());
    };
    let expression =
        Regex::new(pattern).map_err(|error| format!("pattern {pattern} is refused: {error}"))?;
    if expression.is_match(text) {
        Ok(())
    } else {
        Err(format!("{at} is {text:?}, which {pattern} does not match"))
    }
}

fn holds_min_length(value: &Value, instance: &Value, at: &str) -> Result<(), String> {
    let least = value.as_u64().ok_or("minLength is not a count")?;
    let Some(text) = instance.as_str() else {
        return Ok(());
    };
    if u64::try_from(text.chars().count()).is_ok_and(|length| length >= least) {
        Ok(())
    } else {
        Err(format!("{at} is shorter than {least} characters"))
    }
}

fn holds_required(value: &Value, instance: &Value, at: &str) -> Result<(), String> {
    let required = value.as_array().ok_or("required is not an array")?;
    let Some(fields) = instance.as_object() else {
        return Ok(());
    };
    match required
        .iter()
        .filter_map(Value::as_str)
        .find(|field| !fields.contains_key(*field))
    {
        Some(missing) => Err(format!("{at} has no {missing}")),
        None => Ok(()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn a_keyword_the_validator_does_not_check_is_refused() {
        assert!(matches_the_schema(&json!({ "maxLength": 3 }), &json!("abcd")).is_err());
    }

    #[test]
    fn a_field_the_schema_does_not_name_is_refused() {
        let schema =
            json!({ "properties": { "a": { "type": "string" } }, "additionalProperties": false });
        assert!(matches_the_schema(&schema, &json!({ "a": "x" })).is_ok());
        assert!(matches_the_schema(&schema, &json!({ "a": "x", "b": 1 })).is_err());
    }

    #[test]
    fn one_of_takes_exactly_one_shape() {
        let schema = json!({ "oneOf": [ { "required": ["a"] }, { "required": ["b"] } ] });
        assert!(matches_the_schema(&schema, &json!({ "a": 1 })).is_ok());
        assert!(matches_the_schema(&schema, &json!({ "a": 1, "b": 2 })).is_err());
        assert!(matches_the_schema(&schema, &json!({})).is_err());
    }

    #[test]
    fn a_reference_and_a_pattern_are_followed() {
        let schema = json!({
            "$ref": "#/$defs/digest",
            "$defs": { "digest": { "type": "string", "pattern": "^[0-9a-f]{4}$" } }
        });
        assert!(matches_the_schema(&schema, &json!("00ff")).is_ok());
        assert!(matches_the_schema(&schema, &json!("00FF")).is_err());
    }
}
