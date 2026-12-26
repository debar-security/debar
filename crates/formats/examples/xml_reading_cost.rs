#![forbid(unsafe_code)]

#[path = "../tests/modules/module_opened_alone.rs"]
#[allow(dead_code)]
mod module_opened_alone;
#[path = "../../../acceptance/src/xml_document.rs"]
#[allow(dead_code)]
mod xml_document;
#[path = "../tests/modules/xml_document_opened_alone.rs"]
#[allow(dead_code)]
mod xml_document_opened_alone;

use std::path::Path;
use std::process::ExitCode;

use debar_platform::command_line::arguments;
use debar_platform::filesystem::read_file;
use debar_platform::standard_streams::{say_if_anyone_listens, standard_output};
use module_opened_alone::Meters;
use xml_document::{LANGUAGES, Language};
use xml_document_opened_alone::opened;

fn main() -> ExitCode {
    let given: Vec<String> = arguments()
        .into_iter()
        .map(|argument| argument.to_string_lossy().into_owned())
        .collect();
    let [language, file] = given.as_slice() else {
        say_if_anyone_listens(
            "usage: xml_reading_cost LANGUAGE FILE\n  Reads FILE as a document in LANGUAGE (Word, Excel, Hangul or Package) by its\n  format module alone, and prints the units of work it charged.",
        );
        return ExitCode::from(2);
    };
    let Some(language) = LANGUAGES
        .into_iter()
        .find(|known| format!("{known:?}") == *language)
    else {
        say_if_anyone_listens(&format!(
            "xml_reading_cost: {language} is not a language of documents that are XML"
        ));
        return ExitCode::from(2);
    };
    match read_file(Path::new(file)) {
        Ok(document) => read_alone(language, document),
        Err(error) => {
            say_if_anyone_listens(&format!("xml_reading_cost: {error}"));
            ExitCode::FAILURE
        }
    }
}

#[inline(never)]
fn read_alone(language: Language, document: Vec<u8>) -> ExitCode {
    let meters = Meters::allowing(None, None);
    match opened(language, document, &meters) {
        Ok(_) => match standard_output().write(&format!("{}\n", meters.spent())) {
            Ok(()) => ExitCode::SUCCESS,
            Err(reason) => {
                say_if_anyone_listens(&format!("xml_reading_cost: {reason}"));
                ExitCode::FAILURE
            }
        },
        Err(error) => {
            say_if_anyone_listens(&format!("xml_reading_cost: {error:?}"));
            ExitCode::FAILURE
        }
    }
}
