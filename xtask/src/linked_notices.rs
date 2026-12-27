use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::path::{Path, PathBuf};

use serde_json::Value;
use toml::Table;

use crate::unsafe_reviews::SOURCE_DIRECTORIES_NOT_BUILT_INTO_DEBAR;
use crate::workspace::MetadataError;

pub const TEXTS_THEIR_CRATES_LACK: &str = "licence-texts.toml";
const LICENCE_TEXTS: [&str; 4] = ["LICENSE", "LICENCE", "COPYING", "UNLICENSE"];
const OTHER_NOTICES: [&str; 3] = ["NOTICE", "COPYRIGHT", NOTICES_OF_CODE_TAKEN_OVER];
const NOTICES_OF_CODE_TAKEN_OVER: &str = "THIRD-PARTY-NOTICES";
const SOURCE_FILES: &str = "src/";
const SOURCE_CODE: &str = "rs";
const RULE: &str =
    "================================================================================";

#[derive(Debug, PartialEq, Eq)]
pub enum NoticeError {
    ListNotToml(String),
    EntryIncomplete(String),
    NoLicenceText(String),
    EntryOfNoCrateWithoutText(String),
    EntryOfNoLinkedCrate(String),
    NoticeOfNoFile(String),
    NoticeOfAFileThatIsGone { notice: String, file: String },
    NoTextIn { entry: String, named: String },
    UnknownCrate(String),
    Folder { path: PathBuf, reason: String },
    Metadata(MetadataError),
}

impl fmt::Display for NoticeError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::ListNotToml(reason) => {
                write!(formatter, "{TEXTS_THEIR_CRATES_LACK} is not TOML: {reason}")
            }
            Self::EntryIncomplete(entry) => write!(
                formatter,
                "the entry of {entry} in {TEXTS_THEIR_CRATES_LACK} must fill in `name`, `version`, `reason` and one of `as-in`, `text` and `text-beside-its-own`"
            ),
            Self::NoLicenceText(linked) => write!(
                formatter,
                "{linked} is linked into a released program and its package holds no licence text; give it an entry in {TEXTS_THEIR_CRATES_LACK} that says why and where its text is"
            ),
            Self::EntryOfNoCrateWithoutText(entry) => write!(
                formatter,
                "{TEXTS_THEIR_CRATES_LACK} lists {entry}, which is not linked or has a licence text of its own; remove the entry"
            ),
            Self::EntryOfNoLinkedCrate(entry) => write!(
                formatter,
                "{TEXTS_THEIR_CRATES_LACK} gives {entry} a text beside its own, and no crate of that name and version is linked; look whether the linked version still lacks it"
            ),
            Self::NoticeOfNoFile(notice) => write!(
                formatter,
                "{notice} names no file of its crate; name each file that holds what was taken over, as in {SOURCE_FILES}a_file.rs"
            ),
            Self::NoticeOfAFileThatIsGone { notice, file } => write!(
                formatter,
                "{notice} is for {file}, which its crate does not have; name the files that now hold what was taken over, or remove the notice with the last of them"
            ),
            Self::NoTextIn { entry, named } => write!(
                formatter,
                "{TEXTS_THEIR_CRATES_LACK} gives {entry} the licence text of {named}, and no linked crate of that name has one"
            ),
            Self::UnknownCrate(line) => {
                write!(
                    formatter,
                    "cargo tree names a crate cargo metadata does not: {line}"
                )
            }
            Self::Folder { path, reason } => write!(formatter, "{}: {reason}", path.display()),
            Self::Metadata(error) => error.fmt(formatter),
        }
    }
}

impl From<MetadataError> for NoticeError {
    fn from(error: MetadataError) -> Self {
        Self::Metadata(error)
    }
}

struct Linked {
    name: String,
    version: String,
    licence: String,
    source: String,
    published: bool,
    notices: Vec<Notice>,
}

impl Linked {
    fn title(&self) -> String {
        format!("{} {}", self.name, self.version)
    }

    fn has_a_licence_text(&self) -> bool {
        self.notices.iter().any(|notice| notice.is_a_licence_text)
    }
}

#[derive(Clone)]
struct Notice {
    file: String,
    text: String,
    is_a_licence_text: bool,
}

struct Entry {
    title: String,
    reason: String,
    text: EntryText,
}

enum EntryText {
    AsIn(String),
    Given(String),
    BesideItsOwn(String),
}

pub fn notices_of_what_is_linked(
    tree: &str,
    metadata: &str,
    list: &str,
) -> Result<String, NoticeError> {
    let mut linked = linked_crates(tree, metadata)?;
    let mut said = Vec::new();
    for entry in entries(list)? {
        let notices = match &entry.text {
            EntryText::Given(text) => vec![text_of_an_entry(text, true)],
            EntryText::BesideItsOwn(text) => vec![text_of_an_entry(text, false)],
            EntryText::AsIn(named) => linked
                .iter()
                .find(|linked| linked.name == *named && linked.has_a_licence_text())
                .map(|linked| linked.notices.clone())
                .ok_or_else(|| NoticeError::NoTextIn {
                    entry: entry.title.clone(),
                    named: named.clone(),
                })?,
        };
        let of_the_entry = linked
            .iter_mut()
            .find(|linked| linked.published && linked.title() == entry.title);
        let lacking = match entry.text {
            EntryText::BesideItsOwn(_) => of_the_entry
                .ok_or_else(|| NoticeError::EntryOfNoLinkedCrate(entry.title.clone()))?,
            EntryText::AsIn(_) | EntryText::Given(_) => of_the_entry
                .filter(|linked| !linked.has_a_licence_text())
                .ok_or_else(|| NoticeError::EntryOfNoCrateWithoutText(entry.title.clone()))?,
        };
        lacking.notices.extend(notices);
        said.push(format!("{}: {}", entry.title, entry.reason));
    }
    if let Some(without) = linked
        .iter()
        .find(|linked| linked.published && !linked.has_a_licence_text())
    {
        return Err(NoticeError::NoLicenceText(without.title()));
    }
    Ok(written(&linked, &said))
}

fn text_of_an_entry(text: &str, is_a_licence_text: bool) -> Notice {
    Notice {
        file: TEXTS_THEIR_CRATES_LACK.to_owned(),
        text: tidy(text),
        is_a_licence_text,
    }
}

fn written(linked: &[Linked], said: &[String]) -> String {
    let mut by_text: BTreeMap<&str, Vec<String>> = BTreeMap::new();
    for linked in linked {
        for notice in &linked.notices {
            by_text.entry(&notice.text).or_default().push(format!(
                "{} ({})",
                linked.title(),
                notice.file
            ));
        }
    }
    let mut texts: Vec<(Vec<String>, &str)> = by_text
        .into_iter()
        .map(|(text, users)| (users, text))
        .collect();
    texts.sort();
    let mut lines = vec![
        "The crates linked into debar and debar-compiler, with the licence each states, and below"
            .to_owned(),
        "them every licence text and notice they carry. An OR leaves the choice of licence open."
            .to_owned(),
        "Debar's own licence is in COPYING, and the notices of Rust's standard library are in"
            .to_owned(),
        "RUST-STANDARD-LIBRARY-NOTICES.html.".to_owned(),
        String::new(),
    ];
    lines.extend(
        linked
            .iter()
            .filter(|linked| linked.published)
            .map(|linked| format!("{}: {}, {}", linked.title(), linked.licence, linked.source)),
    );
    if !said.is_empty() {
        lines.push(String::new());
        lines.extend(said.iter().cloned());
    }
    for (users, text) in texts {
        lines.push(String::new());
        lines.push(RULE.to_owned());
        lines.extend(users);
        lines.push(RULE.to_owned());
        lines.push(String::new());
        lines.push(text.to_owned());
    }
    lines.push(String::new());
    lines.join("\n")
}

fn linked_crates(tree: &str, metadata: &str) -> Result<Vec<Linked>, NoticeError> {
    let metadata: Value = serde_json::from_str(metadata)
        .map_err(|error| MetadataError::NotJson(error.to_string()))?;
    let packages = metadata
        .get("packages")
        .and_then(Value::as_array)
        .ok_or(MetadataError::MissingField("packages"))?;
    let lines: BTreeSet<&str> = tree.lines().filter(|line| !line.is_empty()).collect();
    lines
        .into_iter()
        .map(|line| {
            let unknown = || NoticeError::UnknownCrate(line.to_owned());
            let mut words = line.split(' ');
            let name = words.next().ok_or_else(unknown)?;
            let version = words
                .next()
                .and_then(|version| version.strip_prefix('v'))
                .ok_or_else(unknown)?;
            let package = packages
                .iter()
                .find(|package| {
                    field(package, "name") == Some(name)
                        && field(package, "version") == Some(version)
                })
                .ok_or_else(unknown)?;
            let folder = field(package, "manifest_path")
                .and_then(|manifest| Path::new(manifest).parent())
                .ok_or(MetadataError::MissingField("manifest_path"))?;
            let said =
                |name, not_stated: &str| field(package, name).unwrap_or(not_stated).to_owned();
            let linked = Linked {
                name: name.to_owned(),
                version: version.to_owned(),
                licence: said("license", "licence not stated"),
                source: said("repository", "repository not stated"),
                published: package
                    .get("source")
                    .is_some_and(|source| !source.is_null()),
                notices: notices_under(folder)?,
            };
            if !linked.published {
                refuse_a_notice_of_no_file_there(&linked, folder)?;
            }
            Ok(linked)
        })
        .collect()
}

fn refuse_a_notice_of_no_file_there(own: &Linked, folder: &Path) -> Result<(), NoticeError> {
    let taken_over = own
        .notices
        .iter()
        .filter(|notice| is_named_for(&notice.file, &[NOTICES_OF_CODE_TAKEN_OVER]));
    for notice in taken_over {
        let title = format!("{} ({})", own.title(), notice.file);
        let named: Vec<&str> = notice
            .text
            .split(|character: char| character.is_whitespace() || "(),:;`".contains(character))
            .map(|word| word.trim_end_matches('.'))
            .filter(|word| word.starts_with(SOURCE_FILES))
            .collect();
        if named.is_empty() {
            return Err(NoticeError::NoticeOfNoFile(title));
        }
        if let Some(gone) = named.iter().find(|file| !folder.join(file).is_file()) {
            return Err(NoticeError::NoticeOfAFileThatIsGone {
                notice: title,
                file: (*gone).to_owned(),
            });
        }
    }
    Ok(())
}

fn field<'a>(package: &'a Value, name: &str) -> Option<&'a str> {
    package.get(name).and_then(Value::as_str)
}

fn notices_under(folder: &Path) -> Result<Vec<Notice>, NoticeError> {
    let mut found = Vec::new();
    let mut folders = vec![folder.to_path_buf()];
    while let Some(inside) = folders.pop() {
        let refused = |path: &Path, error: &std::io::Error| NoticeError::Folder {
            path: path.to_path_buf(),
            reason: error.to_string(),
        };
        for entry in std::fs::read_dir(&inside).map_err(|error| refused(&inside, &error))? {
            let entry = entry.map_err(|error| refused(&inside, &error))?;
            let path = entry.path();
            let name = entry.file_name().to_string_lossy().into_owned();
            let kind = entry.file_type().map_err(|error| refused(&path, &error))?;
            if kind.is_dir() {
                if !SOURCE_DIRECTORIES_NOT_BUILT_INTO_DEBAR.contains(&name.as_str()) {
                    folders.push(path);
                }
                continue;
            }
            let is_a_licence_text = is_named_for(&name, &LICENCE_TEXTS);
            if is_a_licence_text || is_named_for(&name, &OTHER_NOTICES) {
                let bytes = std::fs::read(&path).map_err(|error| refused(&path, &error))?;
                found.push(Notice {
                    file: path
                        .strip_prefix(folder)
                        .unwrap_or(&path)
                        .to_string_lossy()
                        .into_owned(),
                    text: tidy(&String::from_utf8_lossy(&bytes)),
                    is_a_licence_text,
                });
            }
        }
    }
    found.sort_by(|one, other| one.file.cmp(&other.file));
    Ok(found)
}

fn is_named_for(file: &str, words: &[&str]) -> bool {
    let name = file.to_ascii_uppercase();
    let is_source_code = Path::new(file)
        .extension()
        .is_some_and(|extension| extension.eq_ignore_ascii_case(SOURCE_CODE));
    !is_source_code
        && words.iter().any(|word| {
            name.strip_prefix(word)
                .is_some_and(|rest| rest.is_empty() || rest.starts_with(['-', '_', '.']))
        })
}

fn tidy(text: &str) -> String {
    let lines: Vec<&str> = text.lines().map(str::trim_end).collect();
    lines.join("\n").trim_matches('\n').to_owned()
}

fn entries(list: &str) -> Result<Vec<Entry>, NoticeError> {
    let list: Table =
        toml::from_str(list).map_err(|error| NoticeError::ListNotToml(error.to_string()))?;
    let Some(entries) = list.get("crate").and_then(toml::Value::as_array) else {
        return Ok(Vec::new());
    };
    entries
        .iter()
        .map(|entry| {
            let filled = |name| {
                entry
                    .get(name)
                    .and_then(toml::Value::as_str)
                    .filter(|text| !text.trim().is_empty())
                    .map(str::to_owned)
            };
            let title = format!(
                "{} {}",
                filled("name").unwrap_or_default(),
                filled("version").unwrap_or_default()
            );
            let incomplete = || NoticeError::EntryIncomplete(title.clone());
            let text = match (
                filled("as-in"),
                filled("text"),
                filled("text-beside-its-own"),
            ) {
                (Some(named), None, None) => EntryText::AsIn(named),
                (None, Some(text), None) => EntryText::Given(text),
                (None, None, Some(text)) => EntryText::BesideItsOwn(text),
                _ => return Err(incomplete()),
            };
            filled("name")
                .and(filled("version"))
                .ok_or_else(incomplete)?;
            Ok(Entry {
                reason: filled("reason").ok_or_else(incomplete)?,
                title,
                text,
            })
        })
        .collect()
}
