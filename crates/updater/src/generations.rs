use std::fmt::Write as _;
use std::io;
use std::path::{Path, PathBuf};
use std::time::Duration;

use debar_platform::filesystem::{
    BoundedReadError, FileIdentity, folders_in, hard_link, identity_of, make_file_read_only_by_all,
    make_folder_read_only, make_private_folder, read_file_of_at_most, read_file_or_pipe_within,
    remove_file, remove_folder_and_contents, rename, sync_folder, write_new_read_only_file,
};

use crate::compiler_child::{CompileConfinement, CompileFailure, compile_in_a_child};
use crate::database_set::{DatabaseRecord, DatabaseSet, SignedTime};
use crate::random_names::random_name;
use crate::staging::{Intake, STAGING_PREFIX, names_that_are_text_in, text_names_in};
use crate::update_error::UpdateError;
use crate::{ImageCheck, UpdateSettings};

const GENERATIONS_FOLDER: &str = "generations";
const UNFINISHED_PREFIX: &str = ".building-";
const DATABASES_FOLDER: &str = "databases";
const OWN_DATABASES_FOLDER: &str = "own-databases";
const COMPILED_FOLDER: &str = "compiled";
const IMAGE_FILE: &str = "image";
const ACCOUNT_FILE: &str = "account.json";
const RECORD_FILE: &str = "databases.list";
const UNKNOWN_TIME: &str = "unknown";
const NAME_DIGITS: usize = 20;
const PUBLISHED_SUFFIX: &str = ".published";
const REPLACED_SUFFIX: &str = ".replaced";
const MOST_REPLACED_MARKER_BYTES: u64 = 20;

pub(crate) struct Generations {
    root: PathBuf,
}

impl Generations {
    pub(crate) fn root(&self) -> &Path {
        &self.root
    }
}

impl Generations {
    pub(crate) fn in_directory(directory: &Path) -> Result<Self, UpdateError> {
        let root = directory.join(GENERATIONS_FOLDER);
        match make_private_folder(&root) {
            Ok(()) => {}
            Err(error) if error.reason.kind() == io::ErrorKind::AlreadyExists => {}
            Err(error) => return Err(UpdateError::Filesystem(error)),
        }
        sync_folder(directory).map_err(UpdateError::Filesystem)?;
        Ok(Self { root })
    }

    pub(crate) fn sweep_unfinished(&self) -> Result<(), UpdateError> {
        for name in names_that_are_text_in(&self.root)? {
            if name.starts_with(UNFINISHED_PREFIX) || name.starts_with(STAGING_PREFIX) {
                remove_folder_and_contents(&self.root.join(name))
                    .map_err(UpdateError::Filesystem)?;
            }
        }
        Ok(())
    }

    fn finished(&self) -> Result<Vec<Generation>, UpdateError> {
        Ok(folders_in(&self.root)
            .map_err(UpdateError::Filesystem)?
            .into_iter()
            .filter_map(|name| name.into_string().ok())
            .filter(|name| is_a_generation_name(name))
            .map(|name| Generation {
                folder: self.root.join(&name),
                name,
            })
            .collect())
    }

    pub(crate) fn current(&self, image_path: &Path) -> Result<Option<Generation>, UpdateError> {
        let Some(published) = identity_of(image_path).map_err(UpdateError::Filesystem)? else {
            return Ok(None);
        };
        for generation in self.finished()? {
            if generation.image_identity()? == Some(published) {
                return Ok(Some(generation));
            }
        }
        Ok(None)
    }

    pub(crate) fn image_of(&self, name: &str) -> Option<PathBuf> {
        is_a_generation_name(name).then(|| {
            Generation {
                folder: self.root.join(name),
                name: name.to_owned(),
            }
            .image_path()
        })
    }

    pub(crate) fn image_identities(&self) -> Result<Vec<FileIdentity>, UpdateError> {
        let mut identities = Vec::new();
        for generation in self.finished()? {
            identities.extend(generation.image_identity()?);
        }
        Ok(identities)
    }

    pub(crate) fn record_as_published(&self, name: &str) -> Result<(), UpdateError> {
        let marker = self.published_marker(name);
        if identity_of(&marker)
            .map_err(UpdateError::Filesystem)?
            .is_some()
        {
            return Ok(());
        }
        write_new_read_only_file(&marker, b"").map_err(UpdateError::Filesystem)?;
        sync_folder(&self.root).map_err(UpdateError::Filesystem)
    }

    pub(crate) fn remove_those_no_longer_kept(
        &self,
        current: &str,
        served_at_the_start: Option<&str>,
        settings: &UpdateSettings,
        now: Duration,
    ) -> Result<(), UpdateError> {
        let names = names_that_are_text_in(&self.root)?;
        let mut others: Vec<Generation> = self
            .finished()?
            .into_iter()
            .filter(|generation| generation.name != current)
            .collect();
        others.sort_by(|newer, older| older.name.cmp(&newer.name));
        let was_published = |name: &str| {
            Some(name) == served_at_the_start
                || names
                    .iter()
                    .any(|marker| marker.strip_suffix(PUBLISHED_SUFFIX) == Some(name))
        };
        self.forget_when_replaced(current)?;
        let earlier_images_kept = served_at_the_start
            .filter(|served| *served != current)
            .into_iter()
            .chain(
                others
                    .iter()
                    .map(|generation| generation.name.as_str())
                    .filter(|name| Some(*name) != served_at_the_start && was_published(name)),
            )
            .take(usize::try_from(settings.keep_previous).unwrap_or(usize::MAX))
            .map(str::to_owned)
            .collect::<Vec<String>>();
        for generation in &others {
            let still_kept = earlier_images_kept.contains(&generation.name)
                || (settings.shared_image_folder
                    && was_published(&generation.name)
                    && still_in_use_on_a_shared_folder(
                        self.when_replaced(&generation.name, now)?,
                        now,
                        settings,
                    ));
            if !still_kept {
                self.retire(generation)?;
            }
        }
        self.forget_when_generations_gone_were_replaced(&names)
    }

    fn forget_when_generations_gone_were_replaced(
        &self,
        names: &[String],
    ) -> Result<(), UpdateError> {
        let finished = self.finished()?;
        for name in names {
            let Some(generation) = name.strip_suffix(REPLACED_SUFFIX) else {
                continue;
            };
            if !finished.iter().any(|kept| kept.name == generation) {
                remove_if_present(&self.root.join(name))?;
            }
        }
        Ok(())
    }

    fn when_replaced(&self, name: &str, now: Duration) -> Result<Duration, UpdateError> {
        let marker = self.replaced_marker(name);
        match read_file_of_at_most(&marker, MOST_REPLACED_MARKER_BYTES) {
            Ok(text) => String::from_utf8(text)
                .ok()
                .and_then(|text| text.parse::<u64>().ok())
                .map(Duration::from_secs)
                .ok_or(UpdateError::GenerationRecordMalformed { path: marker }),
            Err(BoundedReadError::LargerThan { .. }) => {
                Err(UpdateError::GenerationRecordMalformed { path: marker })
            }
            Err(BoundedReadError::Unreadable(error))
                if error.reason.kind() == io::ErrorKind::NotFound =>
            {
                write_new_read_only_file(&marker, now.as_secs().to_string().as_bytes())
                    .map_err(UpdateError::Filesystem)?;
                sync_folder(&self.root).map_err(UpdateError::Filesystem)?;
                Ok(now)
            }
            Err(BoundedReadError::Unreadable(error)) => Err(UpdateError::Filesystem(error)),
        }
    }

    fn forget_when_replaced(&self, name: &str) -> Result<(), UpdateError> {
        remove_if_present(&self.replaced_marker(name))
    }

    fn retire(&self, generation: &Generation) -> Result<(), UpdateError> {
        remove_if_present(&self.published_marker(&generation.name))?;
        remove_if_present(&self.replaced_marker(&generation.name))?;
        let retired = self.root.join(random_name(UNFINISHED_PREFIX)?);
        rename(&generation.folder, &retired).map_err(UpdateError::Filesystem)?;
        remove_folder_and_contents(&retired).map_err(UpdateError::Filesystem)
    }

    fn published_marker(&self, name: &str) -> PathBuf {
        self.root.join(format!("{name}{PUBLISHED_SUFFIX}"))
    }

    fn replaced_marker(&self, name: &str) -> PathBuf {
        self.root.join(format!("{name}{REPLACED_SUFFIX}"))
    }

    fn next_name(&self) -> Result<String, UpdateError> {
        let newest = self
            .finished()?
            .iter()
            .filter_map(|generation| generation.name.parse::<u64>().ok())
            .max()
            .unwrap_or(0);
        Ok(format!("{:0NAME_DIGITS$}", newest.saturating_add(1)))
    }
}

pub(crate) struct Generation {
    folder: PathBuf,
    name: String,
}

impl Generation {
    pub(crate) fn name(&self) -> &str {
        &self.name
    }

    fn databases_folder(&self) -> PathBuf {
        self.folder.join(DATABASES_FOLDER)
    }

    fn own_databases_folder(&self) -> PathBuf {
        self.folder.join(OWN_DATABASES_FOLDER)
    }

    pub(crate) fn image_path(&self) -> PathBuf {
        self.folder.join(COMPILED_FOLDER).join(IMAGE_FILE)
    }

    fn image_identity(&self) -> Result<Option<FileIdentity>, UpdateError> {
        identity_of(&self.image_path()).map_err(UpdateError::Filesystem)
    }

    pub(crate) fn records(
        &self,
        settings: &UpdateSettings,
    ) -> Result<Vec<DatabaseRecord>, UpdateError> {
        let path = self.folder.join(RECORD_FILE);
        let text = read_file_or_pipe_within(&path, settings.download_size, settings.download_time)
            .map_err(UpdateError::SourceRead)?;
        let malformed = || UpdateError::GenerationRecordMalformed { path: path.clone() };
        let text = String::from_utf8(text).map_err(|_| malformed())?;
        text.lines()
            .map(|line| parse_record(line).ok_or_else(malformed))
            .collect()
    }

    pub(crate) fn own_databases_match(&self, own: &OwnDatabases) -> Result<bool, UpdateError> {
        let folder = self.own_databases_folder();
        let held_names = text_names_in(&folder)?;
        if !held_names.iter().eq(own.files.iter().map(|(name, _)| name)) {
            return Ok(false);
        }
        for (name, contents) in &own.files {
            let most_bytes = u64::try_from(contents.len()).unwrap_or(u64::MAX);
            match read_file_of_at_most(&folder.join(name), most_bytes) {
                Ok(held) if held == *contents => {}
                Ok(_) | Err(BoundedReadError::LargerThan { .. }) => return Ok(false),
                Err(BoundedReadError::Unreadable(error)) => {
                    return Err(UpdateError::Filesystem(error));
                }
            }
        }
        Ok(true)
    }
}

fn still_in_use_on_a_shared_folder(
    replaced_at: Duration,
    now: Duration,
    settings: &UpdateSettings,
) -> bool {
    settings
        .keep_replaced_images_for
        .is_none_or(|kept_for| now.saturating_sub(replaced_at) < kept_for)
}

fn remove_if_present(path: &Path) -> Result<(), UpdateError> {
    if identity_of(path)
        .map_err(UpdateError::Filesystem)?
        .is_some()
    {
        remove_file(path).map_err(UpdateError::Filesystem)?;
    }
    Ok(())
}

fn is_a_generation_name(name: &str) -> bool {
    name.len() == NAME_DIGITS
        && name.bytes().all(|byte| byte.is_ascii_digit())
        && name.parse::<u64>().is_ok()
}

fn parse_record(line: &str) -> Option<DatabaseRecord> {
    let mut fields = line.split(' ');
    let name = fields.next()?.to_owned();
    let version = fields.next()?.parse().ok()?;
    let signed_time = match fields.next()? {
        UNKNOWN_TIME => SignedTime::Unknown,
        seconds => SignedTime::SecondsSinceTheEpoch(seconds.parse().ok()?),
    };
    let bytes = fields.next()?.parse().ok()?;
    let files = fields.next()?.split(',').map(str::to_owned).collect();
    if fields.next().is_some() {
        return None;
    }
    Some(DatabaseRecord {
        name,
        version,
        signed_time,
        bytes,
        files,
    })
}

fn record_text(records: &[DatabaseRecord]) -> String {
    records.iter().fold(String::new(), |mut text, record| {
        let signed_time = match record.signed_time {
            SignedTime::SecondsSinceTheEpoch(seconds) => seconds.to_string(),
            SignedTime::Unknown => UNKNOWN_TIME.to_owned(),
        };
        let _ = writeln!(
            text,
            "{} {} {signed_time} {} {}",
            record.name,
            record.version,
            record.bytes,
            record.files.join(",")
        );
        text
    })
}

pub(crate) struct OwnDatabases {
    files: Vec<(String, Vec<u8>)>,
}

impl OwnDatabases {
    pub(crate) fn read(settings: &UpdateSettings) -> Result<Self, UpdateError> {
        match &settings.own_databases {
            Some(folder) => Self::read_folder(folder, settings),
            None => Ok(Self { files: Vec::new() }),
        }
    }

    fn read_folder(folder: &Path, settings: &UpdateSettings) -> Result<Self, UpdateError> {
        let mut intake = Intake::of_one_source(settings);
        let mut files = Vec::new();
        for name in intake.names_in(folder)? {
            let contents = intake.read(&folder.join(&name))?;
            files.push((name, contents));
        }
        Ok(Self { files })
    }

    pub(crate) fn bytes(&self) -> u64 {
        self.files
            .iter()
            .map(|(_, contents)| u64::try_from(contents.len()).unwrap_or(u64::MAX))
            .fold(0, u64::saturating_add)
    }
}

pub(crate) struct BuildingGeneration<'a> {
    generations: &'a Generations,
    folder: PathBuf,
}

pub(crate) struct FinishedGeneration {
    generation: Generation,
    confinement: CompileConfinement,
}

impl FinishedGeneration {
    pub(crate) fn name(&self) -> &str {
        &self.generation.name
    }

    pub(crate) fn image_path(&self) -> PathBuf {
        self.generation.image_path()
    }

    pub(crate) fn confinement(&self) -> &CompileConfinement {
        &self.confinement
    }

    pub(crate) fn discard(self, error: UpdateError) -> UpdateError {
        discarding(&self.generation.folder, error)
    }
}

impl<'a> BuildingGeneration<'a> {
    pub(crate) fn start(generations: &'a Generations) -> Result<Self, UpdateError> {
        let folder = generations.root.join(random_name(UNFINISHED_PREFIX)?);
        make_private_folder(&folder).map_err(UpdateError::Filesystem)?;
        Ok(Self {
            generations,
            folder,
        })
    }

    pub(crate) fn complete(
        self,
        current: Option<&Generation>,
        set: &DatabaseSet,
        own_databases: &OwnDatabases,
        settings: &UpdateSettings,
        test_object: &[u8],
        check_image_as_a_scanner_would: ImageCheck<'_>,
    ) -> Result<FinishedGeneration, UpdateError> {
        let filled = self.fill(
            current,
            set,
            own_databases,
            settings,
            test_object,
            check_image_as_a_scanner_would,
        );
        let (confinement, name) =
            match filled.and_then(|confinement| Ok((confinement, self.generations.next_name()?))) {
                Ok(filled) => filled,
                Err(error) => return Err(discarding(&self.folder, error)),
            };
        let finished = self.generations.root.join(&name);
        if let Err(error) = rename(&self.folder, &finished) {
            return Err(discarding(&self.folder, UpdateError::Filesystem(error)));
        }
        if let Err(error) = sync_folder(&self.generations.root) {
            return Err(discarding(&finished, UpdateError::Filesystem(error)));
        }
        Ok(FinishedGeneration {
            generation: Generation {
                folder: finished,
                name,
            },
            confinement,
        })
    }

    fn fill(
        &self,
        current: Option<&Generation>,
        set: &DatabaseSet,
        own_databases: &OwnDatabases,
        settings: &UpdateSettings,
        test_object: &[u8],
        check_image_as_a_scanner_would: ImageCheck<'_>,
    ) -> Result<CompileConfinement, UpdateError> {
        let databases = self.folder.join(DATABASES_FOLDER);
        let own = self.folder.join(OWN_DATABASES_FOLDER);
        let compiled = self.folder.join(COMPILED_FOLDER);
        for folder in [&databases, &own, &compiled] {
            make_private_folder(folder).map_err(UpdateError::Filesystem)?;
        }
        if let Some(current) = current {
            link_kept_databases(current, set.kept(), &databases)?;
        }
        link_taken_databases(set, &databases)?;
        write_own_databases(own_databases, &own)?;
        write_new_read_only_file(
            &self.folder.join(RECORD_FILE),
            record_text(&set.records()).as_bytes(),
        )
        .map_err(UpdateError::Filesystem)?;
        let image = compiled.join(IMAGE_FILE);
        let confinement = compile_in_a_child(
            &[&databases, &own],
            &image,
            &compiled.join(ACCOUNT_FILE),
            settings,
        )?;
        let image_bytes = make_file_read_only_by_all(&image).map_err(UpdateError::Filesystem)?;
        if image_bytes > settings.image_size {
            return Err(UpdateError::Compile(
                CompileFailure::ImageLargerThanAllowed {
                    most_bytes: settings.image_size,
                    error_output: format!("the image takes {image_bytes} bytes"),
                },
            ));
        }
        check_image_as_a_scanner_would(&image, test_object)
            .map_err(|reason| UpdateError::ImageRefused { reason })?;
        for folder in [&databases, &own, &compiled] {
            seal(folder)?;
        }
        seal(&self.folder)?;
        Ok(confinement)
    }
}

fn discarding(folder: &Path, error: UpdateError) -> UpdateError {
    match remove_folder_and_contents(folder) {
        Ok(()) => error,
        Err(removal) => UpdateError::Discarded {
            error: Box::new(error),
            removal,
        },
    }
}

fn seal(folder: &Path) -> Result<(), UpdateError> {
    sync_folder(folder).map_err(UpdateError::Filesystem)?;
    make_folder_read_only(folder).map_err(UpdateError::Filesystem)
}

fn link_kept_databases(
    current: &Generation,
    kept: &[DatabaseRecord],
    into: &Path,
) -> Result<(), UpdateError> {
    let from = current.databases_folder();
    for file_name in kept.iter().flat_map(|record| &record.files) {
        hard_link(&from.join(file_name), &into.join(file_name)).map_err(UpdateError::Filesystem)?;
    }
    Ok(())
}

fn link_taken_databases(set: &DatabaseSet, into: &Path) -> Result<(), UpdateError> {
    for taken in set.taken() {
        for file in &taken.files {
            let name = file
                .file_name()
                .ok_or_else(|| UpdateError::FileNameNotText(file.clone()))?;
            hard_link(file, &into.join(name)).map_err(UpdateError::Filesystem)?;
        }
    }
    Ok(())
}

fn write_own_databases(own_databases: &OwnDatabases, into: &Path) -> Result<(), UpdateError> {
    for (name, contents) in &own_databases.files {
        write_new_read_only_file(&into.join(name), contents).map_err(UpdateError::Filesystem)?;
    }
    Ok(())
}
