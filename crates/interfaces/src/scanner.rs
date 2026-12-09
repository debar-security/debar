use std::fmt;
use std::io::{ErrorKind, Read};
use std::os::fd::OwnedFd;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use debar_platform::input::ScannedFile;
use debar_platform::mapped_file::{MappedFile, MappingError};
use debar_platform::threads::{Continue, ThreadsError};
use debar_scan::{ProcessSpill, ScanSettings, SpillOfTheProcess};

use crate::comparison_report::{ReadyImageError, ready_image};
use crate::effective_settings::{EffectiveSettings, PerScanRefusal};
use crate::file_results::{FileResult, PathsWalk, Provenance, image_digest, scan_one, scan_paths};
use crate::scan_permits::ScanPermits;

pub struct Image {
    path: PathBuf,
    mapped: MappedFile,
}

#[derive(Debug)]
pub struct ImageError {
    path: PathBuf,
    failure: ImageFailure,
}

#[derive(Debug)]
enum ImageFailure {
    Unmappable(MappingError),
    Unusable(ReadyImageError),
}

impl ImageError {
    #[must_use]
    pub fn path(&self) -> &Path {
        &self.path
    }

    #[must_use]
    pub fn image_does_not_exist(&self) -> bool {
        matches!(
            &self.failure,
            ImageFailure::Unmappable(MappingError::Open { reason, .. })
                if reason.kind() == ErrorKind::NotFound
        )
    }
}

impl fmt::Display for ImageError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let path = self.path.display();
        match &self.failure {
            ImageFailure::Unmappable(error) => {
                write!(formatter, "cannot map the image {path}: {error}")
            }
            ImageFailure::Unusable(error) => {
                write!(formatter, "cannot use the image {path}: {error}")
            }
        }
    }
}

impl std::error::Error for ImageError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match &self.failure {
            ImageFailure::Unmappable(error) => Some(error),
            ImageFailure::Unusable(error) => Some(error),
        }
    }
}

impl Image {
    pub fn open(path: &Path, settings: &EffectiveSettings) -> Result<Self, ImageError> {
        match MappedFile::open(path, &settings.command_settings().mapping_rules()) {
            Ok(mapped) => Ok(Self {
                path: path.to_path_buf(),
                mapped,
            }),
            Err(error) => Err(ImageError {
                path: path.to_path_buf(),
                failure: ImageFailure::Unmappable(error),
            }),
        }
    }
}

pub struct Scanner<'image> {
    image: debar_image::Image<'image>,
    image_digest: String,
    settings: EffectiveSettings,
    spill: Arc<ProcessSpill>,
    permits: ScanPermits,
}

pub struct PerScanSettings<'scanner, 'image> {
    scanner: &'scanner Scanner<'image>,
    effective: EffectiveSettings,
}

impl<'image> Scanner<'image> {
    pub fn new(image: &'image Image, settings: EffectiveSettings) -> Result<Self, ImageError> {
        let ready = ready_image(&image.mapped).map_err(|error| ImageError {
            path: image.path.clone(),
            failure: ImageFailure::Unusable(error),
        })?;
        let process = settings.command_settings();
        let scans_at_once = process.scans_at_once();
        let spill = ProcessSpill::in_directory(&process.spill_directory, scans_at_once);
        let permits = ScanPermits::for_scans_at_once(scans_at_once);
        Ok(Self {
            image_digest: image_digest(&ready),
            image: ready,
            settings,
            spill,
            permits,
        })
    }

    #[must_use]
    pub const fn settings(&self) -> &EffectiveSettings {
        &self.settings
    }

    pub fn per_scan_settings(
        &self,
        given: &[(String, String)],
    ) -> Result<PerScanSettings<'_, 'image>, PerScanRefusal> {
        Ok(PerScanSettings {
            scanner: self,
            effective: self.settings.tightened_for_one_scan(given)?,
        })
    }
}

impl PerScanSettings<'_, '_> {
    #[must_use]
    pub fn provenance(&self) -> Provenance {
        Provenance {
            image: self.scanner.image_digest.clone(),
            settings: self.effective.digest_of_what_changes_results(),
        }
    }

    pub fn scan_paths(
        &self,
        paths: Vec<PathBuf>,
        finished: impl FnMut(&FileResult) -> Continue,
        finished_after_the_stop: impl FnMut(&FileResult),
    ) -> Result<(), ThreadsError> {
        let process = self.scanner.settings.command_settings();
        let paths_walk = PathsWalk {
            deepest_level: process.deepest_level,
            scans_at_once: process.scans_at_once(),
        };
        scan_paths(
            &self.scanner.image,
            paths,
            &self.scan_settings(),
            &paths_walk,
            &self.scanner.permits,
            finished,
            finished_after_the_stop,
        )
    }

    #[must_use]
    pub fn scan_opened_file(&self, descriptor: OwnedFd, name: PathBuf) -> FileResult {
        let settings = self.scan_settings();
        let file =
            ScannedFile::from_opened_regular_file(descriptor, &name, settings.read_allowance());
        scan_one(
            &self.scanner.image,
            file,
            name,
            &settings,
            &self.scanner.permits,
        )
    }

    #[must_use]
    pub fn scan_stream(&self, stream: &mut dyn Read, name: PathBuf) -> FileResult {
        let settings = self.scan_settings();
        let passes_the_file_size_at = settings
            .limits
            .largest_file
            .map(|largest| largest.saturating_add(1));
        let file =
            ScannedFile::from_stream(stream, settings.read_allowance(), passes_the_file_size_at);
        scan_one(
            &self.scanner.image,
            file,
            name,
            &settings,
            &self.scanner.permits,
        )
    }

    fn scan_settings(&self) -> ScanSettings<'_> {
        ScanSettings {
            spill: SpillOfTheProcess(&self.scanner.spill),
            ..self.effective.scan_settings()
        }
    }
}
