use std::borrow::Cow;
use std::io::Read;
use std::os::fd::OwnedFd;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use debar_platform::input::{InputError, ScannedFile};
use debar_scan::{ProcessSpill, ScanSettings, SpillOfTheProcess};

use crate::admission::Admission;
use crate::confinement::{ConfinementInForce, PrivateSpillDirectory, SpillSetupError};
use crate::effective_settings::{EffectiveSettings, PerScanRefusal};
use crate::file_results::{
    FileResult, PathsScanError, PathsWalk, Provenance, scan_one, scan_paths,
    stopped_before_its_scan,
};
use crate::held_image::HeldImage;
use crate::image_handle::{Image, ImageError};
use crate::scan_stop::ScanStop;
use crate::walking::Continue;

pub struct Scanner {
    image: Image,
    check_interval: Option<Duration>,
    settings: EffectiveSettings,
    spill: Arc<ProcessSpill>,
    admission: Arc<Admission>,
}

pub struct PerScanSettings<'scanner> {
    scanner: &'scanner Scanner,
    effective: Cow<'scanner, EffectiveSettings>,
    settings_digest: String,
    stop: Option<ScanStop>,
}

impl Scanner {
    pub fn new(image: &Image, settings: EffectiveSettings) -> Result<Self, ImageError> {
        let process = settings.command_settings();
        let scans_at_once = process.scans_at_once();
        let spill = ProcessSpill::in_directory(&process.spill_directory, scans_at_once);
        let admission = Admission::for_scans_at_once(scans_at_once);
        Ok(Self {
            image: image.clone(),
            check_interval: process.image_check_interval,
            settings,
            spill,
            admission,
        })
    }

    #[must_use]
    pub const fn image(&self) -> &Image {
        &self.image
    }

    #[must_use]
    pub const fn settings(&self) -> &EffectiveSettings {
        &self.settings
    }

    pub fn per_scan_settings(
        &self,
        given: &[(String, String)],
    ) -> Result<PerScanSettings<'_>, PerScanRefusal> {
        let effective = if given.is_empty() {
            Cow::Borrowed(&self.settings)
        } else {
            Cow::Owned(self.settings.tightened_for_one_scan(given)?)
        };
        Ok(PerScanSettings {
            scanner: self,
            settings_digest: effective.digest_of_what_changes_results(),
            effective,
            stop: None,
        })
    }

    #[must_use]
    pub fn scans_waiting(&self) -> usize {
        self.admission.scans_waiting()
    }

    #[must_use]
    pub fn scans_running(&self) -> usize {
        self.admission.scans_running()
    }

    pub fn make_the_private_spill_directory(
        &self,
    ) -> Result<PrivateSpillDirectory, SpillSetupError> {
        self.spill
            .make_the_private_directory()
            .map(PrivateSpillDirectory::from_the_gate)
            .map_err(SpillSetupError::from_the_gate)
    }

    fn image_for_a_scan(&self) -> Arc<HeldImage> {
        self.image.for_a_scan(self.check_interval)
    }
}

impl PerScanSettings<'_> {
    #[must_use]
    pub fn stopped_by(mut self, stop: &ScanStop) -> Self {
        stop.wakes(&self.scanner.admission);
        self.stop = Some(stop.clone());
        self
    }

    pub fn scan_paths(
        &self,
        paths: Vec<PathBuf>,
        mut finished: impl FnMut(&FileResult, &Provenance) -> Continue,
        mut finished_after_the_stop: impl FnMut(&FileResult, &Provenance),
    ) -> Result<(), PathsScanError> {
        let process = self.scanner.settings.command_settings();
        let paths_walk = PathsWalk {
            deepest_level: process.deepest_level,
            scans_at_once: process.scans_at_once(),
            admission: &self.scanner.admission,
            stop: self.stop.as_ref(),
        };
        let settings = self.scan_settings();
        scan_paths(
            paths,
            &settings,
            &paths_walk,
            |file, path| {
                let image = self.scanner.image_for_a_scan();
                self.scanned_on(&image, file, path, &settings)
            },
            |result| {
                let current = self.scanner.image.current();
                let provenance =
                    self.provenance_of(current.digest(), current.mapped_from_a_shared_folder());
                (result, provenance)
            },
            |(result, provenance)| finished(&result, &provenance),
            |(result, provenance)| finished_after_the_stop(&result, &provenance),
        )
    }

    #[must_use]
    pub fn scan_opened_file(&self, descriptor: OwnedFd, name: PathBuf) -> (FileResult, Provenance) {
        let allowance = self.scan_settings().read_allowance();
        let file = ScannedFile::from_opened_regular_file(descriptor, &name, allowance);
        if file.is_err() {
            let image = self.scanner.image_for_a_scan();
            return self.scanned_on(&image, file, name, &self.scan_settings());
        }
        self.scanned_once_admitted(name, |_| file)
    }

    #[must_use]
    pub fn scan_stream(&self, stream: &mut dyn Read, name: PathBuf) -> (FileResult, Provenance) {
        self.scanned_once_admitted(name, |settings| {
            let passes_the_file_size_at = settings
                .limits
                .largest_file
                .map(|largest| largest.saturating_add(1));
            let allowance = settings.read_allowance();
            match &self.stop {
                Some(stop) => ScannedFile::from_stream(
                    &mut stop.checked_between_reads(stream),
                    allowance,
                    passes_the_file_size_at,
                ),
                None => ScannedFile::from_stream(stream, allowance, passes_the_file_size_at),
            }
        })
    }

    fn scanned_once_admitted(
        &self,
        name: PathBuf,
        file: impl FnOnce(&ScanSettings<'_>) -> Result<ScannedFile, InputError>,
    ) -> (FileResult, Provenance) {
        let _admitted = match self
            .scanner
            .admission
            .admit_unless_stopped(self.stop.as_ref())
        {
            Ok(admitted) => admitted,
            Err(reason) => {
                let current = self.scanner.image.current();
                return (
                    stopped_before_its_scan(name, reason),
                    self.provenance_of(current.digest(), current.mapped_from_a_shared_folder()),
                );
            }
        };
        let taken_before_the_file_is_held = (!self.scanner.image.in_a_declared_shared_folder())
            .then(|| self.scanner.image_for_a_scan());
        let settings = self.scan_settings();
        let file = file(&settings);
        let image =
            taken_before_the_file_is_held.unwrap_or_else(|| self.scanner.image_for_a_scan());
        self.scanned_on(&image, file, name, &settings)
    }

    fn scanned_on(
        &self,
        image: &HeldImage,
        file: Result<ScannedFile, InputError>,
        name: PathBuf,
        settings: &ScanSettings<'_>,
    ) -> (FileResult, Provenance) {
        let result =
            image.with_image(|opened| scan_one(opened, file, name, settings, self.stop.as_ref()));
        (
            result,
            self.provenance_of(image.digest(), image.mapped_from_a_shared_folder()),
        )
    }

    fn provenance_of(&self, image: &str, image_from_a_shared_folder: bool) -> Provenance {
        Provenance {
            image: image.to_owned(),
            image_from_a_shared_folder,
            settings: self.settings_digest.clone(),
            confinement: ConfinementInForce::of_this_process(),
            newer_image_refused: self.scanner.image.refusal(),
        }
    }

    fn scan_settings(&self) -> ScanSettings<'_> {
        ScanSettings {
            spill: SpillOfTheProcess(&self.scanner.spill),
            ..self.effective.scan_settings()
        }
    }
}
