use std::borrow::Cow;
use std::io::Read;
use std::os::fd::OwnedFd;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use debar_platform::input::{InputError, ScannedFile};
use debar_platform::process::FreedMemory;
use debar_platform::threads::ThreadCount;
use debar_scan::{ProcessSpill, ScanSettings, SpillOfTheProcess};

use crate::admission::{Admission, AdmittedPeak};
use crate::auto_from_the_environment::{ThisProcess, WhenUnreadable};
use crate::confinement::{ConfinementInForce, PrivateSpillDirectory, SpillSetupError};
use crate::effective_settings::{EffectiveSettings, PeakMemory, PerScanRefusal, SettingsError};
use crate::file_results::{
    FileResult, PathsScanError, PathsScanned, PathsWalk, Provenance, scan_one, scan_paths,
    stopped_before_its_scan,
};
use crate::held_image::HeldImage;
use crate::image_handle::{Image, ImageError};
use crate::scan_stop::ScanStop;
use crate::standard_input::StandardInput;
use crate::walking::Continue;

const STANDARD_INPUT_NAME: &str = "stdin";

pub struct Scanner {
    image: Image,
    check_interval: Option<Duration>,
    settings: EffectiveSettings,
    spill: Arc<ProcessSpill>,
    admission: Arc<Admission>,
    memory_budget: Option<u64>,
}

pub struct PerScanSettings<'scanner> {
    scanner: &'scanner Scanner,
    effective: Cow<'scanner, EffectiveSettings>,
    settings_digest: String,
    peak: AdmittedPeak,
    stop: Option<ScanStop>,
}

impl Scanner {
    pub fn new(image: &Image, settings: EffectiveSettings) -> Result<Self, ScannerRefusal> {
        Self::giving_freed_memory_back(image, settings, None)
    }

    pub(crate) fn giving_freed_memory_back(
        image: &Image,
        mut settings: EffectiveSettings,
        freed_memory: Option<FreedMemory>,
    ) -> Result<Self, ScannerRefusal> {
        settings
            .resolve_auto_in(&ThisProcess, WhenUnreadable::Refused)
            .map_err(|unresolved| {
                ScannerRefusal::Settings(SettingsError::AutoUnresolved(unresolved))
            })?;
        image
            .refuse_a_scanner_letting_one_scan_hold_less_matching_state(
                settings.scan_settings().limits.largest_matching_state,
            )
            .map_err(ScannerRefusal::Image)?;
        settings
            .refuse_a_memory_budget_below_one_scans_peak()
            .map_err(ScannerRefusal::Settings)?;
        let process = settings.command_settings();
        let scans_at_once = process.scans_at_once();
        let spill = ProcessSpill::in_directory(&process.spill_directory, scans_at_once);
        let admitted_at_once = settings
            .most_scans_the_shared_spill_directory_holds()
            .and_then(|held| ThreadCount::new(held.min(scans_at_once.get())))
            .unwrap_or(scans_at_once);
        let admission =
            Admission::for_scans_at_once(admitted_at_once, process.memory_budget, freed_memory);
        Ok(Self {
            image: image.clone(),
            check_interval: process.image_check_interval,
            settings,
            spill,
            admission,
            memory_budget: process.memory_budget,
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
        let peak = effective.one_scans_peak_memory();
        let bytes = match peak {
            PeakMemory::Bounded(bytes) => bytes,
            PeakMemory::Unbounded => u64::MAX,
        };
        let peak = AdmittedPeak::within(bytes, self.memory_budget).ok_or(
            PerScanRefusal::PeakPastTheMemoryBudget {
                peak,
                budget: self.memory_budget.unwrap_or(u64::MAX),
            },
        )?;
        Ok(PerScanSettings {
            scanner: self,
            settings_digest: effective.digest_of_what_changes_results(),
            effective,
            peak,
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
    ) -> Result<PathsScanned, PathsScanError> {
        let process = self.scanner.settings.command_settings();
        let paths_walk = PathsWalk {
            walk_rules: process.walk_rules.clone(),
            scan_threads: self.scanner.admission.most_admitted_at_once(self.peak),
            admission: &self.scanner.admission,
            peak: self.peak,
            stop: self.stop.as_ref(),
            scans_own_directory: self.scanner.spill.private_directory_for_the_walk(),
        };
        let settings = self.scan_settings();
        scan_paths(
            paths,
            &settings,
            paths_walk,
            |file, path| {
                let image = self.scanner.image_for_a_scan();
                self.scanned_on(&image, file, path, &settings)
            },
            |result| {
                let current = self.scanner.image.current();
                let provenance = self.provenance_of(&current);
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
        self.scanned_once_admitted(name, |_| (file, self.scanner.image_for_a_scan()))
    }

    #[must_use]
    pub fn scan_stream(&self, stream: &mut dyn Read, name: PathBuf) -> (FileResult, Provenance) {
        self.scanned_once_admitted(name, |settings| {
            let file = self.stream_held(stream, settings);
            (file, self.scanner.image_for_a_scan())
        })
    }

    fn stream_held(
        &self,
        stream: &mut dyn Read,
        settings: &ScanSettings<'_>,
    ) -> Result<ScannedFile, InputError> {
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
    }

    #[must_use]
    pub fn scan_stream_of_announced_length(
        &self,
        stream: &mut dyn Read,
        announced_length: u64,
        name: PathBuf,
    ) -> (FileResult, Provenance) {
        self.scanned_once_admitted(name, |settings| {
            let passes_the_file_size_at = settings
                .limits
                .largest_file
                .map(|largest| largest.saturating_add(1));
            let allowance = settings.read_allowance();
            let file = match &self.stop {
                Some(stop) => ScannedFile::from_announced_stream(
                    &mut stop.checked_between_reads(stream),
                    announced_length,
                    allowance,
                    passes_the_file_size_at,
                ),
                None => ScannedFile::from_announced_stream(
                    stream,
                    announced_length,
                    allowance,
                    passes_the_file_size_at,
                ),
            };
            (file, self.scanner.image_for_a_scan())
        })
    }

    #[must_use]
    pub fn scan_standard_input(
        &self,
        standard_input: StandardInput,
        announced_length: Option<u64>,
    ) -> (FileResult, Provenance) {
        let name = PathBuf::from(STANDARD_INPUT_NAME);
        let mut stream = match standard_input.0 {
            Ok(stream) => stream,
            Err(reason) => {
                return self.scanned_once_admitted(name.clone(), |_| {
                    (
                        Err(InputError::Unopenable { path: name, reason }),
                        self.scanner.image_for_a_scan(),
                    )
                });
            }
        };
        match announced_length {
            Some(length) => self.scan_stream_of_announced_length(&mut stream, length, name),
            None => self.scan_stream(&mut stream, name),
        }
    }

    fn scanned_once_admitted(
        &self,
        name: PathBuf,
        file_and_image: impl FnOnce(
            &ScanSettings<'_>,
        ) -> (Result<ScannedFile, InputError>, Arc<HeldImage>),
    ) -> (FileResult, Provenance) {
        let _admitted = match self
            .scanner
            .admission
            .admit_unless_stopped(self.stop.as_ref(), self.peak)
        {
            Ok(admitted) => admitted,
            Err(reason) => {
                let current = self.scanner.image.current();
                return (
                    stopped_before_its_scan(name, reason),
                    self.provenance_of(&current),
                );
            }
        };
        let settings = self.scan_settings();
        let (file, image) = file_and_image(&settings);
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
        (result, self.provenance_of(image))
    }

    fn provenance_of(&self, image: &HeldImage) -> Provenance {
        Provenance {
            image: image.digest().to_owned(),
            image_from_a_shared_folder: image.mapped_from_a_shared_folder(),
            signatures_left_out: image.signatures_left_out().cloned(),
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

#[derive(Debug)]
#[non_exhaustive]
pub enum ScannerRefusal {
    Image(ImageError),
    Settings(SettingsError),
}

impl std::fmt::Display for ScannerRefusal {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Image(error) => write!(formatter, "{error}"),
            Self::Settings(error) => write!(formatter, "{error}"),
        }
    }
}

impl std::error::Error for ScannerRefusal {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Image(error) => Some(error),
            Self::Settings(error) => Some(error),
        }
    }
}

#[must_use]
pub fn scan_stream_holding_its_image_while_the_stream_is_read(
    per_scan: &PerScanSettings<'_>,
    stream: &mut dyn Read,
    name: PathBuf,
) -> (FileResult, Provenance) {
    per_scan.scanned_once_admitted(name, |settings| {
        let image = per_scan.scanner.image_for_a_scan();
        (per_scan.stream_held(stream, settings), image)
    })
}
