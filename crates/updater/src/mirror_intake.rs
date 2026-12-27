use std::fmt;
use std::io;
use std::path::Path;
use std::time::Duration;

use debar_clamav_update_rules::{
    HeaderError, LONGEST_DETACHED_SIGNATURE_FILE, VERSION_ANSWER_LENGTH, VerificationError,
    detached_signature_name, mirrored_databases, version_answer, whole_database_file,
};
use debar_platform::clock::time_since_the_epoch;
use debar_platform::filesystem::{PrivateFileRefused, read_private_file};
use debar_platform::network::{
    DownloadBudget, NetworkBounds, NetworkError, Proxy, ProxyCredentials, TrustSource, Wanted,
    WebAddress, WebAddressRefused, WebAnswer, WebClient,
};

use crate::UpdateSettings;
use crate::database_set::may_be_absent;
use crate::generations::HeldDatabase;
use crate::retry_later::{MirrorWait, RetryLaterTimes};
use crate::staging::Staging;
use crate::update_error::{REFUSAL_REMEDY, UpdateError};

const LARGEST_CREDENTIALS_FILE: u64 = 4096;
pub(crate) const PROXY_CREDENTIALS_FILE: &str = "proxy-credentials";

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MirrorSettings {
    pub mirrors: Vec<WebAddress>,
    pub proxy: Option<WebAddress>,
    pub attempts: u64,
    pub connect_timeout: Duration,
    pub receive_timeout: Duration,
    pub user_agent: String,
}

const HTTP_UNAUTHORIZED: u16 = 401;
const HTTP_FORBIDDEN: u16 = 403;

#[derive(Debug)]
pub enum MirrorFailure {
    Network {
        address: String,
        error: NetworkError,
    },
    Refused {
        address: String,
        status: u16,
    },
    VersionAnswerNotUnderstood {
        address: String,
        reason: HeaderError,
    },
    NotFoundAfterItsVersion {
        address: String,
    },
    HeldDatabaseNotFound {
        address: String,
    },
    OlderThanHeld {
        address: String,
        offered: u32,
        held: u32,
    },
    HeaderNotUnderstood {
        address: String,
        error: VerificationError,
    },
    NotAccepted {
        mirror: String,
        error: Box<UpdateError>,
    },
    NoListedDatabase {
        mirror: String,
    },
    FileNotAddressable {
        mirror: String,
        file: String,
        reason: WebAddressRefused,
    },
}

impl fmt::Display for MirrorFailure {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Network { address, error } => write!(formatter, "{address}: {error}"),
            Self::Refused { address, status } if status_refuses_this_client(*status) => write!(
                formatter,
                "{address} refuses Debar (status {status}); {REFUSAL_REMEDY}"
            ),
            Self::Refused { address, status } => {
                write!(formatter, "{address} answered with status {status}")
            }
            Self::VersionAnswerNotUnderstood { address, reason } => write!(
                formatter,
                "{address} answered its version with something other than a database header: {reason}"
            ),
            Self::NoListedDatabase { mirror } => write!(
                formatter,
                "{mirror} serves none of the databases the format lists"
            ),
            Self::FileNotAddressable {
                mirror,
                file,
                reason,
            } => write!(
                formatter,
                "{mirror} cannot name the file {file:?}: the address {reason}"
            ),
            Self::HeldDatabaseNotFound { address } => write!(
                formatter,
                "{address} was not found, though the current generation holds that database and update.optional-databases does not name it"
            ),
            Self::OlderThanHeld {
                address,
                offered,
                held,
            } => write!(
                formatter,
                "{address} offers version {offered}, below the version the current generation holds, {held}"
            ),
            Self::HeaderNotUnderstood { address, error } => {
                write!(
                    formatter,
                    "{address} has a header that is not understood: {error}"
                )
            }
            Self::NotAccepted { mirror, error } => {
                write!(formatter, "what {mirror} served was refused: {error}")
            }
            Self::NotFoundAfterItsVersion { address } => write!(
                formatter,
                "{address} was not found after the mirror stated its version"
            ),
        }
    }
}

fn status_refuses_this_client(status: u16) -> bool {
    status == HTTP_UNAUTHORIZED || status == HTTP_FORBIDDEN
}

pub(crate) struct PreparedMirrors<'a> {
    settings: &'a MirrorSettings,
    client: WebClient,
}

pub(crate) enum MirrorIntake<T> {
    Accepted {
        accepted: T,
        passed_over: Vec<MirrorFailure>,
    },
    Waiting(Vec<MirrorWait>),
}

enum MirrorEnd {
    Taken,
    RetryLater(Option<Duration>),
    Failed(MirrorFailure),
    Unusable(MirrorFailure),
}

impl<'a> PreparedMirrors<'a> {
    pub(crate) fn prepare(
        settings: &'a MirrorSettings,
        update_directory: &Path,
    ) -> Result<Self, UpdateError> {
        if settings.mirrors.is_empty() {
            return Err(UpdateError::NoMirrors);
        }
        let proxy = match &settings.proxy {
            None => None,
            Some(address) => {
                let credentials = proxy_credentials(update_directory)?;
                Some(Proxy::new(address.clone(), credentials).map_err(UpdateError::ProxyRefused)?)
            }
        };
        let bounds = NetworkBounds {
            connect_timeout: settings.connect_timeout,
            receive_timeout: settings.receive_timeout,
        };
        Ok(Self {
            settings,
            client: WebClient::new(TrustSource::ThisSystem, proxy, bounds, &settings.user_agent),
        })
    }

    pub(crate) fn take_into<T>(
        &self,
        staging: &Staging,
        update: &UpdateSettings,
        current: &[HeldDatabase],
        accept: impl Fn(&Staging) -> Result<T, UpdateError>,
    ) -> Result<MirrorIntake<T>, UpdateError> {
        let mut retry_later = RetryLaterTimes::read(&update.directory)?;
        let now = time_since_the_epoch().map_err(UpdateError::Clock)?;
        let mut waiting = Vec::new();
        let mut failures = Vec::new();
        for mirror in &self.settings.mirrors {
            let name = mirror.to_string();
            if let Some(wait) = retry_later.waiting_for(&name, now) {
                waiting.push(wait);
                continue;
            }
            let mut attempts_left = self.settings.attempts.max(1);
            loop {
                staging.start_receiving_again()?;
                match self.take_from(mirror, staging, update, current)? {
                    MirrorEnd::Taken => match accept(staging) {
                        Ok(accepted) => {
                            retry_later.forget(&name);
                            retry_later.save()?;
                            return Ok(MirrorIntake::Accepted {
                                accepted,
                                passed_over: failures,
                            });
                        }
                        Err(error) if error.refuses_what_a_source_offered() => {
                            failures.push(MirrorFailure::NotAccepted {
                                mirror: name.clone(),
                                error: Box::new(error),
                            });
                            break;
                        }
                        Err(error) => return Err(error),
                    },
                    MirrorEnd::Unusable(failure) => {
                        failures.push(failure);
                        break;
                    }
                    MirrorEnd::RetryLater(after) => {
                        waiting.push(retry_later.wait(&name, after, now));
                        retry_later.save()?;
                        break;
                    }
                    MirrorEnd::Failed(failure) => {
                        attempts_left = attempts_left.saturating_sub(1);
                        if attempts_left == 0 {
                            failures.push(failure);
                            break;
                        }
                    }
                }
            }
        }
        if failures.is_empty() {
            Ok(MirrorIntake::Waiting(waiting))
        } else {
            Err(UpdateError::Mirrors { failures, waiting })
        }
    }

    fn take_from(
        &self,
        mirror: &WebAddress,
        staging: &Staging,
        update: &UpdateSettings,
        current: &[HeldDatabase],
    ) -> Result<MirrorEnd, UpdateError> {
        let mut answered = false;
        let mut budget = DownloadBudget::new(update.download_size, update.download_time);
        for database in mirrored_databases() {
            let file = whole_database_file(database);
            let address = match file_on(mirror, &file) {
                Ok(address) => address,
                Err(failure) => return Ok(MirrorEnd::Unusable(failure)),
            };
            let held = current.iter().find(|held| held.record.name == database);
            let answer = match self.get(
                &address,
                Wanted::FirstBytes(VERSION_ANSWER_LENGTH),
                &mut budget,
            ) {
                Fetched::Found(answer) => answer,
                Fetched::NotFound
                    if held.is_none_or(|held| held.refused_signature.is_some())
                        || may_be_absent(database, update) =>
                {
                    continue;
                }
                Fetched::NotFound => {
                    return Ok(MirrorEnd::Unusable(MirrorFailure::HeldDatabaseNotFound {
                        address: address.to_string(),
                    }));
                }
                Fetched::Ended(end) => return Ok(end),
            };
            answered = true;
            let offered = match version_answer(&answer) {
                Ok(offered) => offered,
                Err(reason) => {
                    return Ok(MirrorEnd::Failed(
                        MirrorFailure::VersionAnswerNotUnderstood {
                            address: address.to_string(),
                            reason,
                        },
                    ));
                }
            };
            match held {
                Some(held)
                    if offered == held.record.version && held.refused_signature.is_none() =>
                {
                    continue;
                }
                Some(held) if offered < held.record.version => {
                    return Ok(MirrorEnd::Unusable(MirrorFailure::OlderThanHeld {
                        address: address.to_string(),
                        offered,
                        held: held.record.version,
                    }));
                }
                Some(_) | None => {}
            }
            let contents = match self.get(&address, Wanted::Whole, &mut budget) {
                Fetched::Found(contents) => contents,
                Fetched::NotFound => {
                    return Ok(MirrorEnd::Failed(MirrorFailure::NotFoundAfterItsVersion {
                        address: address.to_string(),
                    }));
                }
                Fetched::Ended(end) => return Ok(end),
            };
            let signature = match detached_signature_name(&file, &contents) {
                Ok(signature) => signature,
                Err(error) => {
                    return Ok(MirrorEnd::Unusable(MirrorFailure::HeaderNotUnderstood {
                        address: address.to_string(),
                        error,
                    }));
                }
            };
            staging.keep_received(&file, &contents, update)?;
            let signature_address = match file_on(mirror, &signature) {
                Ok(address) => address,
                Err(failure) => return Ok(MirrorEnd::Unusable(failure)),
            };
            match self.get(
                &signature_address,
                Wanted::WholeOfAtMost(LONGEST_DETACHED_SIGNATURE_FILE),
                &mut budget,
            ) {
                Fetched::Found(detached) => staging.keep_received(&signature, &detached, update)?,
                Fetched::NotFound => {}
                Fetched::Ended(end) => return Ok(end),
            }
        }
        if !answered {
            return Ok(MirrorEnd::Failed(MirrorFailure::NoListedDatabase {
                mirror: mirror.to_string(),
            }));
        }
        Ok(MirrorEnd::Taken)
    }

    fn get(&self, address: &WebAddress, wanted: Wanted, budget: &mut DownloadBudget) -> Fetched {
        match self.client.get(address, wanted, budget) {
            Ok(WebAnswer::Found(bytes)) => Fetched::Found(bytes),
            Ok(WebAnswer::NotFound) => Fetched::NotFound,
            Ok(WebAnswer::RetryLater(after)) => Fetched::Ended(MirrorEnd::RetryLater(after)),
            Ok(WebAnswer::Refused { status }) => {
                Fetched::Ended(MirrorEnd::Failed(MirrorFailure::Refused {
                    address: address.to_string(),
                    status,
                }))
            }
            Err(error) => {
                let another_attempt_may_succeed =
                    !matches!(error, NetworkError::LongerThanTheFileMayBe { .. });
                let failure = MirrorFailure::Network {
                    address: address.to_string(),
                    error,
                };
                Fetched::Ended(if another_attempt_may_succeed {
                    MirrorEnd::Failed(failure)
                } else {
                    MirrorEnd::Unusable(failure)
                })
            }
        }
    }
}

enum Fetched {
    Found(Vec<u8>),
    NotFound,
    Ended(MirrorEnd),
}

fn proxy_credentials(update_directory: &Path) -> Result<Option<ProxyCredentials>, UpdateError> {
    let file = update_directory.join(PROXY_CREDENTIALS_FILE);
    let line = match read_private_file(&file, LARGEST_CREDENTIALS_FILE) {
        Ok(line) => line,
        Err(PrivateFileRefused::Unreadable(error))
            if error.reason.kind() == io::ErrorKind::NotFound =>
        {
            return Ok(None);
        }
        Err(refusal) => return Err(UpdateError::ProxyCredentialsFile(refusal)),
    };
    ProxyCredentials::from_line(&line)
        .map(Some)
        .map_err(UpdateError::ProxyRefused)
}

fn file_on(mirror: &WebAddress, file: &str) -> Result<WebAddress, MirrorFailure> {
    mirror
        .with_file(file)
        .map_err(|reason| MirrorFailure::FileNotAddressable {
            mirror: mirror.to_string(),
            file: file.to_owned(),
            reason,
        })
}
