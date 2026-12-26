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
use crate::database_set::{HeldSignatureRefused, may_be_absent};
use crate::generations::HeldDatabase;
use crate::retry_later::{MirrorWait, RetryLaterTimes};
use crate::staging::Staging;
use crate::update_error::{REFUSAL_REMEDY, UpdateError, write_what_replaces_a_held_database};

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
    RefusedHeldDatabaseNotFound {
        address: String,
        refused: HeldSignatureRefused,
        named_optional: bool,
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
            Self::RefusedHeldDatabaseNotFound {
                address,
                refused,
                named_optional,
            } => {
                write!(
                    formatter,
                    "{address} was not found, though that database must be taken again, since {}, its signature file in the current generation, is now refused",
                    refused.file.display()
                )?;
                write_what_replaces_a_held_database(formatter, &refused.database, !named_optional)
            }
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

#[derive(Clone, Copy, PartialEq, Eq)]
enum RefusedHeldDatabases {
    MustBeServed,
    MayBeAbsentWhereOptional,
}

#[derive(Clone, Copy)]
struct Taking<'a> {
    staging: &'a Staging,
    update: &'a UpdateSettings,
    current: &'a [HeldDatabase],
}

struct Asked<'a> {
    retry_later: RetryLaterTimes,
    now: Duration,
    waiting: Vec<MirrorWait>,
    failures: Vec<MirrorFailure>,
    lacking_a_refused_held_database: Vec<(&'a WebAddress, MirrorFailure)>,
}

impl Asked<'_> {
    fn every_failure(self) -> Vec<MirrorFailure> {
        let lacking = self.lacking_a_refused_held_database.into_iter();
        self.failures
            .into_iter()
            .chain(lacking.map(|(_, failure)| failure))
            .collect()
    }
}

enum MirrorEnd {
    Taken,
    LacksARefusedHeldDatabase(MirrorFailure),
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
        let mut asked = Asked {
            retry_later: RetryLaterTimes::read(&update.directory)?,
            now: time_since_the_epoch().map_err(UpdateError::Clock)?,
            waiting: Vec::new(),
            failures: Vec::new(),
            lacking_a_refused_held_database: Vec::new(),
        };
        let taking = Taking {
            staging,
            update,
            current,
        };
        for mirror in &self.settings.mirrors {
            let rule = RefusedHeldDatabases::MustBeServed;
            if let Some(accepted) = self.ask(mirror, taking, rule, &mut asked, &accept)? {
                return Ok(MirrorIntake::Accepted {
                    accepted,
                    passed_over: asked.every_failure(),
                });
            }
        }
        let lacking: Vec<&WebAddress> = asked
            .lacking_a_refused_held_database
            .iter()
            .map(|(mirror, _)| *mirror)
            .collect();
        for mirror in lacking {
            let rule = RefusedHeldDatabases::MayBeAbsentWhereOptional;
            if let Some(accepted) = self.ask(mirror, taking, rule, &mut asked, &accept)? {
                asked
                    .lacking_a_refused_held_database
                    .retain(|(lacking, _)| *lacking != mirror);
                return Ok(MirrorIntake::Accepted {
                    accepted,
                    passed_over: asked.every_failure(),
                });
            }
        }
        let waiting = std::mem::take(&mut asked.waiting);
        let failures = asked.every_failure();
        if failures.is_empty() {
            Ok(MirrorIntake::Waiting(waiting))
        } else {
            Err(UpdateError::Mirrors { failures, waiting })
        }
    }

    fn ask<'m, T>(
        &self,
        mirror: &'m WebAddress,
        taking: Taking<'_>,
        rule: RefusedHeldDatabases,
        asked: &mut Asked<'m>,
        accept: &impl Fn(&Staging) -> Result<T, UpdateError>,
    ) -> Result<Option<T>, UpdateError> {
        let name = mirror.to_string();
        if let Some(wait) = asked.retry_later.waiting_for(&name, asked.now) {
            asked.waiting.push(wait);
            return Ok(None);
        }
        let mut attempts_left = self.settings.attempts.max(1);
        loop {
            taking.staging.start_receiving_again()?;
            match self.take_from(mirror, taking, rule)? {
                MirrorEnd::Taken => match accept(taking.staging) {
                    Ok(accepted) => {
                        asked.retry_later.forget(&name);
                        asked.retry_later.save()?;
                        return Ok(Some(accepted));
                    }
                    Err(error) if error.refuses_what_a_source_offered() => {
                        asked.failures.push(MirrorFailure::NotAccepted {
                            mirror: name,
                            error: Box::new(error),
                        });
                        return Ok(None);
                    }
                    Err(error) => return Err(error),
                },
                MirrorEnd::LacksARefusedHeldDatabase(failure) => {
                    asked
                        .lacking_a_refused_held_database
                        .push((mirror, failure));
                    return Ok(None);
                }
                MirrorEnd::Unusable(failure) => {
                    asked.failures.push(failure);
                    return Ok(None);
                }
                MirrorEnd::RetryLater(after) => {
                    asked
                        .waiting
                        .push(asked.retry_later.wait(&name, after, asked.now));
                    asked.retry_later.save()?;
                    return Ok(None);
                }
                MirrorEnd::Failed(failure) => {
                    attempts_left = attempts_left.saturating_sub(1);
                    if attempts_left == 0 {
                        asked.failures.push(failure);
                        return Ok(None);
                    }
                }
            }
        }
    }

    fn take_from(
        &self,
        mirror: &WebAddress,
        taking: Taking<'_>,
        rule: RefusedHeldDatabases,
    ) -> Result<MirrorEnd, UpdateError> {
        let Taking {
            staging,
            update,
            current,
        } = taking;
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
                Fetched::NotFound => {
                    let named_optional = may_be_absent(database, update);
                    match what_is_not_found_ends(&address, held, named_optional, rule) {
                        None => continue,
                        Some(end) => return Ok(end),
                    }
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

fn what_is_not_found_ends(
    address: &WebAddress,
    held: Option<&HeldDatabase>,
    named_optional: bool,
    rule: RefusedHeldDatabases,
) -> Option<MirrorEnd> {
    let held = held?;
    let address = address.to_string();
    let Some(file) = &held.refused_signature else {
        return (!named_optional).then_some(MirrorEnd::Unusable(
            MirrorFailure::HeldDatabaseNotFound { address },
        ));
    };
    if named_optional && rule == RefusedHeldDatabases::MayBeAbsentWhereOptional {
        return None;
    }
    let failure = MirrorFailure::RefusedHeldDatabaseNotFound {
        address,
        refused: HeldSignatureRefused {
            database: held.record.name.clone(),
            file: file.clone(),
        },
        named_optional,
    };
    Some(if named_optional {
        MirrorEnd::LacksARefusedHeldDatabase(failure)
    } else {
        MirrorEnd::Unusable(failure)
    })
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
