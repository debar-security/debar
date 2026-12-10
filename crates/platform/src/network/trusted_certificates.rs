use std::fmt;
use std::io::ErrorKind;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use rustls::time_provider::TimeProvider;
use rustls::{ClientConfig, RootCertStore};
use rustls_pki_types::pem::PemObject as _;
use rustls_pki_types::{CertificateDer, UnixTime};

use crate::clock::time_since_the_epoch;
use crate::command_line::environment_variable;
use crate::filesystem::{BoundedReadError, read_regular_file_of_at_most};

const LARGEST_BUNDLE: u64 = 16 * 1024 * 1024;
const BUNDLE_VARIABLE: &str = "SSL_CERT_FILE";
const SYSTEM_BUNDLES: [&str; 5] = [
    "/etc/ssl/certs/ca-certificates.crt",
    "/etc/pki/tls/certs/ca-bundle.crt",
    "/etc/pki/ca-trust/extracted/pem/tls-ca-bundle.pem",
    "/etc/ssl/ca-bundle.pem",
    "/etc/ssl/cert.pem",
];

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TrustSource {
    ThisSystem,
    Bundle(PathBuf),
}

#[derive(Debug)]
pub enum TrustRefused {
    NoBundle { tried: Vec<PathBuf> },
    Unreadable(BoundedReadError),
    NoCertificate { bundle: PathBuf },
    NotUnderstood { bundle: PathBuf },
    Tls(rustls::Error),
}

impl fmt::Display for TrustRefused {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NoBundle { tried } => {
                write!(
                    formatter,
                    "no certificate authority bundle to verify HTTPS with; set {BUNDLE_VARIABLE} or install one at any of"
                )?;
                for path in tried {
                    write!(formatter, " {}", path.display())?;
                }
                Ok(())
            }
            Self::Unreadable(error) => write!(
                formatter,
                "cannot read the certificate authority bundle: {error}"
            ),
            Self::NoCertificate { bundle } => write!(
                formatter,
                "the certificate authority bundle {} holds no certificate a TLS connection can trust",
                bundle.display()
            ),
            Self::NotUnderstood { bundle } => write!(
                formatter,
                "the certificate authority bundle {} is not PEM",
                bundle.display()
            ),
            Self::Tls(error) => write!(formatter, "cannot set TLS up: {error}"),
        }
    }
}

impl std::error::Error for TrustRefused {}

pub(crate) fn client_configuration(
    source: &TrustSource,
) -> Result<Arc<ClientConfig>, TrustRefused> {
    let (bundle, pem) = match source {
        TrustSource::Bundle(bundle) => (bundle.clone(), read_bundle(bundle)?),
        TrustSource::ThisSystem => system_bundle()?,
    };
    let certificates = CertificateDer::pem_slice_iter(&pem)
        .collect::<Result<Vec<_>, _>>()
        .map_err(|_| TrustRefused::NotUnderstood {
            bundle: bundle.clone(),
        })?;
    let mut roots = RootCertStore::empty();
    roots.add_parsable_certificates(certificates);
    if roots.is_empty() {
        return Err(TrustRefused::NoCertificate { bundle });
    }
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let configuration = ClientConfig::builder_with_details(provider, Arc::new(PlatformClock))
        .with_safe_default_protocol_versions()
        .map_err(TrustRefused::Tls)?
        .with_root_certificates(roots)
        .with_no_client_auth();
    Ok(Arc::new(configuration))
}

#[derive(Debug)]
struct PlatformClock;

impl TimeProvider for PlatformClock {
    fn current_time(&self) -> Option<UnixTime> {
        time_since_the_epoch().ok().map(UnixTime::since_unix_epoch)
    }
}

fn read_bundle(bundle: &Path) -> Result<Vec<u8>, TrustRefused> {
    read_regular_file_of_at_most(bundle, LARGEST_BUNDLE).map_err(TrustRefused::Unreadable)
}

fn system_bundle() -> Result<(PathBuf, Vec<u8>), TrustRefused> {
    if let Some(named) = environment_variable(BUNDLE_VARIABLE).filter(|named| !named.is_empty()) {
        let bundle = PathBuf::from(named);
        let pem = read_bundle(&bundle)?;
        return Ok((bundle, pem));
    }
    let tried: Vec<PathBuf> = SYSTEM_BUNDLES.iter().map(PathBuf::from).collect();
    for bundle in &tried {
        match read_regular_file_of_at_most(bundle, LARGEST_BUNDLE) {
            Ok(pem) => return Ok((bundle.clone(), pem)),
            Err(BoundedReadError::Unreadable(error))
                if error.reason.kind() == ErrorKind::NotFound => {}
            Err(error) => return Err(TrustRefused::Unreadable(error)),
        }
    }
    Err(TrustRefused::NoBundle { tried })
}
