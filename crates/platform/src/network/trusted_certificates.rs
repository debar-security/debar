use std::fmt;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use rustls::{ClientConfig, RootCertStore};
use rustls_pki_types::CertificateDer;
use rustls_pki_types::pem::PemObject as _;

use crate::filesystem::{BoundedReadError, read_file_of_at_most};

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
    let bundle = match source {
        TrustSource::Bundle(bundle) => bundle.clone(),
        TrustSource::ThisSystem => system_bundle()?,
    };
    let pem = read_file_of_at_most(&bundle, LARGEST_BUNDLE).map_err(TrustRefused::Unreadable)?;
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
    let configuration = ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(TrustRefused::Tls)?
        .with_root_certificates(roots)
        .with_no_client_auth();
    Ok(Arc::new(configuration))
}

fn system_bundle() -> Result<PathBuf, TrustRefused> {
    if let Some(named) = std::env::var_os(BUNDLE_VARIABLE).filter(|named| !named.is_empty()) {
        return Ok(PathBuf::from(named));
    }
    let tried: Vec<PathBuf> = SYSTEM_BUNDLES.iter().map(PathBuf::from).collect();
    tried
        .iter()
        .find(|bundle| is_a_file(bundle))
        .cloned()
        .ok_or(TrustRefused::NoBundle { tried })
}

fn is_a_file(path: &Path) -> bool {
    std::fs::metadata(path).is_ok_and(|metadata| metadata.is_file())
}
