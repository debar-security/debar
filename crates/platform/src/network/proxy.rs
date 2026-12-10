use std::fmt;

use base64ct::{Base64, Encoding as _};
use zeroize::Zeroizing;

use super::web_address::{Scheme, WebAddress};

#[derive(Debug, Clone)]
pub struct Proxy {
    address: WebAddress,
    credentials: Option<ProxyCredentials>,
}

#[derive(Clone)]
pub struct ProxyCredentials {
    basic: Zeroizing<String>,
}

impl fmt::Debug for ProxyCredentials {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "ProxyCredentials(..)")
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ProxyRefused {
    CredentialsInClear { proxy: String },
    NotJustAServer { proxy: String },
    CredentialsNotUserAndPassword,
}

impl fmt::Display for ProxyRefused {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::CredentialsInClear { proxy } => write!(
                formatter,
                "the proxy {proxy} is reached over plain HTTP and is not on loopback, so its password would cross the network in clear; reach it over https:// or on this machine"
            ),
            Self::NotJustAServer { proxy } => write!(
                formatter,
                "the proxy {proxy} names a path; a proxy is named by its scheme, host and port only"
            ),
            Self::CredentialsNotUserAndPassword => write!(
                formatter,
                "the proxy's credentials are not one line of a user, a colon and a password"
            ),
        }
    }
}

impl std::error::Error for ProxyRefused {}

impl ProxyCredentials {
    pub fn from_line(line: &[u8]) -> Result<Self, ProxyRefused> {
        let line = line
            .strip_suffix(b"\n")
            .map_or(line, |line| line.strip_suffix(b"\r").unwrap_or(line));
        let text =
            std::str::from_utf8(line).map_err(|_| ProxyRefused::CredentialsNotUserAndPassword)?;
        let has_a_user = text
            .split_once(':')
            .is_some_and(|(user, _)| !user.is_empty());
        if !has_a_user || text.bytes().any(|byte| byte.is_ascii_control()) {
            return Err(ProxyRefused::CredentialsNotUserAndPassword);
        }
        Ok(Self {
            basic: Zeroizing::new(Base64::encode_string(text.as_bytes())),
        })
    }
}

impl Proxy {
    pub fn new(
        address: WebAddress,
        credentials: Option<ProxyCredentials>,
    ) -> Result<Self, ProxyRefused> {
        if address.path() != "/" {
            return Err(ProxyRefused::NotJustAServer {
                proxy: address.to_string(),
            });
        }
        let in_clear = address.scheme() == Scheme::Http && !address.host().is_loopback();
        if credentials.is_some() && in_clear {
            return Err(ProxyRefused::CredentialsInClear {
                proxy: address.to_string(),
            });
        }
        Ok(Self {
            address,
            credentials,
        })
    }

    pub(crate) fn address(&self) -> &WebAddress {
        &self.address
    }

    pub(crate) fn tunnel_request(&self, target: &WebAddress) -> Zeroizing<String> {
        let authority = target.authority();
        let mut request = Zeroizing::new(format!(
            "CONNECT {authority} HTTP/1.1\r\nHost: {authority}\r\n"
        ));
        if let Some(credentials) = &self.credentials {
            request.push_str("Proxy-Authorization: Basic ");
            request.push_str(&credentials.basic);
            request.push_str("\r\n");
        }
        request.push_str("\r\n");
        request
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use super::*;

    fn address(text: &str) -> WebAddress {
        WebAddress::parse(text).unwrap()
    }

    fn credentials() -> ProxyCredentials {
        ProxyCredentials::from_line(b"user:secret\n").unwrap()
    }

    #[test]
    fn credentials_to_a_proxy_over_plain_http_not_at_a_loopback_address_are_refused() {
        for proxy in ["http://proxy.example:3128", "http://localhost:3128"] {
            assert!(
                matches!(
                    Proxy::new(address(proxy), Some(credentials())),
                    Err(ProxyRefused::CredentialsInClear { .. })
                ),
                "{proxy}"
            );
        }
    }

    #[test]
    fn credentials_go_to_a_proxy_over_https_or_on_loopback() {
        for proxy in [
            "https://proxy.example:3128",
            "http://127.0.0.1:3128",
            "http://[::1]:3128",
        ] {
            assert!(
                Proxy::new(address(proxy), Some(credentials())).is_ok(),
                "{proxy}"
            );
        }
        assert!(Proxy::new(address("http://proxy.example:3128"), None).is_ok());
    }

    #[test]
    fn a_tunnel_names_its_target_and_carries_the_credentials() {
        let proxy = Proxy::new(address("http://127.0.0.1:3128"), Some(credentials())).unwrap();
        let request = proxy.tunnel_request(&address("https://mirror.example/daily.cvd"));
        assert_eq!(
            request.as_str(),
            "CONNECT mirror.example:443 HTTP/1.1\r\nHost: mirror.example:443\r\nProxy-Authorization: Basic dXNlcjpzZWNyZXQ=\r\n\r\n"
        );
    }

    #[test]
    fn credentials_without_a_user_are_refused() {
        for line in [&b":secret"[..], b"no-colon", b"user:pass\x00word"] {
            assert!(ProxyCredentials::from_line(line).is_err());
        }
    }
}
