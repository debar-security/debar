use std::fmt;
use std::net::{IpAddr, Ipv6Addr};

const LONGEST_ADDRESS: usize = 2048;
const HTTP_PORT: u16 = 80;
const HTTPS_PORT: u16 = 443;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Scheme {
    Http,
    Https,
}

impl Scheme {
    fn prefix(self) -> &'static str {
        match self {
            Self::Http => "http://",
            Self::Https => "https://",
        }
    }

    fn default_port(self) -> u16 {
        match self {
            Self::Http => HTTP_PORT,
            Self::Https => HTTPS_PORT,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Host {
    Name(String),
    Address(IpAddr),
}

impl Host {
    #[must_use]
    pub fn is_loopback(&self) -> bool {
        match self {
            Self::Name(_) => false,
            Self::Address(address) => address.is_loopback(),
        }
    }
}

impl fmt::Display for Host {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Name(name) => write!(formatter, "{name}"),
            Self::Address(IpAddr::V4(address)) => write!(formatter, "{address}"),
            Self::Address(IpAddr::V6(address)) => write!(formatter, "[{address}]"),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WebAddress {
    scheme: Scheme,
    host: Host,
    port: u16,
    path: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WebAddressRefused {
    TooLong { longest: usize },
    NotHttpOrHttps,
    CarriesCredentials,
    CarriesAFragment,
    CarriesAQuery,
    NoHost,
    HostNotUnderstood,
    PortNotANumber,
    UnsafeCharacter,
    NotAbsoluteOrRooted,
}

impl fmt::Display for WebAddressRefused {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::TooLong { longest } => write!(formatter, "longer than {longest} bytes"),
            Self::NotHttpOrHttps => write!(formatter, "does not start http:// or https://"),
            Self::CarriesCredentials => write!(
                formatter,
                "carries a user or password, which is never sent in an address"
            ),
            Self::CarriesAFragment => write!(formatter, "carries a fragment (#)"),
            Self::CarriesAQuery => write!(formatter, "carries a query (?)"),
            Self::NoHost => write!(formatter, "names no host"),
            Self::HostNotUnderstood => write!(formatter, "names a host that is not understood"),
            Self::PortNotANumber => write!(formatter, "names a port that is not a number"),
            Self::UnsafeCharacter => write!(
                formatter,
                "holds a space, a control character or a byte outside ASCII"
            ),
            Self::NotAbsoluteOrRooted => write!(
                formatter,
                "is neither an http:// or https:// address nor a path from the root"
            ),
        }
    }
}

impl std::error::Error for WebAddressRefused {}

impl WebAddress {
    pub fn parse(text: &str) -> Result<Self, WebAddressRefused> {
        refuse_a_query(text)?;
        Self::parse_with_any_query(text)
    }

    fn parse_with_any_query(text: &str) -> Result<Self, WebAddressRefused> {
        refuse_unsafe_text(text)?;
        let (scheme, rest) = if let Some(rest) = strip_prefix_ignoring_case(text, "https://") {
            (Scheme::Https, rest)
        } else if let Some(rest) = strip_prefix_ignoring_case(text, "http://") {
            (Scheme::Http, rest)
        } else {
            return Err(WebAddressRefused::NotHttpOrHttps);
        };
        let (authority, path) = match rest.find('/') {
            Some(at) => rest.split_at(at),
            None => (rest, "/"),
        };
        if authority.contains('@') {
            return Err(WebAddressRefused::CarriesCredentials);
        }
        let (host, port) = host_and_port(authority, scheme)?;
        Ok(Self {
            scheme,
            host,
            port,
            path: path.to_owned(),
        })
    }

    pub fn redirected_to(&self, location: &str) -> Result<Self, WebAddressRefused> {
        if location.starts_with('/') && !location.starts_with("//") {
            refuse_unsafe_text(location)?;
            return Ok(Self {
                path: location.to_owned(),
                ..self.clone()
            });
        }
        match Self::parse_with_any_query(location) {
            Err(WebAddressRefused::NotHttpOrHttps) => Err(WebAddressRefused::NotAbsoluteOrRooted),
            parsed => parsed,
        }
    }

    pub fn with_file(&self, file_name: &str) -> Result<Self, WebAddressRefused> {
        let mut path = self.path.clone();
        if !path.ends_with('/') {
            path.push('/');
        }
        path.push_str(file_name);
        refuse_a_query(file_name)?;
        refuse_unsafe_text(&path)?;
        Ok(Self {
            path,
            ..self.clone()
        })
    }

    #[must_use]
    pub fn scheme(&self) -> Scheme {
        self.scheme
    }

    #[must_use]
    pub fn host(&self) -> &Host {
        &self.host
    }

    #[must_use]
    pub fn port(&self) -> u16 {
        self.port
    }

    pub(crate) fn path(&self) -> &str {
        &self.path
    }

    pub(crate) fn authority(&self) -> String {
        format!("{}:{}", self.host, self.port)
    }

    pub(crate) fn host_header(&self) -> String {
        if self.port == self.scheme.default_port() {
            self.host.to_string()
        } else {
            self.authority()
        }
    }
}

impl fmt::Display for WebAddress {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            formatter,
            "{}{}{}",
            self.scheme.prefix(),
            self.host_header(),
            self.path
        )
    }
}

fn refuse_unsafe_text(text: &str) -> Result<(), WebAddressRefused> {
    if text.len() > LONGEST_ADDRESS {
        return Err(WebAddressRefused::TooLong {
            longest: LONGEST_ADDRESS,
        });
    }
    if text
        .bytes()
        .any(|byte| !byte.is_ascii() || byte.is_ascii_control() || byte == b' ')
    {
        return Err(WebAddressRefused::UnsafeCharacter);
    }
    if text.contains('#') {
        return Err(WebAddressRefused::CarriesAFragment);
    }
    Ok(())
}

fn refuse_a_query(text: &str) -> Result<(), WebAddressRefused> {
    if text.contains('?') {
        return Err(WebAddressRefused::CarriesAQuery);
    }
    Ok(())
}

fn strip_prefix_ignoring_case<'a>(text: &'a str, prefix: &str) -> Option<&'a str> {
    let head = text.get(..prefix.len())?;
    head.eq_ignore_ascii_case(prefix)
        .then(|| text.get(prefix.len()..))
        .flatten()
}

fn host_and_port(authority: &str, scheme: Scheme) -> Result<(Host, u16), WebAddressRefused> {
    let (host, port) = if let Some(bracketed) = authority.strip_prefix('[') {
        let (inside, after) = bracketed
            .split_once(']')
            .ok_or(WebAddressRefused::HostNotUnderstood)?;
        let address: Ipv6Addr = inside
            .parse()
            .map_err(|_| WebAddressRefused::HostNotUnderstood)?;
        let port = match after {
            "" => None,
            after => Some(
                after
                    .strip_prefix(':')
                    .ok_or(WebAddressRefused::HostNotUnderstood)?,
            ),
        };
        (Host::Address(IpAddr::V6(address)), port)
    } else {
        let (name, port) = match authority.rsplit_once(':') {
            Some((name, port)) => (name, Some(port)),
            None => (authority, None),
        };
        if name.is_empty() {
            return Err(WebAddressRefused::NoHost);
        }
        (host_named(name)?, port)
    };
    let port = match port {
        None => scheme.default_port(),
        Some(port) => port
            .parse::<u16>()
            .ok()
            .filter(|port| *port != 0)
            .ok_or(WebAddressRefused::PortNotANumber)?,
    };
    Ok((host, port))
}

fn host_named(name: &str) -> Result<Host, WebAddressRefused> {
    if let Ok(address) = name.parse::<IpAddr>() {
        return Ok(Host::Address(address));
    }
    let understood = name
        .bytes()
        .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'.' | b'_'));
    if !understood {
        return Err(WebAddressRefused::HostNotUnderstood);
    }
    Ok(Host::Name(name.to_ascii_lowercase()))
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use super::*;

    #[test]
    fn an_address_names_its_scheme_host_port_and_path() {
        let address = WebAddress::parse("HTTPS://Mirror.Example:8443/databases").unwrap();
        assert_eq!(address.scheme(), Scheme::Https);
        assert_eq!(address.host(), &Host::Name("mirror.example".to_owned()));
        assert_eq!(address.port(), 8443);
        assert_eq!(
            address.with_file("daily.cvd").unwrap().to_string(),
            "https://mirror.example:8443/databases/daily.cvd"
        );
    }

    #[test]
    fn a_bare_host_takes_its_scheme_s_port_and_the_root() {
        let address = WebAddress::parse("http://[::1]").unwrap();
        assert_eq!(address.port(), 80);
        assert!(address.host().is_loopback());
        assert!(
            !WebAddress::parse("http://localhost/")
                .unwrap()
                .host()
                .is_loopback()
        );
        assert_eq!(
            address.with_file("main.cvd").unwrap().to_string(),
            "http://[::1]/main.cvd"
        );
    }

    #[test]
    fn a_file_name_with_a_control_byte_a_space_or_too_many_bytes_is_refused() {
        let address = WebAddress::parse("http://mirror/databases").unwrap();
        for (name, refused) in [
            (
                "main.cvd\r\nX-Injected: 1",
                WebAddressRefused::UnsafeCharacter,
            ),
            ("main\0.cvd", WebAddressRefused::UnsafeCharacter),
            ("main cvd", WebAddressRefused::UnsafeCharacter),
            ("main.cvd#part", WebAddressRefused::CarriesAFragment),
            ("main.cvd?x=1", WebAddressRefused::CarriesAQuery),
        ] {
            assert_eq!(address.with_file(name), Err(refused), "{name:?}");
        }
        assert_eq!(
            address.with_file(&"a".repeat(LONGEST_ADDRESS)),
            Err(WebAddressRefused::TooLong {
                longest: LONGEST_ADDRESS
            })
        );
    }

    #[test]
    fn credentials_fragments_other_schemes_and_unsafe_bytes_are_refused() {
        for (text, refused) in [
            (
                "http://user:secret@mirror/",
                WebAddressRefused::CarriesCredentials,
            ),
            ("http://mirror/#part", WebAddressRefused::CarriesAFragment),
            (
                "http://mirror/databases?x=1",
                WebAddressRefused::CarriesAQuery,
            ),
            ("http://mirror?x=1", WebAddressRefused::CarriesAQuery),
            ("ftp://mirror/", WebAddressRefused::NotHttpOrHttps),
            ("http://mirror/a b", WebAddressRefused::UnsafeCharacter),
            ("http://mirror:0/", WebAddressRefused::PortNotANumber),
            ("http://:80/", WebAddressRefused::NoHost),
        ] {
            assert_eq!(WebAddress::parse(text), Err(refused), "{text}");
        }
    }

    #[test]
    fn a_redirect_takes_an_absolute_address_or_a_path_from_the_root() {
        let from = WebAddress::parse("https://mirror:8443/a").unwrap();
        assert_eq!(
            from.redirected_to("/b").unwrap().to_string(),
            "https://mirror:8443/b"
        );
        assert_eq!(
            from.redirected_to("http://other/c").unwrap().scheme(),
            Scheme::Http
        );
        assert_eq!(
            from.redirected_to("c"),
            Err(WebAddressRefused::NotAbsoluteOrRooted)
        );
    }
}
