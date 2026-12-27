use std::borrow::Borrow;
use std::fmt;
use std::ops::Deref;
use std::sync::Arc;

#[derive(Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct DetectionName(Arc<str>);

impl DetectionName {
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl From<&str> for DetectionName {
    fn from(name: &str) -> Self {
        Self(Arc::from(name))
    }
}

impl From<String> for DetectionName {
    fn from(name: String) -> Self {
        Self(Arc::from(name))
    }
}

impl Deref for DetectionName {
    type Target = str;

    fn deref(&self) -> &str {
        self.as_str()
    }
}

impl Borrow<str> for DetectionName {
    fn borrow(&self) -> &str {
        self.as_str()
    }
}

impl AsRef<str> for DetectionName {
    fn as_ref(&self) -> &str {
        self.as_str()
    }
}

impl PartialEq<str> for DetectionName {
    fn eq(&self, other: &str) -> bool {
        self.as_str() == other
    }
}

impl PartialEq<&str> for DetectionName {
    fn eq(&self, other: &&str) -> bool {
        self.as_str() == *other
    }
}

impl PartialEq<String> for DetectionName {
    fn eq(&self, other: &String) -> bool {
        self.as_str() == other
    }
}

impl PartialEq<DetectionName> for &str {
    fn eq(&self, other: &DetectionName) -> bool {
        *self == other.as_str()
    }
}

impl PartialEq<DetectionName> for String {
    fn eq(&self, other: &DetectionName) -> bool {
        self == other.as_str()
    }
}

impl fmt::Display for DetectionName {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self)
    }
}

impl fmt::Debug for DetectionName {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Debug::fmt(self.as_str(), formatter)
    }
}
