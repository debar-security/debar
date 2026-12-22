pub const DATABASE_EXTENSIONS: [&str; 38] = [
    "cvd", "cld", "ign", "ign2", "hdb", "hsb", "hdu", "hsu", "mdb", "msb", "mdu", "msu", "fp",
    "sfp", "cat", "cbc", "cdb", "cfg", "crb", "cud", "db", "ftm", "gdb", "idb", "imp", "ioc",
    "ldb", "ldu", "ndb", "ndu", "pdb", "pwdb", "rmd", "sdb", "wdb", "yar", "yara", "zmd",
];

const DETACHED_SIGNATURE_EXTENSION: &str = "sign";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NamedAs {
    ADatabase,
    ADetachedSignature,
    AMisnamedDatabase,
    NoDatabase,
}

#[must_use]
pub fn named_as(name: &str) -> NamedAs {
    if is_a_database_name(name) {
        return NamedAs::ADatabase;
    }
    let extensions = || name.split('.').skip(1);
    let names_a_database = extensions().any(|extension| is_a_database_extension(extension.trim()));
    let last = extensions().last();
    match (names_a_database, last) {
        (true, Some(DETACHED_SIGNATURE_EXTENSION)) => NamedAs::ADetachedSignature,
        (true, _) => NamedAs::AMisnamedDatabase,
        (false, _) => NamedAs::NoDatabase,
    }
}

pub(crate) fn is_a_database_name(name: &str) -> bool {
    name.rsplit_once('.')
        .is_some_and(|(_, extension)| is_a_database_extension(extension))
}

fn is_a_database_extension(extension: &str) -> bool {
    DATABASE_EXTENSIONS
        .iter()
        .any(|known| known.eq_ignore_ascii_case(extension))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_name_is_judged_by_every_extension_it_holds() {
        for (name, named) in [
            ("own.ndb", NamedAs::ADatabase),
            ("OWN.NDB", NamedAs::ADatabase),
            ("own.txt.ndb", NamedAs::ADatabase),
            ("daily-28165.cvd.sign", NamedAs::ADetachedSignature),
            ("own.ndb.txt", NamedAs::AMisnamedDatabase),
            ("own.NDB.gz", NamedAs::AMisnamedDatabase),
            ("own.ndb ", NamedAs::AMisnamedDatabase),
            ("own. ndb", NamedAs::AMisnamedDatabase),
            ("own.ndb.", NamedAs::AMisnamedDatabase),
            ("own.ndb.2026.bak", NamedAs::AMisnamedDatabase),
            ("own.ndb.sign.txt", NamedAs::AMisnamedDatabase),
            ("own", NamedAs::NoDatabase),
            ("ndb", NamedAs::NoDatabase),
            ("ndb.txt", NamedAs::NoDatabase),
            ("README.txt", NamedAs::NoDatabase),
            ("own.ndb~", NamedAs::NoDatabase),
            ("notes.sign", NamedAs::NoDatabase),
            ("", NamedAs::NoDatabase),
        ] {
            assert_eq!(named_as(name), named, "{name:?}");
        }
    }
}
