pub const DATABASE_EXTENSIONS: [&str; 38] = [
    "cvd", "cld", "ign", "ign2", "hdb", "hsb", "hdu", "hsu", "mdb", "msb", "mdu", "msu", "fp",
    "sfp", "cat", "cbc", "cdb", "cfg", "crb", "cud", "db", "ftm", "gdb", "idb", "imp", "ioc",
    "ldb", "ldu", "ndb", "ndu", "pdb", "pwdb", "rmd", "sdb", "wdb", "yar", "yara", "zmd",
];

pub(crate) fn is_a_database_name(name: &str) -> bool {
    name.rsplit_once('.').is_some_and(|(_, extension)| {
        DATABASE_EXTENSIONS
            .iter()
            .any(|known| known.eq_ignore_ascii_case(extension))
    })
}
