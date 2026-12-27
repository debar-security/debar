#![forbid(unsafe_code)]
#![allow(clippy::unwrap_used, clippy::panic)]

use debar_clamav_signatures::{
    Account, DatabaseError, DatabaseFile, LineOutcome, MalformedPasswordLine, compile,
};
use debar_image::{Image, ImageBuilder, ZipCipher};

const SECRET: &str = "Tr0ub4dor";

struct Compiled {
    image: Vec<u8>,
    account: Account,
}

fn compiled(files: &[(&str, &[u8])]) -> Result<Compiled, DatabaseError> {
    let files: Vec<DatabaseFile<'_>> = files
        .iter()
        .map(|(name, contents)| DatabaseFile { name, contents })
        .collect();
    let mut builder = ImageBuilder::new();
    let account = compile(&files, &mut builder)?;
    Ok(Compiled {
        image: builder.finish().unwrap(),
        account,
    })
}

fn tried(list: &[u8]) -> Vec<ZipCipher> {
    let compiled = compiled(&[("own.pwdb", list)])
        .unwrap_or_else(|error| panic!("{}: {error}", String::from_utf8_lossy(list)));
    let image = Image::open(&compiled.image).unwrap();
    assert!(!image.holds_a_signature().unwrap());
    image.archive_passwords().map_or(Vec::new(), |passwords| {
        passwords.ciphers_in_the_order_tried().collect()
    })
}

fn keyed_by_each(passwords: &[&[u8]]) -> Vec<ZipCipher> {
    passwords
        .iter()
        .map(|password| ZipCipher::keyed_by(password))
        .collect()
}

fn refusal(list: &[u8]) -> DatabaseError {
    compiled(&[("own.pwdb", list)]).err().unwrap()
}

#[test]
fn a_password_loads_from_each_form_its_line_may_have() {
    let long = [b'x'; 5000];
    let long_line = [&b"n;Target:0;0;"[..], &long, b"\n"].concat();
    let forms: [(&[u8], &[u8]); 24] = [
        (b"n;Engine:81-255,Target:0;0;infected\n", b"infected"),
        (b"n;Target:0;0;infected", b"infected"),
        (b"n;Target:0;0;infected\r\r\n", b"infected"),
        (b"n;Target:7;0;infected\n", b"infected"),
        (b"n;Engine:81-255;0;infected\n", b"infected"),
        (
            b"n;Engine:81-255,Container:CL_TYPE_ZIP;0;infected\n",
            b"infected",
        ),
        (
            b"n;Engine:81-255,Container:CL_TYPE_ANY;0;infected\n",
            b"infected",
        ),
        (
            b"n;Engine:81-255,Target:0,FileSize:1-2;0;infected\n",
            b"infected",
        ),
        (b";Target:0;0;infected\n", b"infected"),
        (b"n;Target:0;;infected\n", b"infected"),
        (b"n;Target:0;000;infected\n", b"infected"),
        (b"n;Target:0;1;696e666563746564\n", b"infected"),
        (b"n;Target:0;1;696E666563746564\n", b"infected"),
        (b"n;Target:0;4294967297;696e666563746564\n", b"infected"),
        (b"n;Target:0;1;610062\n", b"a\0b"),
        (b"n;Target:0;1;\n", b""),
        (b"n;Target:0;0;\n", b""),
        (b"n;Target:0;0; infected \n", b" infected "),
        (b"n;Target:0;0;a:b,c#d\n", b"a:b,c#d"),
        (b"n;Target:0;0;\xff\xfe\x01\n", b"\xff\xfe\x01"),
        (b"n;Target:0;0;in\0fected\n", b"in"),
        (b"n;Target:0;0;in;fected\n", b"in"),
        (b"# c;d\nn;Target:0;0;infected\n", b"infected"),
        (&long_line, &long),
    ];
    for (list, password) in forms {
        assert_eq!(
            tried(list),
            keyed_by_each(&[password]),
            "{}",
            String::from_utf8_lossy(list)
        );
    }
}

#[test]
fn those_for_zip_archives_are_tried_first_and_of_each_sort_the_last_listed_first() {
    let list = b"n;Target:0;0;one\nn;Engine:81-255,Container:CL_TYPE_ZIP;0;two\n\
        n;Target:0;0;three\nn;Engine:81-255,Container:CL_TYPE_ZIP;0;four\nn;Target:0;0;two\n";

    assert_eq!(
        tried(list),
        keyed_by_each(&[b"four", b"two", b"three", b"one"])
    );
}

#[test]
fn a_line_that_gives_no_password_to_try_is_accounted_for_what_it_is() {
    let list = b"#\na;Engine:900-999;0;x\nb;Target:99;0;x\nc;Zip:1;0;x\n\
        d;Engine:81-255,Container:CL_TYPE_NONE;0;x\ne;Target:0;2;x\n\
        f;Engine:81-255,Container:CL_TYPE_RAR;0;x\nskipped;Target:0;0;x\n";
    let compiled = compiled(&[("own.pwdb", list), ("own.ign2", b"skipped\n")]).unwrap();
    let account = compiled
        .account
        .files
        .iter()
        .find(|file| file.file == "own.pwdb")
        .unwrap();

    assert_eq!(
        account.lines,
        [
            LineOutcome::Comment,
            LineOutcome::OutsideFunctionalityLevel,
            LineOutcome::TargetNotLoaded,
            LineOutcome::NotLoaded,
            LineOutcome::NotLoaded,
            LineOutcome::NotLoaded,
            LineOutcome::NeverReports,
            LineOutcome::Ignored,
        ]
    );
    assert!(
        Image::open(&compiled.image)
            .unwrap()
            .archive_passwords()
            .is_none()
    );
}

#[test]
fn a_malformed_line_is_refused_by_its_place_without_its_text() {
    let too_long = format!("n;Target:0;0;{SECRET}{}", "x".repeat(8190));
    let refused = [
        format!("n;;0;{SECRET}"),
        format!("n;Engine:81-255,Container:CL_TYPE_7Z;0;{SECRET}"),
        format!("n;Container:CL_TYPE_ZIP;0;{SECRET}"),
        format!("n;Engine;0;{SECRET}"),
        format!("n;Target:0,Engine:81-255;0;{SECRET}"),
        format!("n;Engine:81-255,Target:0,IconGroup1:a;0;{SECRET}"),
        format!("n;Engine:81-255,Target:0,EntryPoint:1-2;0;{SECRET}"),
        format!("n;Target:0;x;{SECRET}"),
        format!("n;Target:0;-1;{SECRET}"),
        format!("n;Target:0;1;{SECRET}"),
        format!("n;Target:0;1;{SECRET}0"),
        format!("n;Target:0;{SECRET}"),
        SECRET.to_owned(),
        String::new(),
        too_long,
    ];
    for line in refused {
        let list = format!("good;Target:0;0;{SECRET}\n{line}\nn;Target:0;0;last\n");
        let refusal = refusal(list.as_bytes());

        assert!(
            matches!(
                refusal,
                DatabaseError::MalformedPasswordLine { line: 2, .. }
            ),
            "{line}: {refusal}"
        );
        let shown = format!("{refusal} {refusal:?}");
        assert!(shown.contains("own.pwdb"), "{shown}");
        assert!(!shown.contains(SECRET), "{shown}");
    }
    assert!(matches!(
        refusal(b"n;Target:0;1;696e6\n"),
        DatabaseError::MalformedPasswordLine {
            reason: MalformedPasswordLine::Hexadecimal,
            ..
        }
    ));
}

#[test]
fn a_file_from_which_no_password_loads_is_refused() {
    let lists: [&[u8]; 4] = [
        b"",
        b"# a comment\n",
        b"n;Engine:900-999;0;infected\n",
        b"n;Target:0;2;infected\n",
    ];
    for list in lists {
        assert!(
            matches!(refusal(list), DatabaseError::NoPasswordLoaded { .. }),
            "{}",
            String::from_utf8_lossy(list)
        );
    }
}

#[test]
fn the_account_shows_no_password() {
    let list = format!("n;Target:0;0;{SECRET}\nn;Target:0;0;other\n");
    let compiled = compiled(&[("own.pwdb", list.as_bytes())]).unwrap();
    let shown = format!("{:?}", compiled.account);

    assert!(!shown.contains(SECRET), "{shown}");
}

#[test]
fn passwords_a_switch_leaves_untried_are_accounted_as_switched_off() {
    let compiled = compiled(&[
        ("own.pwdb", b"n;Target:0;0;infected\n"),
        ("own.cfg", b"ARCHIVE:0x3fffff\n"),
    ])
    .unwrap();

    assert_eq!(
        compiled
            .account
            .files
            .iter()
            .find(|file| file.file == "own.pwdb")
            .unwrap()
            .lines,
        [LineOutcome::SwitchedOff]
    );
}
