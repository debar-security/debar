#![forbid(unsafe_code)]
#![allow(clippy::unwrap_used)]

use std::path::{Path, PathBuf};

use debar_compiler::{
    CertificateDatesRule, CompileRules, DatabaseValidityMoment, ExpiredCertificates, Outputs,
    ProgramProofBounds, UnsupportedSignatures, WhenUnfinished, compile_to_files,
};
use debar_platform::filesystem::{
    folders_in, make_private_folder, names_in, read_file, remove_file, remove_folder_and_contents,
    write_file_atomically,
};

const RULES: CompileRules = CompileRules {
    proof_bounds: ProgramProofBounds::DEFAULT,
    unsupported: UnsupportedSignatures::Refuse,
    dates: CertificateDatesRule {
        moment: DatabaseValidityMoment {
            seconds_since_the_epoch: 0,
        },
        expired: ExpiredCertificates::Refuse,
    },
};

#[test]
fn an_output_path_that_stops_being_a_file_during_the_compile_leaves_both_outputs_as_they_were() {
    for (changed, kept) in [("image", "account"), ("account", "image")] {
        let folder = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join(format!("{changed}-changed"));
        let _ = remove_folder_and_contents(&folder);
        let databases = folder.join("databases");
        make_private_folder(&folder).unwrap();
        make_private_folder(&databases).unwrap();
        write_file_atomically(&databases.join("local.ndb"), b"Test.Body:0:*:42434445\n").unwrap();
        let (image, account) = (folder.join("image"), folder.join("account"));
        for output in [&image, &account] {
            write_file_atomically(output, b"old").unwrap();
        }
        let outputs = Outputs::prepare(&image, &account).unwrap();
        let (changed, kept) = (folder.join(changed), folder.join(kept));
        remove_file(&changed).unwrap();
        make_private_folder(&changed).unwrap();

        let refused = compile_to_files(
            &[Path::new(&databases)],
            RULES,
            outputs,
            None,
            WhenUnfinished::RemoveThem,
        )
        .err()
        .unwrap()
        .to_string();

        assert!(refused.contains(changed.to_str().unwrap()), "{refused}");
        assert_eq!(read_file(&kept).unwrap(), b"old", "{refused}");
        assert!(folders_in(&changed).unwrap().is_empty(), "{refused}");
        assert_eq!(names_in(&folder).unwrap().len(), 3, "{refused}");
        remove_folder_and_contents(&folder).unwrap();
    }
}
