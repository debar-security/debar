use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use debar_clamav_update_rules::{
    CertificateDatesRule, DatabaseAllowedOutOfDate, DetachedSignatureFile,
    LONGEST_DETACHED_SIGNATURE_FILE, allowed_out_of_date, container_signed_by_its_header,
    detached_signature_beside, read_header,
};
use debar_platform::filesystem::{read_file, read_file_of_at_most};

use crate::staging::text_names_in;
use crate::update_error::UpdateError;

pub(crate) fn databases_allowed_out_of_date(
    folders: &[&Path],
    dates: CertificateDatesRule,
) -> Result<Vec<String>, UpdateError> {
    let mut files: BTreeMap<String, PathBuf> = BTreeMap::new();
    for folder in folders {
        for name in text_names_in(folder)? {
            let path = folder.join(&name);
            files.insert(name, path);
        }
    }
    let mut allowed = Vec::new();
    for (name, path) in &files {
        if !container_signed_by_its_header(name) {
            continue;
        }
        let contents = read_file(path).map_err(UpdateError::Filesystem)?;
        let Ok(header) = read_header(&contents) else {
            continue;
        };
        let signature_name = detached_signature_beside(name, header.version);
        let Some(signature) = files.get(&signature_name) else {
            continue;
        };
        let signature = read_file_of_at_most(signature, LONGEST_DETACHED_SIGNATURE_FILE)
            .map_err(UpdateError::DetachedSignatureUnreadable)?;
        let signature = DetachedSignatureFile::new(&signature_name, &signature)
            .map_err(|refused| UpdateError::NotVerified(refused.into()))?;
        let certificate = allowed_out_of_date(name, &contents, signature, dates)
            .map_err(UpdateError::NotVerified)?;
        if let Some(certificate) = certificate {
            allowed.push(
                DatabaseAllowedOutOfDate {
                    file: name.clone(),
                    certificate,
                }
                .to_string(),
            );
        }
    }
    Ok(allowed)
}
