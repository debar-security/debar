use std::path::Path;

use debar_image::Image as OpenedImage;
use debar_platform::filesystem::FileIdentity;
use debar_platform::mapped_file::{MappedFile, MappingRules, Placement};
use self_cell::self_cell;

use crate::comparison_report::{ReadyImageError, ready_image};
use crate::database_versions::{DatabaseDowngrade, DatabaseVersions};
use crate::file_results::{SignaturesLeftOut, image_digest};

enum ImageBytes {
    Mapped(MappedFile),
    #[cfg(test)]
    Built(Vec<u8>),
}

fn opened(bytes: &ImageBytes) -> Result<OpenedImage<'_>, ReadyImageError> {
    match bytes {
        ImageBytes::Mapped(mapped) => ready_image(mapped),
        #[cfg(test)]
        ImageBytes::Built(built) => OpenedImage::open(built).map_err(ReadyImageError::Image),
    }
}

self_cell!(
    struct ParsedImage {
        owner: ImageBytes,
        #[not_covariant]
        dependent: OpenedImage,
    }
);

pub(crate) struct HeldImage {
    parsed: ParsedImage,
    digest: String,
    signatures_left_out: Vec<SignaturesLeftOut>,
    databases: DatabaseVersions,
    source: FileIdentity,
    placement: Placement,
}

impl HeldImage {
    pub(crate) fn opened_from(mapped: MappedFile, path: &Path) -> Result<Self, ReadyImageError> {
        let source = mapped
            .source_identity(path)
            .map_err(ReadyImageError::Mapping)?;
        let placement = mapped.placement();
        let parsed = ParsedImage::try_new(ImageBytes::Mapped(mapped), opened)?;
        let digest = parsed.with_dependent(|_, image| image_digest(image));
        let signatures_left_out = parsed
            .with_dependent(|_, image| SignaturesLeftOut::recorded_in(image))
            .map_err(ReadyImageError::Image)?;
        let databases = parsed
            .with_dependent(|_, image| DatabaseVersions::recorded_in(image))
            .map_err(ReadyImageError::Image)?;
        Ok(Self {
            parsed,
            digest,
            signatures_left_out,
            databases,
            source,
            placement,
        })
    }

    pub(crate) fn source_identity(&self) -> FileIdentity {
        self.source
    }

    pub(crate) fn private_copy(
        &self,
        path: &Path,
        rules: &MappingRules<'_>,
    ) -> Result<Self, ReadyImageError> {
        match self.parsed.borrow_owner() {
            ImageBytes::Mapped(mapped) => {
                let copy = mapped
                    .private_copy(path, rules)
                    .map_err(ReadyImageError::Mapping)?;
                Self::opened_from(copy, path)
            }
            #[cfg(test)]
            ImageBytes::Built(built) => Self::built(built.clone(), self.source, Placement::InPlace),
        }
    }

    #[cfg(test)]
    pub(crate) fn built(
        bytes: Vec<u8>,
        source: FileIdentity,
        placement: Placement,
    ) -> Result<Self, ReadyImageError> {
        let parsed = ParsedImage::try_new(ImageBytes::Built(bytes), opened)?;
        let digest = parsed.with_dependent(|_, image| image_digest(image));
        let signatures_left_out = parsed
            .with_dependent(|_, image| SignaturesLeftOut::recorded_in(image))
            .map_err(ReadyImageError::Image)?;
        let databases = parsed
            .with_dependent(|_, image| DatabaseVersions::recorded_in(image))
            .map_err(ReadyImageError::Image)?;
        Ok(Self {
            parsed,
            digest,
            signatures_left_out,
            databases,
            source,
            placement,
        })
    }

    pub(crate) fn mapped_from_a_shared_folder(&self) -> bool {
        match self.placement {
            Placement::InPlaceFromASharedFolder { .. } => true,
            Placement::InPlace | Placement::PrivateCopy { .. } => false,
        }
    }

    pub(crate) fn digest(&self) -> &str {
        &self.digest
    }

    pub(crate) fn signatures_left_out(&self) -> &[SignaturesLeftOut] {
        &self.signatures_left_out
    }

    pub(crate) fn first_database_downgrade_from(&self, held: &Self) -> Option<DatabaseDowngrade> {
        self.databases.first_downgrade_from(&held.databases)
    }

    pub(crate) fn with_image<R>(&self, using: impl FnOnce(&OpenedImage<'_>) -> R) -> R {
        self.parsed.with_dependent(|_, image| using(image))
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use std::sync::Arc;

    use debar_image::ImageBuilder;
    use debar_platform::threads::start_thread;

    use super::{ImageBytes, ParsedImage, opened};

    #[test]
    fn a_parsed_image_reads_the_bytes_it_owns_from_any_thread_until_it_is_dropped() {
        let built = ImageBuilder::new().finish().unwrap();
        let length = built.len();
        let parsed = Arc::new(ParsedImage::try_new(ImageBytes::Built(built), opened).unwrap());
        let sections = parsed.with_dependent(|_, image| image.sections().len());
        let elsewhere = Arc::clone(&parsed);
        let seen = start_thread(move || {
            elsewhere.with_dependent(|bytes, image| {
                let ImageBytes::Built(built) = bytes else {
                    return (0, 0, Vec::new());
                };
                (built.len(), image.sections().len(), image.digest().to_vec())
            })
        })
        .unwrap()
        .join()
        .unwrap();
        assert_eq!((seen.0, seen.1), (length, sections));
        assert_eq!(
            seen.2,
            parsed.with_dependent(|_, image| image.digest().to_vec())
        );
        drop(parsed);
    }

    #[test]
    fn bytes_that_are_not_an_image_are_refused_and_released() {
        let refused = ParsedImage::try_new(ImageBytes::Built(b"not an image".to_vec()), opened);
        assert!(refused.is_err());
    }
}
