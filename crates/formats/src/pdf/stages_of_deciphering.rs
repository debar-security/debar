use crate::context::ModuleContext;
use crate::limits::Limit;
use crate::module::{ModuleError, PartBytes};
use crate::object::Object;
use crate::pdf::ciphers::{Cipher, Deciphering, Decryption, Method};
use crate::pdf::crypt_filters_of_the_format::CryptFilterNamed;
use crate::pdf::document::DocumentBytes;
use crate::pdf::filter_chain::{BytesRead, Content, StreamWindow, read_as_the_format_defines};
use crate::pdf::objects::{Filter, PdfObject};
use crate::pdf::reading_by_the_format::{ReadByTheReference, gives_the_same_bytes};
use crate::pdf::syntax::{FilterRead, Holds, StreamDictionary, StreamRead};

#[derive(Debug, Clone, PartialEq, Eq)]
struct Stage {
    deciphered_with: Option<Cipher>,
    filters: Vec<FilterRead>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StagesOfAStream(Vec<Stage>);

pub struct DecipheringOfAnObject<'d> {
    pub decryption: Option<&'d Decryption>,
    pub object_id: u32,
}

impl DecipheringOfAnObject<'_> {
    pub fn in_each_way(&self, dictionary: &StreamDictionary) -> Vec<StagesOfAStream> {
        let filters = &dictionary.filters;
        let mut ways = Vec::new();
        if let Some(first_crypt_filter) = filters.iter().position(is_crypt) {
            let up_to_the_first = filters.get(..=first_crypt_filter).unwrap_or_default();
            ways.extend(self.by_the_crypt_filters_named(filters));
            ways.extend(self.by_the_crypt_filters_named(up_to_the_first));
            ways.extend(self.by_the_cipher_of_the_document(dictionary));
        }
        ways.push(StagesOfAStream::left_as_enciphered(filters));
        let mut each_once = Vec::with_capacity(ways.len());
        for way in ways {
            if !each_once.contains(&way) {
                each_once.push(way);
            }
        }
        each_once
    }

    pub fn as_the_reference_did(
        &self,
        object: &PdfObject,
        reference: &ReadByTheReference,
        method: Method,
        read: &StreamRead,
    ) -> Option<StagesOfAStream> {
        let undone = object.filters_without_repeated_keys().len();
        let mut undone_alike = read.clone();
        undone_alike.dictionary.unsettled = None;
        undone_alike.dictionary.filters.truncate(undone);
        for read in &mut undone_alike.dictionary.filters {
            read.crypt_filter = read.crypt_filter.map(|_| CryptFilterNamed::By(method));
        }
        gives_the_same_bytes(reference, object, &undone_alike)
            .then(|| self.by_the_crypt_filters_named(&undone_alike.dictionary.filters))
            .flatten()
    }

    fn by_the_crypt_filters_named(&self, filters: &[FilterRead]) -> Option<StagesOfAStream> {
        let mut stages = StagesOfAStream::beginning_with(None);
        for read in filters {
            match read.crypt_filter {
                None => stages.filtered_by(*read),
                Some(CryptFilterNamed::NotListed) => {}
                Some(CryptFilterNamed::Unread) => return None,
                Some(CryptFilterNamed::By(method)) => {
                    match self.decryption?.deciphering(method, self.object_id) {
                        Deciphering::Copied => {}
                        Deciphering::Deciphered(cipher) => stages.deciphered_with(cipher),
                        Deciphering::Refused => return None,
                    }
                }
            }
        }
        Some(stages)
    }

    fn by_the_cipher_of_the_document(
        &self,
        dictionary: &StreamDictionary,
    ) -> Option<StagesOfAStream> {
        let is_a_file = dictionary.holds == Holds::AnEmbeddedFile;
        let Deciphering::Deciphered(cipher) =
            self.decryption?.of_a_stream(self.object_id, is_a_file)
        else {
            return None;
        };
        let mut stages = StagesOfAStream::beginning_with(Some(cipher));
        stages.filtered_by_all_but_crypt_filters(&dictionary.filters);
        Some(stages)
    }
}

impl StagesOfAStream {
    fn beginning_with(cipher: Option<Cipher>) -> Self {
        Self(vec![Stage {
            deciphered_with: cipher,
            filters: Vec::new(),
        }])
    }

    fn left_as_enciphered(filters: &[FilterRead]) -> Self {
        let mut stages = Self::beginning_with(None);
        stages.filtered_by_all_but_crypt_filters(filters);
        stages
    }

    fn filtered_by_all_but_crypt_filters(&mut self, filters: &[FilterRead]) {
        for read in filters.iter().filter(|read| !is_crypt(read)) {
            self.filtered_by(*read);
        }
    }

    fn filtered_by(&mut self, read: FilterRead) {
        if let Some(stage) = self.0.last_mut() {
            stage.filters.push(read);
        }
    }

    fn deciphered_with(&mut self, cipher: Cipher) {
        if self.leaves_it_as_stored() {
            self.0.clear();
        }
        self.0.push(Stage {
            deciphered_with: Some(cipher),
            filters: Vec::new(),
        });
    }

    pub fn leaves_it_as_stored(&self) -> bool {
        matches!(
            self.0.as_slice(),
            [Stage { deciphered_with: None, filters }] if filters.is_empty()
        )
    }

    pub fn read<'o>(
        &self,
        document: &DocumentBytes<'o>,
        header: u64,
        read: &StreamRead,
        context: &mut ModuleContext,
    ) -> Result<Option<PartBytes<'o>>, ModuleError> {
        let mut window = StreamWindow::new(document.object().clone(), read.start, read.length)
            .inflated_with(document.kept_inflater());
        let mut left = self.0.iter().peekable();
        while let Some(stage) = left.next() {
            if let Some(cipher) = stage.deciphered_with {
                window = window.deciphered_with(cipher);
            }
            let staged = StreamRead {
                dictionary: StreamDictionary {
                    filters: stage.filters.clone(),
                    ..read.dictionary.clone()
                },
                ..read.clone()
            };
            let decoded = read_as_the_format_defines(&window, &staged, context)?;
            if decoded.verdict.needed_beyond_the_limit.is_some() {
                context.reached_beyond_the_reference(Limit::LargestFile);
            }
            let (bytes, _named_for_the_filter_already) = decoded.bytes.taken_with_its_doubt();
            let is_the_last = left.peek().is_none();
            match bytes {
                BytesRead::Nothing => return Ok(None),
                BytesRead::AsStored { offset, length } if is_the_last => {
                    return Ok(Some(PartBytes::Window {
                        offset: header.saturating_add(offset),
                        length,
                    }));
                }
                BytesRead::AsStored { .. } => {}
                BytesRead::Decoded(kept) if is_the_last => return Ok(Some(PartBytes::Kept(kept))),
                BytesRead::Decoded(kept) => {
                    if !every_filter_was_undone(decoded.verdict.scanned, stage) {
                        return Ok(None);
                    }
                    let length = kept.length();
                    window = StreamWindow::new(Object::kept(kept, context.work()), 0, length)
                        .inflated_with(document.kept_inflater());
                }
            }
        }
        Ok(None)
    }
}

fn every_filter_was_undone(scanned: Content, stage: &Stage) -> bool {
    let predictions = stage
        .filters
        .iter()
        .filter(|read| read.prediction.is_some())
        .count();
    match scanned {
        Content::Decoded { through, .. } => {
            through == stage.filters.len().saturating_add(predictions)
        }
        Content::Raw => stage.filters.is_empty(),
        Content::Nothing => false,
    }
}

fn is_crypt(read: &FilterRead) -> bool {
    read.filter == Filter::Crypt
}
