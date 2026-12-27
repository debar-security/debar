#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DocumentPhase {
    BeforeItsObjectsAreFound,
    ItsObjectsAreFound,
    AnObjectIsExtracted,
    ItsExtractionEnded,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DocumentObject {
    pub id: u32,
    pub flags: u32,
    pub start_as_recorded: u32,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NoSuchObject;

pub trait DocumentAtAHookPoint {
    fn object_count(&self) -> u32;

    fn object(&self, index: u32) -> Option<DocumentObject>;

    fn first_object_with_id(&self, id: u32) -> Option<u32>;

    fn set_object_flags(&self, index: u32, flags: u32) -> Result<(), NoSuchObject>;

    fn flags(&self) -> u32;

    fn set_flags(&self, flags: u32);

    fn header_at(&self) -> u32;

    fn length_from_its_header(&self) -> u32;
}

#[derive(Clone, Copy)]
pub struct DocumentHookPoint<'d> {
    pub phase: DocumentPhase,
    pub document: &'d dyn DocumentAtAHookPoint,
}
