use std::cell::Cell;

use debar_formats::{DocumentAtAHookPoint, DocumentObject, NoSuchObject};

pub struct ObjectInMemory {
    pub id: u32,
    pub start: u32,
    pub flags: Cell<u32>,
}

pub struct DocumentInMemory {
    pub header_at: u32,
    pub length_from_its_header: u32,
    pub flags: Cell<u32>,
    pub objects: Vec<ObjectInMemory>,
}

impl DocumentInMemory {
    pub fn holding(objects: impl IntoIterator<Item = (u32, u32, u32)>) -> Self {
        Self {
            header_at: 0,
            length_from_its_header: 0,
            flags: Cell::new(0),
            objects: objects
                .into_iter()
                .map(|(id, start, flags)| ObjectInMemory {
                    id,
                    start,
                    flags: Cell::new(flags),
                })
                .collect(),
        }
    }

    fn at(&self, index: u32) -> Option<&ObjectInMemory> {
        self.objects.get(usize::try_from(index).ok()?)
    }
}

impl DocumentAtAHookPoint for DocumentInMemory {
    fn object_count(&self) -> u32 {
        u32::try_from(self.objects.len()).unwrap_or(u32::MAX)
    }

    fn object(&self, index: u32) -> Option<DocumentObject> {
        let object = self.at(index)?;
        Some(DocumentObject {
            id: object.id,
            flags: object.flags.get(),
            start_as_recorded: object.start,
        })
    }

    fn first_object_with_id(&self, id: u32) -> Option<u32> {
        let index = self.objects.iter().position(|object| object.id == id)?;
        u32::try_from(index).ok()
    }

    fn set_object_flags(&self, index: u32, flags: u32) -> Result<(), NoSuchObject> {
        self.at(index).ok_or(NoSuchObject)?.flags.set(flags);
        Ok(())
    }

    fn flags(&self) -> u32 {
        self.flags.get()
    }

    fn set_flags(&self, flags: u32) {
        self.flags.set(flags);
    }

    fn header_at(&self) -> u32 {
        self.header_at
    }

    fn length_from_its_header(&self) -> u32 {
        self.length_from_its_header
    }
}
