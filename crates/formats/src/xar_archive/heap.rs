use crate::charged_list::ChargedList;
use crate::held_bytes::BoundedMemory;
use crate::module::ObjectWindow;

pub struct BytesRead {
    windows: ChargedList<ObjectWindow>,
    pub some_were_left_out: bool,
}

impl BytesRead {
    pub fn within(memory: &BoundedMemory) -> Self {
        Self {
            windows: ChargedList::within(memory),
            some_were_left_out: false,
        }
    }

    pub fn note(&mut self, window: ObjectWindow) {
        if window.length == 0 || self.some_were_left_out {
            return;
        }
        if let Some(last) = self.windows.last_mut()
            && last.offset <= window.offset
            && window.offset <= last.end()
        {
            last.length = window.end().max(last.end()).saturating_sub(last.offset);
            return;
        }
        self.some_were_left_out = !self.windows.pushed(window);
    }

    pub fn between(mut self, from: u64, to: u64) -> BytesNotRead {
        self.windows.sort_by_key(|window| window.offset);
        BytesNotRead {
            read: self.windows,
            next: 0,
            from,
            to,
        }
    }

    pub fn count(&self) -> usize {
        self.windows.len()
    }
}

pub struct BytesNotRead {
    read: ChargedList<ObjectWindow>,
    next: usize,
    from: u64,
    to: u64,
}

impl BytesNotRead {
    pub fn next_window(&mut self) -> Option<ObjectWindow> {
        while self.from < self.to {
            let read = self.read.as_slice().get(self.next).copied();
            self.next = self.next.saturating_add(1);
            let from = self.from;
            let to = read.map_or(self.to, |read| read.offset.min(self.to));
            self.from = read.map_or(self.to, |read| read.end().max(from));
            if to > from {
                return Some(ObjectWindow {
                    offset: from,
                    length: to.saturating_sub(from),
                });
            }
        }
        None
    }
}
