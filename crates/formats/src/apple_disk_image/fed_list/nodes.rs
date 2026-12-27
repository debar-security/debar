use std::collections::VecDeque;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Node {
    Start { is_empty: bool },
    End,
    Text,
    Section,
    AnyOther,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ReadByTheReference {
    pub nodes: u64,
    pub starts: u64,
    pub a_start_is_the_last: bool,
}

#[derive(Debug, Default)]
pub struct Nodes {
    unread: VecDeque<Node>,
    added_last: Option<Node>,
    open: usize,
    read_last: Option<Node>,
    open_where_it_reads: usize,
    read: ReadByTheReference,
}

impl Nodes {
    pub const fn read(&self) -> ReadByTheReference {
        self.read
    }

    pub const fn open(&self) -> usize {
        self.open
    }

    pub fn add(&mut self, node: Node) {
        let goes_on = matches!(node, Node::Text | Node::Section) && self.added_last == Some(node);
        match node {
            Node::Start { is_empty: false } => self.open = self.open.saturating_add(1),
            Node::End => self.open = self.open.saturating_sub(1),
            _ => {}
        }
        self.added_last = Some(node);
        if !goes_on {
            self.unread.push_back(node);
        }
    }

    pub fn wants_more_before_the_next(&self, open_before: usize) -> bool {
        let unread = |at: usize| self.unread.get(at).copied();
        let behind_it = match (self.read_last, unread(0), unread(1)) {
            (Some(Node::Start { is_empty: false }), None, _)
            | (Some(Node::Start { is_empty: false }), Some(Node::Text), None) => None,
            (Some(Node::Start { is_empty: false }), Some(Node::End), next) => next,
            (Some(Node::Start { is_empty: false }), Some(Node::Text), Some(Node::End)) => unread(2),
            (Some(Node::Start { is_empty: false }), _, _) => return false,
            (_, next, _) => next,
        };
        let is_the_last_so_far = match behind_it {
            None => true,
            Some(Node::End) => self.open == 0,
            Some(_) => false,
        };
        is_the_last_so_far && self.open == open_before
    }

    pub fn wants_more_to_end_a_text(&self) -> bool {
        matches!(self.read_last, Some(Node::Text | Node::Section))
            && !self.unread.iter().any(|node| *node != Node::End)
            && self.open >= self.open_where_it_reads
    }

    pub fn read_one(&mut self) -> bool {
        let Some(node) = self.unread.pop_front() else {
            return false;
        };
        match node {
            Node::Start { is_empty: false } => {
                self.open_where_it_reads = self.open_where_it_reads.saturating_add(1);
            }
            Node::End => self.open_where_it_reads = self.open_where_it_reads.saturating_sub(1),
            _ => {}
        }
        self.read_last = Some(node);
        true
    }

    pub fn one_was_read(&mut self) {
        self.read.nodes = self.read.nodes.saturating_add(1);
        self.read.a_start_is_the_last = matches!(self.read_last, Some(Node::Start { .. }));
        if self.read.a_start_is_the_last {
            self.read.starts = self.read.starts.saturating_add(1);
        }
    }
}
