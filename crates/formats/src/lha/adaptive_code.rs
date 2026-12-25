use crate::lha::bit_input::BitInput;
use crate::lha::stopped::Stopped;

const REBUILT_AT: u32 = 0x8000;
const ROOT: usize = 0;
const HEAVIER_THAN_ANY: u32 = u32::MAX;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Node {
    Leaf(usize),
    BranchOver { lighter: usize },
}

pub struct AdaptiveCode {
    weights: Vec<u32>,
    nodes: Vec<Node>,
    above: Vec<usize>,
    leaf_at: Vec<usize>,
    counted: u32,
}

impl AdaptiveCode {
    pub fn of_equal_symbols(symbols: usize) -> Self {
        let lightest_first = (0..symbols).map(|symbol| (1, symbol)).collect();
        let mut code = Self {
            weights: Vec::new(),
            nodes: Vec::new(),
            above: Vec::new(),
            leaf_at: vec![ROOT; symbols],
            counted: 0,
        };
        code.build_over(lightest_first);
        code
    }

    pub fn of_the_first_symbol(symbols: usize) -> Self {
        Self {
            weights: vec![1],
            nodes: vec![Node::Leaf(0)],
            above: vec![ROOT],
            leaf_at: vec![ROOT; symbols],
            counted: 0,
        }
    }

    pub fn symbol(&mut self, input: &mut BitInput<'_>) -> Result<usize, Stopped> {
        let mut at = ROOT;
        loop {
            match self.nodes.get(at) {
                Some(Node::BranchOver { lighter }) => {
                    at = lighter.saturating_sub(usize::from(input.bit()?));
                }
                Some(Node::Leaf(symbol)) => {
                    let symbol = *symbol;
                    self.count(symbol);
                    return Ok(symbol);
                }
                None => return Err(Stopped::AtDamage),
            }
        }
    }

    pub fn learn(&mut self, symbol: usize) {
        let split = self.nodes.len().saturating_sub(1);
        let moved_to = split.saturating_add(1);
        let new_at = split.saturating_add(2);
        let Some(moved) = self.nodes.get(split).copied() else {
            return;
        };
        self.weights.push(self.weight(split));
        self.weights.push(0);
        self.nodes.push(moved);
        self.nodes.push(Node::Leaf(symbol));
        self.above.push(split);
        self.above.push(split);
        self.put(split, Node::BranchOver { lighter: new_at });
        self.put(moved_to, moved);
        self.put(new_at, Node::Leaf(symbol));
        if split == ROOT {
            self.weigh(ROOT, HEAVIER_THAN_ANY);
        }
        self.count(symbol);
    }

    fn count(&mut self, symbol: usize) {
        if self.counted == REBUILT_AT {
            self.rebuild();
        }
        self.counted = self.counted.saturating_add(1);
        let mut at = self.leaf_at.get(symbol).copied().unwrap_or(ROOT);
        while at != ROOT {
            let first = self.first_as_heavy_as(at);
            if first != at {
                self.exchange(first, at);
            }
            self.weigh(first, self.weight(first).saturating_add(1));
            at = self.above.get(first).copied().unwrap_or(ROOT);
        }
    }

    fn first_as_heavy_as(&self, at: usize) -> usize {
        let weight = self.weight(at);
        let mut first = at;
        let mut step = 1usize;
        let is_as_heavy =
            |place: Option<usize>| place.filter(|place| self.weights.get(*place) == Some(&weight));
        while let Some(heavier) = is_as_heavy(first.checked_sub(step)) {
            first = heavier;
            step = step.saturating_mul(2);
        }
        while step > 1 {
            step /= 2;
            if let Some(heavier) = is_as_heavy(first.checked_sub(step)) {
                first = heavier;
            }
        }
        first
    }

    fn exchange(&mut self, one: usize, other: usize) {
        if let (Some(at_one), Some(at_other)) =
            (self.nodes.get(one).copied(), self.nodes.get(other).copied())
        {
            self.put(one, at_other);
            self.put(other, at_one);
        }
    }

    fn put(&mut self, at: usize, node: Node) {
        if let Some(slot) = self.nodes.get_mut(at) {
            *slot = node;
        }
        match node {
            Node::Leaf(symbol) => {
                if let Some(leaf_at) = self.leaf_at.get_mut(symbol) {
                    *leaf_at = at;
                }
            }
            Node::BranchOver { lighter } => {
                if let Some(pair) = self.above.get_mut(lighter.saturating_sub(1)..=lighter) {
                    pair.fill(at);
                }
            }
        }
    }

    fn weight(&self, at: usize) -> u32 {
        self.weights.get(at).copied().unwrap_or(0)
    }

    fn weigh(&mut self, at: usize, weight: u32) {
        if let Some(slot) = self.weights.get_mut(at) {
            *slot = weight;
        }
    }

    fn rebuild(&mut self) {
        let lightest_first = self
            .nodes
            .iter()
            .zip(&self.weights)
            .rev()
            .filter_map(|(node, weight)| match node {
                Node::Leaf(symbol) => Some((weight.div_ceil(2), *symbol)),
                Node::BranchOver { .. } => None,
            })
            .collect();
        self.build_over(lightest_first);
    }

    fn build_over(&mut self, lightest_first: Vec<(u32, usize)>) {
        let mut nodes: Vec<(u32, Node)> = lightest_first
            .into_iter()
            .map(|(weight, symbol)| (weight, Node::Leaf(symbol)))
            .collect();
        let last = nodes.len().saturating_mul(2).saturating_sub(2);
        nodes.reserve(last);
        for pair in (0..last).step_by(2) {
            let weight = nodes
                .get(pair..)
                .unwrap_or_default()
                .iter()
                .take(2)
                .fold(0u32, |sum, (weight, _)| sum.saturating_add(*weight));
            let place = nodes.partition_point(|(other, _)| *other <= weight);
            let lighter = last.saturating_sub(pair);
            nodes.insert(place, (weight, Node::BranchOver { lighter }));
        }
        self.weights.clear();
        self.weights
            .extend(nodes.iter().rev().map(|(weight, _)| *weight));
        self.nodes.clear();
        self.nodes.extend(nodes.iter().rev().map(|(_, node)| *node));
        self.above.clear();
        self.above.resize(self.nodes.len(), ROOT);
        for at in 0..self.nodes.len() {
            if let Some(node) = self.nodes.get(at).copied() {
                self.put(at, node);
            }
        }
        self.counted = self.weight(ROOT);
        self.weigh(ROOT, HEAVIER_THAN_ANY);
    }
}
