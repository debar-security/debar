use std::collections::BTreeSet;
use std::rc::Rc;

use debar_formats::{ChargedRoom, ExecutableFacts, Object, Regenerable, ReleasedLater};
use debar_image::ObjectKind;
use debar_matching::{DigestNeed, ObjectDigests, WorkMeter};
use debar_platform::input::InputError;

use crate::carried_bytes::{BytesPartsCarry, EmbeddedObjectFound, OwnBytesSearch};
use crate::evidence::Evidence;
use crate::object_bytes::{ObjectBytes, digests_of};
use crate::report::{LayerId, Verdict};
use crate::sightings::{Sight, Sighting};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Embedding {
    FragmentOfAnObjectAPartScanned,
    ObjectOfItsOwn,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Arrival {
    TopLevel,
    Part,
    NormalisedPart,
    View,
    Embedded(Embedding),
    Retyped,
}

impl Arrival {
    const fn gives_the_layer_bytes_of_its_own(self) -> bool {
        match self {
            Self::Part | Self::NormalisedPart | Self::View => true,
            Self::TopLevel | Self::Embedded(_) | Self::Retyped => false,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum OwnBytesPass {
    NotRun,
    Finished,
}

pub(crate) struct Layer<'o> {
    pub(crate) id: LayerId,
    pub(crate) parent: Option<LayerId>,
    pub(crate) depth: u32,
    pub(crate) arrival: Arrival,
    pub(crate) kind: Option<ObjectKind>,
    pub(crate) hooks_reached_as: Option<ObjectKind>,
    pub(crate) bytes: Object<'o>,
    pub(crate) evidence: Evidence,
    pub(crate) trusted: bool,
    pub(crate) trusted_by_its_signature: bool,
    pub(crate) own_bytes_pass: OwnBytesPass,
    pub(crate) do_not_cache: bool,
    pub(crate) digests: ObjectDigests,
    pub(crate) digests_paid_beyond_the_reference: ObjectDigests,
    pub(crate) section_bytes_hashed: u64,
    pub(crate) picture_fingerprint: Option<u64>,
    pub(crate) own_bytes_search: Option<OwnBytesSearch>,
    pub(crate) bytes_its_parts_carry: BytesPartsCarry,
    pub(crate) objects_its_search_found: Vec<EmbeddedObjectFound>,
    pub(crate) objects_scanned_where_they_start: Vec<EmbeddedObjectFound>,
    pub(crate) fragments_of_what_its_parts_scanned: BTreeSet<EmbeddedObjectFound>,
    place: Option<Rc<PlaceInTheTree>>,
    pub(crate) program_executable: ProgramExecutable,
}

pub(crate) struct PlaceInTheTree {
    parent: LayerId,
    pub(crate) parent_depth: u32,
    nearest_object: LayerId,
    kinds_above: Vec<ObjectKind>,
    within_a_fragment: bool,
}

impl PlaceInTheTree {
    pub(crate) const fn parent(&self) -> LayerId {
        self.parent
    }
}

#[derive(Clone)]
pub(crate) enum ProgramExecutable {
    NotRead,
    Read(Option<Rc<ExecutableFacts>>),
}

pub(crate) struct FoundChild<'o> {
    pub(crate) arrival: Arrival,
    pub(crate) kind: Option<ObjectKind>,
    pub(crate) bytes: Object<'o>,
    pub(crate) held: Option<ChargedRoom>,
}

impl<'o> Layer<'o> {
    fn new(id: LayerId, parent: Option<&Self>, arrival: Arrival, bytes: Object<'o>) -> Self {
        Self {
            id,
            parent: parent.map(|parent| parent.id),
            depth: parent.map_or(0, |parent| parent.depth.saturating_add(1)),
            arrival,
            kind: None,
            hooks_reached_as: None,
            bytes,
            evidence: Evidence::default(),
            trusted: false,
            trusted_by_its_signature: false,
            own_bytes_pass: OwnBytesPass::NotRun,
            do_not_cache: false,
            digests: ObjectDigests::default(),
            digests_paid_beyond_the_reference: ObjectDigests::default(),
            section_bytes_hashed: 0,
            picture_fingerprint: None,
            own_bytes_search: None,
            bytes_its_parts_carry: BytesPartsCarry::default(),
            objects_its_search_found: Vec::new(),
            objects_scanned_where_they_start: Vec::new(),
            fragments_of_what_its_parts_scanned: BTreeSet::new(),
            place: None,
            program_executable: ProgramExecutable::NotRead,
        }
    }

    pub(crate) fn verdict(&self) -> Verdict {
        if self.trusted {
            Verdict::Trusted
        } else {
            self.evidence.verdict()
        }
    }

    pub(crate) fn digests(&mut self, need: DigestNeed) -> Result<ObjectDigests, InputError> {
        let missing = self.digests.missing_from(need);
        if !missing.is_empty() {
            self.digests =
                self.digests
                    .joined_with(digests_of(&self.bytes, missing, self.bytes.work())?);
        }
        Ok(self.digests)
    }

    fn trust(&mut self) {
        self.trusted = true;
        self.evidence.clear();
    }
}

pub(crate) struct Layers<'o> {
    top_level: Layer<'o>,
    nested: Vec<Layer<'o>>,
    pushed: u64,
    popped_producers: Vec<ReleasedLater<'o>>,
}

impl<'o> Layers<'o> {
    pub(crate) fn with_top_level(bytes: &'o dyn ObjectBytes, work: WorkMeter) -> Self {
        Self {
            top_level: Layer::new(
                LayerId(0),
                None,
                Arrival::TopLevel,
                Object::of_the_scanned_file(bytes, work),
            ),
            nested: Vec::new(),
            pushed: 0,
            popped_producers: Vec::new(),
        }
    }

    pub(crate) fn top_level(&self) -> &Layer<'o> {
        &self.top_level
    }

    pub(crate) fn current(&self) -> &Layer<'o> {
        self.nested.last().unwrap_or(&self.top_level)
    }

    pub(crate) fn current_mut(&mut self) -> &mut Layer<'o> {
        self.nested.last_mut().unwrap_or(&mut self.top_level)
    }

    pub(crate) fn push(&mut self, arrival: Arrival, bytes: Object<'o>) {
        self.pushed = self.pushed.saturating_add(1);
        let child = Layer::new(LayerId(self.pushed), Some(self.current()), arrival, bytes);
        self.nested.push(child);
    }

    pub(crate) fn push_in_its_place(
        &mut self,
        arrival: Arrival,
        bytes: Object<'o>,
        place: Rc<PlaceInTheTree>,
    ) {
        self.pushed = self.pushed.saturating_add(1);
        let mut child = Layer::new(LayerId(self.pushed), None, arrival, bytes);
        child.parent = Some(place.parent);
        child.depth = place.parent_depth.saturating_add(1);
        child.place = Some(place);
        self.nested.push(child);
    }

    pub(crate) fn pop(&mut self) -> Option<Layer<'o>> {
        let mut popped = self.nested.pop()?;
        if !popped.trusted && popped.evidence.alerts_recorded() > 0 {
            let evidence = std::mem::take(&mut popped.evidence);
            self.current_mut().evidence.merge(evidence);
        }
        if popped.arrival.gives_the_layer_bytes_of_its_own() {
            popped.bytes.release_reading_state();
            self.keep_to_release_later(&popped.bytes);
        }
        Some(popped)
    }

    fn keep_to_release_later(&mut self, bytes: &Object<'o>) {
        let Some(producer) = bytes.released_later() else {
            return;
        };
        if self.popped_producers.len() == self.popped_producers.capacity() {
            self.popped_producers.retain(ReleasedLater::is_still_held);
        }
        self.popped_producers.push(producer);
    }

    pub(crate) fn release_every_popped_reading_state(&self) {
        for popped in &self.popped_producers {
            popped.release_if_still_held();
        }
    }

    pub(crate) fn within_a_fragment(&self) -> bool {
        let chain = self.chain();
        chain.place().is_some_and(|place| place.within_a_fragment)
            || chain.objects_up().any(|layer| {
                layer.arrival == Arrival::Embedded(Embedding::FragmentOfAnObjectAPartScanned)
            })
    }

    pub(crate) fn place_of_a_child(&self) -> PlaceInTheTree {
        let current = self.current();
        let chain = self.chain();
        PlaceInTheTree {
            parent: current.id,
            parent_depth: current.depth,
            nearest_object: self.nearest_object(),
            kinds_above: chain.object_kinds_up().collect(),
            within_a_fragment: self.within_a_fragment(),
        }
    }

    pub(crate) fn nearest_object(&self) -> LayerId {
        let (nearest, _) = self.nearest_object_and_its_parent();
        nearest
    }

    pub(crate) fn sighting_from(&self, levels_up: usize, sight: Sight) -> Sighting {
        let kept = self.nested.len().saturating_sub(levels_up);
        let chain = Chain {
            top_level: &self.top_level,
            nested: self.nested.get(..kept).unwrap_or(&[]),
        };
        let here = chain.nested.last().unwrap_or(&self.top_level);
        let (object, parent) = chain.nearest_object_and_its_parent();
        let mut kinds = chain.object_kinds_up();
        let within = kinds.next().unwrap_or(ObjectKind::Untyped);
        Sighting {
            object,
            parent,
            depth: here.depth,
            ancestors: kinds.collect(),
            within,
            kind: here.kind.unwrap_or(ObjectKind::Untyped),
            sight,
        }
    }

    pub(crate) fn nearest_object_and_its_parent(&self) -> (LayerId, Option<LayerId>) {
        self.chain().nearest_object_and_its_parent()
    }

    pub(crate) fn ancestor_kinds(&self) -> Vec<ObjectKind> {
        self.chain().object_kinds_up().skip(1).collect()
    }

    pub(crate) fn each_from_the_current_up(&mut self) -> impl Iterator<Item = &mut Layer<'o>> {
        let placed_at = self.chain().placed_at();
        let top_level = placed_at.is_none().then_some(&mut self.top_level);
        self.nested
            .get_mut(placed_at.unwrap_or(0)..)
            .unwrap_or_default()
            .iter_mut()
            .rev()
            .chain(top_level)
    }

    fn chain(&self) -> Chain<'_, 'o> {
        Chain {
            top_level: &self.top_level,
            nested: &self.nested,
        }
    }

    pub(crate) fn trust_the_current_by_its_signature(&mut self) {
        let current = self.current_mut();
        current.trust();
        current.trusted_by_its_signature = true;
    }

    pub(crate) fn trust_each_from_the_current_up_to(&mut self, highest: LayerId) {
        for layer in self.each_from_the_current_up() {
            layer.trust();
            if layer.id == highest {
                break;
            }
        }
    }

    pub(crate) fn mark_each_from_the_current_up_not_to_be_cached(&mut self) {
        for layer in self.each_from_the_current_up() {
            layer.do_not_cache = true;
        }
    }
}

struct Chain<'a, 'o> {
    top_level: &'a Layer<'o>,
    nested: &'a [Layer<'o>],
}

impl<'a, 'o> Chain<'a, 'o> {
    fn nearest_object_and_its_parent(&self) -> (LayerId, Option<LayerId>) {
        let above = self.place().map(|place| place.nearest_object);
        let mut objects = self.objects_up().map(|layer| layer.id).chain(above);
        let nearest = objects.next().unwrap_or(self.top_level.id);
        (nearest, objects.next())
    }

    fn object_kinds_up(&self) -> impl Iterator<Item = ObjectKind> + use<'a, 'o> {
        let above = self
            .place()
            .into_iter()
            .flat_map(|place| place.kinds_above.iter().copied());
        self.objects_up()
            .map(|layer| layer.kind.unwrap_or(ObjectKind::Untyped))
            .chain(above)
    }

    fn objects_up(&self) -> impl Iterator<Item = &'a Layer<'o>> + use<'a, 'o> {
        let placed_at = self.placed_at();
        let top_level = placed_at.is_none().then_some(self.top_level);
        self.nested
            .get(placed_at.unwrap_or(0)..)
            .unwrap_or_default()
            .iter()
            .rev()
            .chain(top_level)
            .filter(|layer| !matches!(layer.arrival, Arrival::View | Arrival::NormalisedPart))
    }

    fn placed_at(&self) -> Option<usize> {
        self.nested.iter().rposition(|layer| layer.place.is_some())
    }

    fn place(&self) -> Option<&'a PlaceInTheTree> {
        self.placed_at()
            .and_then(|at| self.nested.get(at))
            .and_then(|layer| layer.place.as_deref())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const FILE: &[u8] = b"a file";

    fn within_a_fragment_where_an_object_waits(embedding: Embedding) -> bool {
        let object = Object::borrowed(&FILE, WorkMeter::unlimited());
        let mut layers = Layers::with_top_level(&FILE, WorkMeter::unlimited());
        layers.push(Arrival::Embedded(embedding), object.clone());
        layers.push(Arrival::Part, object.clone());
        let place = Rc::new(layers.place_of_a_child());
        layers.pop();
        layers.pop();
        assert!(!layers.within_a_fragment());
        layers.push_in_its_place(Arrival::Part, object, place);
        layers.within_a_fragment()
    }

    #[test]
    fn an_object_that_waited_lies_within_the_fragment_it_was_found_in() {
        assert!(within_a_fragment_where_an_object_waits(
            Embedding::FragmentOfAnObjectAPartScanned
        ));
        assert!(!within_a_fragment_where_an_object_waits(
            Embedding::ObjectOfItsOwn
        ));
    }
}
