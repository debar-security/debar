use std::cell::{Cell, RefCell};
use std::ops::ControlFlow;
use std::pin::pin;
use std::task::{Context, Poll, Waker};

use debar_image::{InPlaceAutomaton, LazyExpression};
use debar_platform::input::InputError;
use regex_automata::Anchored;
use regex_automata::dfa::Automaton as _;
use regex_automata::hybrid::LazyStateID;
use regex_automata::hybrid::dfa::DFA;
use regex_automata::util::primitives::StateID;
use regex_automata::util::start;

use crate::backtracking_search::SubjectBytes;
use crate::expression_threads::{StepsShared, ThreadSearch};
use crate::measured_cache::{MeasuredCache, StateReached};
use crate::searched_work::SearchedWork;
use crate::ways_in_turn::{Search, WaysInTurn};
use crate::whole_object::{ObjectPages, PAGE_LENGTH, PagedSubject};
use crate::work_meter::{ExpressionWork, StepsWalked, Walked, WorkMeter};

#[derive(Debug)]
pub(crate) enum ExpressionSearchFailure {
    Unsearchable,
    Input(InputError),
}

impl From<InputError> for ExpressionSearchFailure {
    fn from(error: InputError) -> Self {
        Self::Input(error)
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Reached {
    Searching,
    Match,
    Dead,
    Quit,
}

pub(crate) trait SearchedBytes {
    fn length(&self) -> usize;

    fn byte(&mut self, at: usize) -> Result<Option<u8>, InputError>;

    fn visit_forward(
        &mut self,
        from: usize,
        visit: impl FnMut(&[u8]) -> ControlFlow<()>,
    ) -> Result<(), InputError>;

    fn visit_backward(
        &mut self,
        from: usize,
        to: usize,
        visit: impl FnMut(&[u8]) -> ControlFlow<()>,
    ) -> Result<(), InputError>;
}

impl SearchedBytes for PagedSubject<'_, '_> {
    fn length(&self) -> usize {
        SubjectBytes::length(self)
    }

    fn byte(&mut self, at: usize) -> Result<Option<u8>, InputError> {
        let byte = SubjectBytes::byte(self, at);
        if byte.is_none() {
            self.take_failure()?;
        }
        Ok(byte)
    }

    fn visit_forward(
        &mut self,
        from: usize,
        visit: impl FnMut(&[u8]) -> ControlFlow<()>,
    ) -> Result<(), InputError> {
        PagedSubject::visit_forward(self, from, visit)
    }

    fn visit_backward(
        &mut self,
        from: usize,
        to: usize,
        visit: impl FnMut(&[u8]) -> ControlFlow<()>,
    ) -> Result<(), InputError> {
        PagedSubject::visit_backward(self, from, to, visit)
    }
}

const HELD_BYTES_BETWEEN_TURNS: usize = 32 * 1024;

pub(crate) struct HeldSubject<'h>(pub &'h [u8]);

pub(crate) struct HeldInTurn<'h>(pub &'h [u8]);

trait HeldBytes {
    const BETWEEN_CHARGES: usize;

    fn held(&self) -> &[u8];
}

impl HeldBytes for HeldSubject<'_> {
    const BETWEEN_CHARGES: usize = PAGE_LENGTH;

    fn held(&self) -> &[u8] {
        self.0
    }
}

impl HeldBytes for HeldInTurn<'_> {
    const BETWEEN_CHARGES: usize = HELD_BYTES_BETWEEN_TURNS;

    fn held(&self) -> &[u8] {
        self.0
    }
}

impl<H: HeldBytes> SearchedBytes for H {
    fn length(&self) -> usize {
        self.held().len()
    }

    fn byte(&mut self, at: usize) -> Result<Option<u8>, InputError> {
        Ok(self.held().get(at).copied())
    }

    fn visit_forward(
        &mut self,
        from: usize,
        mut visit: impl FnMut(&[u8]) -> ControlFlow<()>,
    ) -> Result<(), InputError> {
        for bytes in self
            .held()
            .get(from..)
            .unwrap_or_default()
            .chunks(H::BETWEEN_CHARGES)
        {
            if visit(bytes).is_break() {
                break;
            }
        }
        Ok(())
    }

    fn visit_backward(
        &mut self,
        from: usize,
        to: usize,
        mut visit: impl FnMut(&[u8]) -> ControlFlow<()>,
    ) -> Result<(), InputError> {
        for bytes in self
            .held()
            .get(from..to.min(self.held().len()))
            .unwrap_or_default()
            .rchunks(H::BETWEEN_CHARGES)
        {
            if visit(bytes).is_break() {
                break;
            }
        }
        Ok(())
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum SearchedFor {
    WhereTheMatchEnds,
    AnyMatch,
}

trait Stepping {
    type State: Copy;

    const WALKED_AS: fn(StepsWalked) -> Walked;

    fn refusal(&mut self) -> Option<InputError> {
        None
    }

    fn start(&mut self, look_behind: Option<u8>, anchored: Anchored) -> Option<Self::State>;

    fn next(&mut self, state: Self::State, byte: u8) -> Option<Self::State>;

    #[inline]
    fn steps_to_a_special_state(
        &mut self,
        from: Self::State,
        byte_after: impl Fn(usize) -> Option<u8>,
    ) -> Option<(usize, Self::State)> {
        let mut state = from;
        let mut stepped = 0usize;
        while let Some(byte) = byte_after(stepped) {
            state = self.next(state, byte)?;
            stepped = stepped.saturating_add(1);
            if self.is_special(state) {
                break;
            }
        }
        Some((stepped, state))
    }

    fn end_of_input(&mut self, state: Self::State) -> Option<Self::State>;

    fn is_special(&self, state: Self::State) -> bool;

    fn reached(&self, state: Self::State) -> Reached;

    fn leaving_bytes(&self, state: Self::State) -> &[u8];
}

struct InPlaceStepping<'a, 'm>(&'a InPlaceAutomaton<'m>);

impl Stepping for InPlaceStepping<'_, '_> {
    type State = StateID;

    const WALKED_AS: fn(StepsWalked) -> Walked = Walked::InPlace;

    fn start(&mut self, look_behind: Option<u8>, anchored: Anchored) -> Option<StateID> {
        self.0
            .start_state(
                &start::Config::new()
                    .look_behind(look_behind)
                    .anchored(anchored),
            )
            .ok()
    }

    #[inline]
    fn next(&mut self, state: StateID, byte: u8) -> Option<StateID> {
        Some(self.0.next_state(state, byte))
    }

    fn end_of_input(&mut self, state: StateID) -> Option<StateID> {
        Some(self.0.next_eoi_state(state))
    }

    #[inline]
    fn is_special(&self, state: StateID) -> bool {
        self.0.is_special_state(state)
    }

    fn reached(&self, state: StateID) -> Reached {
        if self.0.is_match_state(state) {
            Reached::Match
        } else if self.0.is_dead_state(state) {
            Reached::Dead
        } else if self.0.is_quit_state(state) {
            Reached::Quit
        } else {
            Reached::Searching
        }
    }

    fn leaving_bytes(&self, state: StateID) -> &[u8] {
        if self.0.is_accel_state(state) && !self.0.is_match_state(state) {
            self.0.accelerator(state)
        } else {
            &[]
        }
    }
}

struct LazyStepping<'a, 'w> {
    automaton: &'a DFA,
    cache: &'a mut MeasuredCache,
    searched: &'a SearchedWork<'w>,
    refused: Option<InputError>,
    threads_wait: Option<&'a Cell<bool>>,
}

impl<'a, 'w> LazyStepping<'a, 'w> {
    fn charging(
        automaton: &'a DFA,
        cache: &'a mut MeasuredCache,
        searched: &'a SearchedWork<'w>,
    ) -> Self {
        Self {
            automaton,
            cache,
            searched,
            refused: None,
            threads_wait: None,
        }
    }

    fn telling(self, threads_wait: &'a Cell<bool>) -> Self {
        Self {
            threads_wait: Some(threads_wait),
            ..self
        }
    }

    fn once_charged(&mut self, reached: Option<StateReached>) -> Option<LazyStateID> {
        let reached = reached?;
        if self.cache.costs_more_than_threads()
            && let Some(told) = self.threads_wait
            && told.replace(false)
        {
            self.searched.turn_ends_here();
        }
        if let Some(made) = reached.made {
            self.refused = self
                .searched
                .expression_worked(ExpressionWork::StateMade(made))
                .err();
        }
        self.refused.is_none().then_some(reached.state)
    }
}

impl Stepping for LazyStepping<'_, '_> {
    type State = LazyStateID;

    const WALKED_AS: fn(StepsWalked) -> Walked = Walked::Lazily;

    fn refusal(&mut self) -> Option<InputError> {
        self.refused.take()
    }

    fn start(&mut self, look_behind: Option<u8>, anchored: Anchored) -> Option<LazyStateID> {
        self.refused = self
            .searched
            .expression_worked(ExpressionWork::LazySearchStarted)
            .err();
        if self.refused.is_some() {
            return None;
        }
        let reached = self.cache.start(
            self.automaton,
            &start::Config::new()
                .look_behind(look_behind)
                .anchored(anchored),
        );
        self.once_charged(reached)
    }

    fn next(&mut self, state: LazyStateID, byte: u8) -> Option<LazyStateID> {
        if let Some(next) = self.cache.known_next(self.automaton, state, byte) {
            return Some(next);
        }
        let reached = self.cache.next(self.automaton, state, byte);
        self.once_charged(reached)
    }

    #[inline]
    fn steps_to_a_special_state(
        &mut self,
        from: LazyStateID,
        byte_after: impl Fn(usize) -> Option<u8>,
    ) -> Option<(usize, LazyStateID)> {
        let mut state = from;
        let mut stepped = 0usize;
        loop {
            let known;
            (known, state) = self.cache.known_steps(self.automaton, state, |ahead| {
                byte_after(stepped.saturating_add(ahead))
            });
            stepped = stepped.saturating_add(known);
            let Some(byte) = byte_after(stepped) else {
                return Some((stepped, state));
            };
            state = self.next(state, byte)?;
            stepped = stepped.saturating_add(1);
            if state.is_tagged() || self.searched.turn_is_over() {
                return Some((stepped, state));
            }
        }
    }

    fn end_of_input(&mut self, state: LazyStateID) -> Option<LazyStateID> {
        let reached = self.cache.end_of_input(self.automaton, state);
        self.once_charged(reached)
    }

    fn is_special(&self, state: LazyStateID) -> bool {
        state.is_tagged()
    }

    fn reached(&self, state: LazyStateID) -> Reached {
        if state.is_match() {
            Reached::Match
        } else if state.is_dead() {
            Reached::Dead
        } else if state.is_quit() || state.is_unknown() {
            Reached::Quit
        } else {
            Reached::Searching
        }
    }

    fn leaving_bytes(&self, _state: LazyStateID) -> &[u8] {
        &[]
    }
}

pub(crate) fn without_turns<T>(
    search: impl Future<Output = Result<T, ExpressionSearchFailure>>,
) -> Result<T, ExpressionSearchFailure> {
    match pin!(search).poll(&mut Context::from_waker(Waker::noop())) {
        Poll::Ready(found) => found,
        Poll::Pending => Err(ExpressionSearchFailure::Unsearchable),
    }
}

pub(crate) fn first_end_in_place(
    forward: &InPlaceAutomaton<'_>,
    subject: &mut impl SearchedBytes,
    from: usize,
    anchored: Anchored,
    searched: &SearchedWork<'_>,
) -> Result<Option<usize>, ExpressionSearchFailure> {
    without_turns(match_end(
        &mut InPlaceStepping(forward),
        subject,
        from,
        anchored,
        SearchedFor::WhereTheMatchEnds,
        searched,
    ))
}

pub(crate) fn starts_where_it_is_searched_from(
    forward: &InPlaceAutomaton<'_>,
    anchored: Anchored,
    from: usize,
    end: usize,
) -> bool {
    end == from || anchored == Anchored::Yes || forward.is_always_start_anchored()
}

pub(crate) fn start_of_the_match_ending_at(
    reverse: &InPlaceAutomaton<'_>,
    subject: &mut impl SearchedBytes,
    from: usize,
    end: usize,
    searched: &SearchedWork<'_>,
) -> Result<usize, ExpressionSearchFailure> {
    without_turns(match_start(
        &mut InPlaceStepping(reverse),
        subject,
        from,
        end,
        searched,
    ))?
    .ok_or(ExpressionSearchFailure::Unsearchable)
}

pub(crate) fn ends_only_at_the_end(expression: &LazyExpression) -> bool {
    expression.reverse().get_nfa().is_always_start_anchored()
}

async fn search_lazily(
    expression: &LazyExpression,
    (forward, reverse): (&mut MeasuredCache, &mut MeasuredCache),
    subject: &mut impl SearchedBytes,
    from: usize,
    anchored: Anchored,
    (searched, threads_wait): (&SearchedWork<'_>, &Cell<bool>),
) -> Result<FirstMatch, ExpressionSearchFailure> {
    forward.search_begun();
    reverse.search_begun();
    if forward.gave_up() || reverse.gave_up() {
        threads_wait.set(false);
        return Ok(FirstMatch::NotKnown);
    }
    let states = expression.forward().get_nfa();
    let anchored_at_from = anchored == Anchored::Yes || states.is_always_start_anchored();
    let mut back =
        LazyStepping::charging(expression.reverse(), reverse, searched).telling(threads_wait);
    if !anchored_at_from && ends_only_at_the_end(expression) {
        let end = subject.length();
        let start = match_start(&mut back, subject, from, end, searched).await?;
        return Ok(FirstMatch::Known(start.map(|start| (start, end))));
    }
    search(
        &mut LazyStepping::charging(expression.forward(), forward, searched).telling(threads_wait),
        &mut back,
        anchored_at_from,
        subject,
        from,
        anchored,
        searched,
    )
    .await
    .map(FirstMatch::Known)
}

struct SubjectOfTwo<'s, 't, S>(&'s RefCell<&'t mut S>);

impl<S: SearchedBytes> SearchedBytes for SubjectOfTwo<'_, '_, S> {
    fn length(&self) -> usize {
        self.0.borrow().length()
    }

    fn byte(&mut self, at: usize) -> Result<Option<u8>, InputError> {
        self.0.borrow_mut().byte(at)
    }

    fn visit_forward(
        &mut self,
        from: usize,
        visit: impl FnMut(&[u8]) -> ControlFlow<()>,
    ) -> Result<(), InputError> {
        self.0.borrow_mut().visit_forward(from, visit)
    }

    fn visit_backward(
        &mut self,
        from: usize,
        to: usize,
        visit: impl FnMut(&[u8]) -> ControlFlow<()>,
    ) -> Result<(), InputError> {
        self.0.borrow_mut().visit_backward(from, to, visit)
    }
}

pub(crate) struct WholeSearch<'s, S> {
    pub(crate) expression: &'s LazyExpression,
    pub(crate) cache: &'s mut LazyExpressionCache,
    pub(crate) subject: &'s mut S,
    pub(crate) from: usize,
    pub(crate) anchored: Anchored,
}

impl<S: SearchedBytes> WholeSearch<'_, S> {
    pub(crate) fn beside(
        self,
        [first, second]: [Option<Search<'_>>; 2],
        [lazily_takes_part, threads_take_part]: [bool; 2],
        turns: &mut WaysInTurn,
        searched: &SearchedWork<'_>,
    ) -> Result<Option<(usize, usize)>, ExpressionSearchFailure> {
        let Self {
            expression,
            cache:
                LazyExpressionCache {
                    forward,
                    reverse,
                    threads,
                    steps,
                },
            subject,
            from,
            anchored,
        } = self;
        let subject = RefCell::new(subject);
        let (mut for_states, mut for_threads) = (SubjectOfTwo(&subject), SubjectOfTwo(&subject));
        let alone = first.is_none() && second.is_none();
        let threads_wait = Cell::new(lazily_takes_part && alone);
        let lazily: Search<'_> = pin!(search_lazily(
            expression,
            (forward, reverse),
            &mut for_states,
            from,
            anchored,
            (searched, &threads_wait),
        ));
        let by_threads: Search<'_> = pin!(async {
            threads_of(threads, steps, expression)
                .search(
                    &mut for_threads,
                    from,
                    anchored,
                    SearchedFor::WhereTheMatchEnds,
                    searched,
                )
                .await
                .map(FirstMatch::Known)
        });
        turns.first_to_answer(
            [
                first.map(|search| -> Search<'_> { search }),
                second.map(|search| -> Search<'_> { search }),
                lazily_takes_part.then_some(lazily),
                threads_take_part.then_some(by_threads),
            ],
            &threads_wait,
            searched,
        )
    }
}

fn threads_of<'c>(
    threads: &'c mut Option<ThreadSearch>,
    steps: &StepsShared,
    expression: &LazyExpression,
) -> &'c mut ThreadSearch {
    threads.get_or_insert_with(|| ThreadSearch::sharing(steps, expression.forward().get_nfa()))
}

impl OneStartCache {
    pub(crate) fn sharing(steps: &StepsShared) -> Self {
        Self {
            steps: steps.clone(),
            ..Self::default()
        }
    }
}

#[derive(Default)]
pub(crate) struct OneStartCache {
    lazily: Option<MeasuredCache>,
    threads: Option<ThreadSearch>,
    steps: StepsShared,
}

pub(crate) async fn end_of_the_match_starting_at(
    expression: &LazyExpression,
    cache: &mut OneStartCache,
    subject: &mut impl SearchedBytes,
    from: usize,
    searched: &SearchedWork<'_>,
) -> Result<Option<usize>, ExpressionSearchFailure> {
    let lazily = cache
        .lazily
        .get_or_insert_with(|| MeasuredCache::of(expression.forward()));
    lazily.search_begun();
    if !lazily.gave_up() {
        let end = match_end(
            &mut LazyStepping::charging(expression.forward(), lazily, searched),
            subject,
            from,
            Anchored::Yes,
            SearchedFor::WhereTheMatchEnds,
            searched,
        )
        .await;
        if !lazily.gave_up() {
            return end;
        }
    }
    let found = threads_of(&mut cache.threads, &cache.steps, expression)
        .search(
            subject,
            from,
            Anchored::Yes,
            SearchedFor::WhereTheMatchEnds,
            searched,
        )
        .await?;
    Ok(found.map(|(_, end)| end))
}

pub(crate) async fn start_furthest_back_from(
    before: &DFA,
    cache: &mut MeasuredCache,
    subject: &mut impl SearchedBytes,
    (from, end): (usize, usize),
    searched: &SearchedWork<'_>,
) -> Result<Option<usize>, ExpressionSearchFailure> {
    let mut reverse = LazyStepping::charging(before, cache, searched);
    match_start(&mut reverse, subject, from, end, searched).await
}

pub(crate) fn matches_in_place(
    forward: &InPlaceAutomaton<'_>,
    subject: &mut impl SearchedBytes,
    from: usize,
    anchored: Anchored,
    searched: &SearchedWork<'_>,
) -> Result<bool, ExpressionSearchFailure> {
    let end = without_turns(match_end(
        &mut InPlaceStepping(forward),
        subject,
        from,
        anchored,
        SearchedFor::AnyMatch,
        searched,
    ))?;
    Ok(end.is_some())
}

pub(crate) fn matches_lazily(
    expression: &DFA,
    subject: &mut impl SearchedBytes,
    searched: &SearchedWork<'_>,
) -> Result<bool, ExpressionSearchFailure> {
    matches_lazily_again(
        expression,
        &mut MeasuredCache::that_goes_on(expression),
        subject,
        searched,
    )
}

pub(crate) fn matches_lazily_again(
    expression: &DFA,
    cache: &mut MeasuredCache,
    subject: &mut impl SearchedBytes,
    searched: &SearchedWork<'_>,
) -> Result<bool, ExpressionSearchFailure> {
    let subject = RefCell::new(subject);
    let (mut for_states, mut for_threads) = (SubjectOfTwo(&subject), SubjectOfTwo(&subject));
    let threads_wait = Cell::new(true);
    let whether = |end: Option<usize>| FirstMatch::Known(end.map(|end| (0, end)));
    let lazily: Search<'_> = pin!(async {
        if cache.gave_up() {
            threads_wait.set(false);
            return Ok(FirstMatch::NotKnown);
        }
        match_end(
            &mut LazyStepping::charging(expression, cache, searched).telling(&threads_wait),
            &mut for_states,
            0,
            Anchored::No,
            SearchedFor::AnyMatch,
            searched,
        )
        .await
        .map(whether)
    });
    let by_threads: Search<'_> = pin!(async {
        ThreadSearch::of(expression.get_nfa())
            .search(
                &mut for_threads,
                0,
                Anchored::No,
                SearchedFor::AnyMatch,
                searched,
            )
            .await
            .map(FirstMatch::Known)
    });
    let found = WaysInTurn::through_pages().first_to_answer(
        [None, None, Some(lazily), Some(by_threads)],
        &threads_wait,
        searched,
    )?;
    Ok(found.is_some())
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum FirstMatch {
    Known(Option<(usize, usize)>),
    NotKnown,
}

pub(crate) struct LazyExpressionCache {
    forward: MeasuredCache,
    reverse: MeasuredCache,
    threads: Option<ThreadSearch>,
    steps: StepsShared,
}

impl LazyExpressionCache {
    pub(crate) fn of(expression: &LazyExpression, steps: &StepsShared) -> Self {
        Self {
            forward: MeasuredCache::that_goes_on(expression.forward()),
            reverse: MeasuredCache::that_goes_on(expression.reverse()),
            threads: None,
            steps: steps.clone(),
        }
    }
}

async fn search<F: Stepping, R: Stepping>(
    forward: &mut F,
    reverse: &mut R,
    anchored_at_from: bool,
    subject: &mut impl SearchedBytes,
    from: usize,
    anchored: Anchored,
    searched: &SearchedWork<'_>,
) -> Result<Option<(usize, usize)>, ExpressionSearchFailure> {
    let end = match_end(
        forward,
        subject,
        from,
        anchored,
        SearchedFor::WhereTheMatchEnds,
        searched,
    )
    .await?;
    match_from_its_end(reverse, anchored_at_from, subject, from, end, searched).await
}

async fn match_from_its_end<R: Stepping>(
    reverse: &mut R,
    anchored_at_from: bool,
    subject: &mut impl SearchedBytes,
    from: usize,
    end: Option<usize>,
    searched: &SearchedWork<'_>,
) -> Result<Option<(usize, usize)>, ExpressionSearchFailure> {
    let Some(end) = end else {
        return Ok(None);
    };
    if end == from || anchored_at_from {
        return Ok(Some((from, end)));
    }
    let start = match_start(reverse, subject, from, end, searched)
        .await?
        .ok_or(ExpressionSearchFailure::Unsearchable)?;
    Ok(Some((start, end)))
}

async fn match_end<F: Stepping>(
    forward: &mut F,
    subject: &mut impl SearchedBytes,
    from: usize,
    anchored: Anchored,
    searched_for: SearchedFor,
    searched: &SearchedWork<'_>,
) -> Result<Option<usize>, ExpressionSearchFailure> {
    if from > subject.length() {
        return Ok(None);
    }
    let look_behind = match from.checked_sub(1) {
        Some(before) => subject.byte(before)?,
        None => None,
    };
    let mut scan = ForwardScan::starting(forward, look_behind, from, anchored, searched_for)?;
    let mut refused = None;
    loop {
        let mut paused = false;
        subject.visit_forward(scan.at, |bytes| {
            let before = scan.at;
            let fed = scan.feed(forward, bytes);
            let walked = scan.walked_since_last_asked::<F>();
            charged_once_walked(
                searched,
                scan.at.saturating_sub(before),
                walked,
                &mut refused,
            )?;
            fed?;
            paused = searched.turn_is_over();
            if paused {
                ControlFlow::Break(())
            } else {
                ControlFlow::Continue(())
            }
        })?;
        if let Some(refusal) = refused.take().or_else(|| forward.refusal()) {
            return Err(ExpressionSearchFailure::Input(refusal));
        }
        if !paused {
            break;
        }
        searched.next_turn().await;
    }
    scan.finish(forward, subject.length())
}

fn charged_once_walked(
    searched: &SearchedWork<'_>,
    bytes: usize,
    walked: Walked,
    refused: &mut Option<InputError>,
) -> ControlFlow<()> {
    match searched.walked(bytes, walked) {
        Ok(()) => ControlFlow::Continue(()),
        Err(refusal) => {
            *refused = Some(refusal);
            ControlFlow::Break(())
        }
    }
}

fn reached_by<S: Stepping>(
    automaton: &mut S,
    step: impl FnOnce(&mut S) -> Option<S::State>,
) -> Result<S::State, ExpressionSearchFailure> {
    step(automaton).ok_or_else(|| {
        automaton.refusal().map_or(
            ExpressionSearchFailure::Unsearchable,
            ExpressionSearchFailure::Input,
        )
    })
}

struct ForwardScan<State> {
    state: State,
    found: Option<usize>,
    at: usize,
    stopped: Reached,
    stepped: u64,
    leaps: u64,
    stops: u64,
    searched_for: SearchedFor,
}

impl<State: Copy> ForwardScan<State> {
    fn starting<F: Stepping<State = State>>(
        forward: &mut F,
        look_behind: Option<u8>,
        from: usize,
        anchored: Anchored,
        searched_for: SearchedFor,
    ) -> Result<Self, ExpressionSearchFailure> {
        Ok(Self {
            state: reached_by(forward, |forward| forward.start(look_behind, anchored))?,
            found: None,
            at: from,
            stopped: Reached::Searching,
            stepped: 0,
            leaps: 0,
            stops: 0,
            searched_for,
        })
    }

    fn walked_since_last_asked<F: Stepping<State = State>>(&mut self) -> Walked {
        F::WALKED_AS(StepsWalked {
            stepped: std::mem::take(&mut self.stepped),
            leaps: std::mem::take(&mut self.leaps),
            stops: std::mem::take(&mut self.stops),
        })
    }

    fn is_stopped(&self) -> bool {
        self.stopped != Reached::Searching
    }

    fn feed<F: Stepping<State = State>>(
        &mut self,
        forward: &mut F,
        bytes: &[u8],
    ) -> ControlFlow<()> {
        let mut passed = 0usize;
        let mut leapt = 0usize;
        while let Some(ahead) = bytes.get(passed..).filter(|ahead| !ahead.is_empty()) {
            let Some((stepped, state)) =
                forward.steps_to_a_special_state(self.state, |after| ahead.get(after).copied())
            else {
                self.stopped = Reached::Quit;
                passed = passed.saturating_add(1);
                break;
            };
            self.state = state;
            passed = passed.saturating_add(stepped);
            if !forward.is_special(state) {
                break;
            }
            self.stops = self.stops.saturating_add(1);
            match forward.reached(state) {
                Reached::Match => {
                    self.found = Some(self.at.saturating_add(passed).saturating_sub(1));
                    if self.searched_for == SearchedFor::AnyMatch {
                        self.stopped = Reached::Match;
                        break;
                    }
                }
                Reached::Searching => {
                    let leaving = forward.leaving_bytes(state);
                    if !leaving.is_empty() {
                        let over = bytes_before_one_of(leaving, bytes.get(passed..).unwrap_or(&[]));
                        self.leaps = self.leaps.saturating_add(1);
                        leapt = leapt.saturating_add(over);
                        passed = passed.saturating_add(over);
                    }
                }
                ended @ (Reached::Dead | Reached::Quit) => {
                    self.stopped = ended;
                    break;
                }
            }
        }
        self.at = self.at.saturating_add(passed);
        self.stepped = self
            .stepped
            .saturating_add(u64::try_from(passed.saturating_sub(leapt)).unwrap_or(u64::MAX));
        if self.is_stopped() {
            ControlFlow::Break(())
        } else {
            ControlFlow::Continue(())
        }
    }

    fn finish<F: Stepping<State = State>>(
        mut self,
        forward: &mut F,
        subject_length: usize,
    ) -> Result<Option<usize>, ExpressionSearchFailure> {
        match self.stopped {
            Reached::Dead | Reached::Match => return Ok(self.found),
            Reached::Quit => return Err(ExpressionSearchFailure::Unsearchable),
            Reached::Searching => {}
        }
        if self.at < subject_length {
            return Err(ExpressionSearchFailure::Unsearchable);
        }
        self.state = reached_by(forward, |forward| forward.end_of_input(self.state))?;
        if forward.reached(self.state) == Reached::Match {
            self.found = Some(self.at);
        }
        Ok(self.found)
    }
}

pub(crate) struct SharedSearch<'a, 'm> {
    pub forward: &'a InPlaceAutomaton<'m>,
    pub subject_start: usize,
    pub subject_end: usize,
    pub anchored: Anchored,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum FirstMatchEnd {
    Unknown,
    Known {
        end: Option<usize>,
        searched_bytes: u64,
    },
}

pub(crate) fn first_match_ends_sharing_one_read(
    pages: &mut ObjectPages<'_>,
    searches: &[SharedSearch<'_, '_>],
    work: &WorkMeter,
) -> Result<Vec<FirstMatchEnd>, InputError> {
    let mut object = pages.subject(0, u64::MAX);
    let mut scans: Vec<_> = searches
        .iter()
        .map(|search| {
            ForwardScan::starting(
                &mut InPlaceStepping(search.forward),
                None,
                0,
                search.anchored,
                SearchedFor::WhereTheMatchEnds,
            )
            .ok()
        })
        .collect();
    let from = searches
        .iter()
        .map(|search| search.subject_start)
        .min()
        .unwrap_or(0);
    let mut charged_per_search: Vec<SearchedWork<'_>> = searches
        .iter()
        .map(|_| SearchedWork::charging(work))
        .collect();
    let mut at = from;
    let mut refused = None;
    object.visit_forward(from, |bytes| {
        let bytes_end = at.saturating_add(bytes.len());
        let mut searching = false;
        for ((search, scan), searched) in searches
            .iter()
            .zip(scans.iter_mut())
            .zip(charged_per_search.iter_mut())
        {
            let Some(scan) = scan.as_mut().filter(|scan| !scan.is_stopped()) else {
                continue;
            };
            let first = search.subject_start.max(at);
            let last = search.subject_end.min(bytes_end);
            let fed = bytes
                .get(first.saturating_sub(at)..last.saturating_sub(at))
                .unwrap_or_default();
            if fed.is_empty() {
                searching |= search.subject_end > bytes_end;
                continue;
            }
            let before = scan.at;
            let stopped = scan
                .feed(&mut InPlaceStepping(search.forward), fed)
                .is_break();
            let walked = scan.walked_since_last_asked::<InPlaceStepping<'_, '_>>();
            charged_once_walked(
                searched,
                scan.at.saturating_sub(before),
                walked,
                &mut refused,
            )?;
            if stopped {
                continue;
            }
            searching |= search.subject_end > bytes_end;
        }
        at = bytes_end;
        if searching {
            ControlFlow::Continue(())
        } else {
            ControlFlow::Break(())
        }
    })?;
    if let Some(refusal) = refused {
        return Err(refusal);
    }
    Ok(searches
        .iter()
        .zip(scans)
        .zip(charged_per_search)
        .map(|((search, scan), searched)| {
            scan.and_then(|scan| {
                scan.finish(
                    &mut InPlaceStepping(search.forward),
                    search.subject_end.saturating_sub(search.subject_start),
                )
                .ok()
            })
            .map_or(FirstMatchEnd::Unknown, |end| FirstMatchEnd::Known {
                end,
                searched_bytes: searched.charged_bytes(),
            })
        })
        .collect())
}

fn bytes_before_one_of(leaving: &[u8], bytes: &[u8]) -> usize {
    let found = match *leaving {
        [one] => memchr::memchr(one, bytes),
        [one, two] => memchr::memchr2(one, two, bytes),
        [one, two, three] => memchr::memchr3(one, two, three, bytes),
        _ => bytes.iter().position(|byte| leaving.contains(byte)),
    };
    found.unwrap_or(bytes.len())
}

async fn match_start<R: Stepping>(
    reverse: &mut R,
    subject: &mut impl SearchedBytes,
    from: usize,
    end: usize,
    searched: &SearchedWork<'_>,
) -> Result<Option<usize>, ExpressionSearchFailure> {
    let look_behind = subject.byte(end)?;
    let mut state = reached_by(reverse, |reverse| reverse.start(look_behind, Anchored::Yes))?;
    let mut found = None;
    let mut stops = 0u64;
    let mut at = end;
    let mut stopped = Reached::Searching;
    let mut refused = None;
    loop {
        let mut paused = false;
        subject.visit_backward(from, at, |bytes| {
            let before = at;
            let mut walked = ControlFlow::Continue(());
            let mut left = bytes;
            while !left.is_empty() {
                let last = left.len().saturating_sub(1);
                let Some((taken, next)) = reverse.steps_to_a_special_state(state, |before| {
                    left.get(last.checked_sub(before)?).copied()
                }) else {
                    stopped = Reached::Quit;
                    walked = ControlFlow::Break(());
                    break;
                };
                state = next;
                at = at.saturating_sub(taken);
                left = left
                    .get(..left.len().saturating_sub(taken))
                    .unwrap_or_default();
                if reverse.is_special(state) {
                    stops = stops.saturating_add(1);
                    match reverse.reached(state) {
                        Reached::Searching => {}
                        Reached::Match => found = Some(at.saturating_add(1)),
                        ended @ (Reached::Dead | Reached::Quit) => {
                            stopped = ended;
                            walked = ControlFlow::Break(());
                            break;
                        }
                    }
                } else if !left.is_empty() {
                    break;
                }
            }
            let bytes = before.saturating_sub(at);
            let walked_back = R::WALKED_AS(StepsWalked {
                stepped: u64::try_from(bytes).unwrap_or(u64::MAX),
                leaps: 0,
                stops: std::mem::take(&mut stops),
            });
            charged_once_walked(searched, bytes, walked_back, &mut refused)?;
            walked?;
            paused = searched.turn_is_over();
            if paused {
                ControlFlow::Break(())
            } else {
                ControlFlow::Continue(())
            }
        })?;
        if let Some(refusal) = refused.take().or_else(|| reverse.refusal()) {
            return Err(ExpressionSearchFailure::Input(refusal));
        }
        if !paused {
            break;
        }
        searched.next_turn().await;
    }
    match stopped {
        Reached::Dead => return Ok(found),
        Reached::Quit => return Err(ExpressionSearchFailure::Unsearchable),
        Reached::Searching | Reached::Match => {}
    }
    if at > from {
        return Err(ExpressionSearchFailure::Unsearchable);
    }
    let before = match from.checked_sub(1) {
        Some(before) => subject.byte(before)?,
        None => None,
    };
    state = reached_by(reverse, |reverse| match before {
        Some(byte) => reverse.next(state, byte),
        None => reverse.end_of_input(state),
    })?;
    match reverse.reached(state) {
        Reached::Match => Ok(Some(from)),
        Reached::Quit => Err(ExpressionSearchFailure::Unsearchable),
        Reached::Searching | Reached::Dead => Ok(found),
    }
}

#[cfg(test)]
#[allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects,
    clippy::as_conversions,
    clippy::cast_possible_truncation
)]
mod tests {
    use debar_image::{
        BacktrackingProgram, ByteSet, CaseFolding, ExpressionTree, Greed, InPlaceAutomaton,
        LookDirection, TreeRepetition, compile_backtracking, compile_text, compile_text_lazily,
    };
    use regex_automata::dfa::regex::Regex;
    use regex_automata::dfa::{StartKind, dense};
    use regex_automata::nfa::thompson;
    use regex_automata::util::syntax;
    use regex_automata::{Anchored, Input, MatchKind, hybrid};

    use super::{
        ExpressionSearchFailure, FirstMatchEnd, HeldSubject, LazyExpressionCache, SearchedBytes,
        SearchedFor, SharedSearch, WholeSearch, first_end_in_place,
        first_match_ends_sharing_one_read, matches_lazily, start_furthest_back_from,
        start_of_the_match_ending_at, starts_where_it_is_searched_from, without_turns,
    };
    use crate::backtracking_search::{BacktrackingBounds, backtracking_search, search_subject};
    use crate::expression_threads::{StepsShared, ThreadSearch};
    use crate::searched_work::SearchedWork;
    use crate::ways_in_turn::WaysInTurn;
    use crate::whole_object::ObjectPages;
    use crate::work_meter::{ExpressionWork, WorkMeter};

    const PATTERNS: [&str; 14] = [
        "ab",
        "a+b",
        "^a",
        "b$",
        r"\bab\b",
        "(?m)^b",
        "a*",
        "(a|ab)(c|bcd)?",
        "a[^b]{2}b",
        r"\B.",
        "(?s).{3}$",
        "x?",
        "ba+$|^ab",
        r"(?m)a$\n",
    ];
    const ALPHABET: &[u8] = b"ab\n xcd\r";
    const PAGE_LENGTHS: [usize; 4] = [1, 2, 3, 7];
    const SUBJECT_STARTS: [usize; 3] = [0, 1, 4];

    struct Haystacks(u64);

    impl Haystacks {
        fn next(&mut self) -> u64 {
            self.0 ^= self.0 << 13;
            self.0 ^= self.0 >> 7;
            self.0 ^= self.0 << 17;
            self.0
        }

        fn haystack(&mut self) -> Vec<u8> {
            let length = (self.next() % 24) as usize;
            (0..length)
                .map(|_| ALPHABET[(self.next() % ALPHABET.len() as u64) as usize])
                .collect()
        }
    }

    fn found_lazily_or_by_threads(
        expression: &debar_image::LazyExpression,
        cache: &mut LazyExpressionCache,
        subject: &mut impl SearchedBytes,
        from: usize,
        anchored: Anchored,
        searched: &SearchedWork<'_>,
    ) -> Found {
        WholeSearch {
            expression,
            cache,
            subject,
            from,
            anchored,
        }
        .beside(
            [None, None],
            [true, true],
            &mut WaysInTurn::through_pages(),
            searched,
        )
    }

    type Found = Result<Option<(usize, usize)>, ExpressionSearchFailure>;

    fn search_in_place_from_its_end(
        forward: &InPlaceAutomaton<'_>,
        reverse: &InPlaceAutomaton<'_>,
        subject: &mut impl SearchedBytes,
        from: usize,
        anchored: Anchored,
        end: Option<usize>,
        searched: &SearchedWork<'_>,
    ) -> Found {
        let Some(end) = end else {
            return Ok(None);
        };
        if starts_where_it_is_searched_from(forward, anchored, from, end) {
            return Ok(Some((from, end)));
        }
        let start = start_of_the_match_ending_at(reverse, subject, from, end, searched)?;
        Ok(Some((start, end)))
    }

    fn search_in_place(
        forward: &InPlaceAutomaton<'_>,
        reverse: &InPlaceAutomaton<'_>,
        subject: &mut impl SearchedBytes,
        from: usize,
        anchored: Anchored,
        searched: &SearchedWork<'_>,
    ) -> Found {
        let end = first_end_in_place(forward, subject, from, anchored, searched)?;
        search_in_place_from_its_end(forward, reverse, subject, from, anchored, end, searched)
    }

    fn automata(pattern: &str) -> (dense::DFA<Vec<u32>>, dense::DFA<Vec<u32>>) {
        let build = |reverse: bool| {
            let config = if reverse {
                dense::Config::new()
                    .start_kind(StartKind::Anchored)
                    .match_kind(MatchKind::All)
            } else {
                dense::Config::new()
                    .start_kind(StartKind::Both)
                    .match_kind(MatchKind::LeftmostFirst)
            };
            dense::Builder::new()
                .configure(config)
                .syntax(syntax::Config::new().unicode(false).utf8(false))
                .thompson(thompson::Config::new().utf8(false).reverse(reverse))
                .build(pattern)
                .unwrap()
        };
        (build(false), build(true))
    }

    fn each_case(mut check: impl FnMut(&[u8], usize, usize, usize, Anchored)) {
        let mut haystacks = Haystacks(0x05ee_d0f9_a9e5);
        for _ in 0..60 {
            let object = haystacks.haystack();
            for subject_start in SUBJECT_STARTS {
                if subject_start > object.len() {
                    continue;
                }
                for page_length in PAGE_LENGTHS {
                    for from in 0..=object.len() - subject_start {
                        for anchored in [Anchored::No, Anchored::Yes] {
                            check(&object, subject_start, page_length, from, anchored);
                        }
                    }
                }
            }
        }
    }

    #[test]
    fn searches_sharing_one_read_find_what_each_finds_reading_alone() {
        let built: Vec<_> = PATTERNS.iter().map(|pattern| automata(pattern)).collect();
        let automata: Vec<_> = built
            .iter()
            .map(|(forward, reverse)| (forward.as_ref(), reverse.as_ref()))
            .collect();
        let mut haystacks = Haystacks(0x0bad_cafe_f00d);
        for _ in 0..200 {
            let object = haystacks.haystack();
            for page_length in PAGE_LENGTHS {
                for anchored in [Anchored::No, Anchored::Yes] {
                    let subjects: Vec<(usize, usize)> = automata
                        .iter()
                        .map(|_| {
                            let start = (haystacks.next() as usize) % (object.len() + 1);
                            let end =
                                start + (haystacks.next() as usize) % (object.len() - start + 1);
                            (start, end)
                        })
                        .collect();
                    let searches: Vec<SharedSearch<'_, '_>> = automata
                        .iter()
                        .zip(&subjects)
                        .map(|((forward, _), (start, end))| SharedSearch {
                            forward,
                            subject_start: *start,
                            subject_end: *end,
                            anchored,
                        })
                        .collect();
                    let bytes = &object.as_slice();
                    let mut pages = ObjectPages::new(bytes, page_length, 2);
                    let shared = first_match_ends_sharing_one_read(
                        &mut pages,
                        &searches,
                        &WorkMeter::unlimited(),
                    )
                    .unwrap();
                    for (((forward, reverse), (start, end)), first_end) in
                        automata.iter().zip(&subjects).zip(shared)
                    {
                        let mut alone = ObjectPages::new(bytes, page_length, 2);
                        let mut subject = alone.subject(*start as u64, *end as u64);
                        let expected = search_in_place(
                            forward,
                            reverse,
                            &mut subject,
                            0,
                            anchored,
                            &SearchedWork::charging(&WorkMeter::unlimited()),
                        )
                        .unwrap();
                        let FirstMatchEnd::Known { end: first_end, .. } = first_end else {
                            panic!("no first end for {object:?} {start}..{end}");
                        };
                        let found = search_in_place_from_its_end(
                            forward,
                            reverse,
                            &mut subject,
                            0,
                            anchored,
                            first_end,
                            &SearchedWork::charging(&WorkMeter::unlimited()),
                        )
                        .unwrap();
                        assert_eq!(
                            found, expected,
                            "{object:?} {start}..{end} {anchored:?}, pages of {page_length}"
                        );
                    }
                }
            }
        }
    }

    #[test]
    fn a_search_through_pages_finds_what_a_search_of_the_held_subject_finds() {
        for pattern in PATTERNS {
            let (forward, reverse) = automata(pattern);
            let held = Regex::builder().build_from_dfas(forward.as_ref(), reverse.as_ref());
            each_case(|object, subject_start, page_length, from, anchored| {
                let haystack = &object[subject_start..];
                let expected = held
                    .try_search(&Input::new(haystack).range(from..).anchored(anchored))
                    .unwrap()
                    .map(|found| (found.start(), found.end()));
                let bytes = &object;
                let mut pages = ObjectPages::new(bytes, page_length, 2);
                let mut subject = pages.subject(subject_start as u64, object.len() as u64);
                let through_pages = search_in_place(
                    &forward.as_ref(),
                    &reverse.as_ref(),
                    &mut subject,
                    from,
                    anchored,
                    &SearchedWork::charging(&WorkMeter::unlimited()),
                )
                .unwrap();
                assert_eq!(
                    through_pages, expected,
                    "{pattern:?} in {haystack:?} from {from} {anchored:?}, pages of {page_length}"
                );
                let in_place = search_in_place(
                    &forward.as_ref(),
                    &reverse.as_ref(),
                    &mut HeldSubject(haystack),
                    from,
                    anchored,
                    &SearchedWork::charging(&WorkMeter::unlimited()),
                )
                .unwrap();
                assert_eq!(
                    in_place, expected,
                    "{pattern:?} in {haystack:?} from {from} {anchored:?}, held"
                );
            });
        }
    }

    #[test]
    fn a_lazy_search_through_pages_finds_what_the_compiled_text_finds_held() {
        for pattern in PATTERNS {
            let held = compile_text(pattern).unwrap();
            let lazy = compile_text_lazily(pattern).unwrap();
            let mut cache = LazyExpressionCache::of(&lazy, &StepsShared::default());
            each_case(|object, subject_start, page_length, from, anchored| {
                let haystack = &object[subject_start..];
                let expected = held
                    .search(&Input::new(haystack).range(from..).anchored(anchored))
                    .map(|found| (found.start(), found.end()));
                let bytes = &object;
                let mut pages = ObjectPages::new(bytes, page_length, 2);
                let mut subject = pages.subject(subject_start as u64, object.len() as u64);
                let through_pages = found_lazily_or_by_threads(
                    &lazy,
                    &mut cache,
                    &mut subject,
                    from,
                    anchored,
                    &SearchedWork::charging(&WorkMeter::unlimited()),
                )
                .unwrap();
                assert_eq!(
                    through_pages, expected,
                    "{pattern:?} in {haystack:?} from {from} {anchored:?}, pages of {page_length}"
                );
            });
        }
    }

    fn letters(count: usize) -> Vec<u8> {
        let mut drawn = Haystacks(0x1eaf);
        (0..count)
            .map(|_| b"ab"[(drawn.next() % 2) as usize])
            .collect()
    }

    fn found_one_after_another(
        lazy: &debar_image::LazyExpression,
        cache: &mut LazyExpressionCache,
        object: &[u8],
    ) -> Vec<(usize, usize)> {
        let mut found = Vec::new();
        let mut from = 0;
        while let Some((start, end)) = found_lazily_or_by_threads(
            lazy,
            cache,
            &mut HeldSubject(object),
            from,
            Anchored::No,
            &SearchedWork::charging(&WorkMeter::unlimited()),
        )
        .unwrap()
        {
            found.push((start, end));
            from = end;
        }
        found
    }

    fn found_by_the_compiled_text(expression: &str, object: &[u8]) -> Vec<(usize, usize)> {
        compile_text(expression)
            .unwrap()
            .find_iter(object)
            .map(|found| (found.start(), found.end()))
            .collect()
    }

    fn cleared_every_few_states(expression: &str) -> debar_image::LazyExpression {
        const ROOM_FOR_A_FEW_STATES: usize = 1_500;
        holding(ROOM_FOR_A_FEW_STATES, expression)
    }

    fn holding(cache_capacity: usize, expression: &str) -> debar_image::LazyExpression {
        hybrid::regex::Builder::new()
            .syntax(syntax::Config::new().unicode(false).utf8(false))
            .thompson(thompson::Config::new().utf8(false))
            .dfa(
                hybrid::dfa::Config::new()
                    .cache_capacity(cache_capacity)
                    .skip_cache_capacity_check(true),
            )
            .build(expression)
            .unwrap()
    }

    #[test]
    fn a_lazy_search_finds_what_the_compiled_text_finds_after_its_automaton_was_cleared() {
        let object: Vec<u8> = letters(20_000)
            .chunks(300)
            .flat_map(|run| [run, b"c"].concat())
            .collect();
        for expression in ["[ab]*a[ab]{3}", "a[ab]{2}b*a", "([ab]*b)?a[ab]{4}c?"] {
            let lazy = cleared_every_few_states(expression);
            let mut cache = LazyExpressionCache::of(&lazy, &StepsShared::default());

            for _ in 0..3 {
                assert_eq!(
                    found_one_after_another(&lazy, &mut cache, &object),
                    found_by_the_compiled_text(expression, &object),
                    "{expression}"
                );
            }

            assert!(
                cache.forward.times_cleared() + cache.reverse.times_cleared() > 100,
                "{expression}: {} and {}",
                cache.forward.times_cleared(),
                cache.reverse.times_cleared()
            );
        }
    }

    #[test]
    fn threads_answer_at_once_where_an_automaton_has_no_room_for_its_states() {
        for expression in ["[ab]*a[ab]{3}c", "b[ab]c$"] {
            let lazy = holding(0, expression);
            let mut cache = LazyExpressionCache::of(&lazy, &StepsShared::default());
            assert!(cache.forward.gave_up() && cache.reverse.gave_up());
            for object in [&b"xxabbaabbcbbc"[..], b"no match"] {
                let work = WorkMeter::unlimited();
                let expected = found_by_the_compiled_text(expression, object);
                assert_eq!(
                    found_one_after_another(&lazy, &mut cache, object),
                    expected,
                    "{expression}"
                );
                let matches = matches_lazily(
                    lazy.forward(),
                    &mut HeldSubject(object),
                    &SearchedWork::charging(&work),
                );
                assert_eq!(matches.unwrap(), !expected.is_empty(), "{expression}");
            }
        }
    }

    #[test]
    fn a_search_by_threads_finds_what_the_compiled_text_finds_held_and_through_pages() {
        let more = [
            "(a|b|x)*c",
            "a{2,5}?b",
            "(a|ab)(c|bcd)(d*)",
            r"\bab?\b|\n$",
            "(?:a*)*b",
            "(?m)^(a|b)*$",
            "a.{0,6}c",
            "x|",
            "[ab]|[ab]c",
            "[ab]c|[ab]|[ab]cd",
            "x[ab]|[ab]|[ab]c",
            "(?mR)^[ab]*$",
            "(?R)b$",
            "[ac]+[bx]",
            "[ac][bx]|[bd ][ac]d?",
        ];
        for pattern in PATTERNS.into_iter().chain(more) {
            let held = compile_text(pattern).unwrap();
            let lazy = compile_text_lazily(pattern).unwrap();
            let expression = lazy.forward().get_nfa();
            let mut threads = ThreadSearch::of(expression);
            each_case(|object, subject_start, page_length, from, anchored| {
                let haystack = &object[subject_start..];
                let expected = held
                    .search(&Input::new(haystack).range(from..).anchored(anchored))
                    .map(|found| (found.start(), found.end()));
                let bytes = &object;
                let mut pages = ObjectPages::new(bytes, page_length, 2);
                let mut subject = pages.subject(subject_start as u64, object.len() as u64);
                let work = WorkMeter::unlimited();
                let through_pages = without_turns(threads.search(
                    &mut subject,
                    from,
                    anchored,
                    SearchedFor::WhereTheMatchEnds,
                    &SearchedWork::charging(&work),
                ))
                .unwrap();
                assert_eq!(
                    through_pages, expected,
                    "{pattern:?} in {haystack:?} from {from} {anchored:?}, pages of {page_length}"
                );
                let any = without_turns(threads.search(
                    &mut HeldSubject(haystack),
                    from,
                    anchored,
                    SearchedFor::AnyMatch,
                    &SearchedWork::charging(&work),
                ))
                .unwrap();
                assert_eq!(
                    any.is_some(),
                    expected.is_some(),
                    "{pattern:?} {haystack:?}"
                );
            });
        }
    }

    #[test]
    fn a_place_numbered_as_one_before_it_was_is_not_taken_for_it() {
        for pattern in ["[ab]*c", "(a|b.)*c|x", "[ab]{2,4}c"] {
            let lazy = compile_text_lazily(pattern).unwrap();
            let mut threads = ThreadSearch::of(lazy.forward().get_nfa());
            let work = WorkMeter::unlimited();
            let mut found = || {
                without_turns(threads.search(
                    &mut HeldSubject(b"xbabac"),
                    1,
                    Anchored::No,
                    SearchedFor::WhereTheMatchEnds,
                    &SearchedWork::charging(&work),
                ))
                .unwrap()
            };
            let first = found();
            assert!(first.is_some());
            threads.number_places_from(u32::MAX);
            let mut found_again = || {
                without_turns(threads.search(
                    &mut HeldSubject(b"xbabac"),
                    1,
                    Anchored::No,
                    SearchedFor::WhereTheMatchEnds,
                    &SearchedWork::charging(&work),
                ))
                .unwrap()
            };
            assert_eq!(found_again(), first, "{pattern}");
        }
    }

    #[test]
    fn a_lazy_search_that_threads_join_finds_the_same() {
        const EXPRESSION: &str = "a[ab]{0,300}b[ab]{250}c";
        let object: Vec<u8> = letters(40_000)
            .chunks(5_000)
            .flat_map(|run| [run, b"cd"].concat())
            .collect();
        let lazy = compile_text_lazily(EXPRESSION).unwrap();
        let mut cache = LazyExpressionCache::of(&lazy, &StepsShared::default());

        let found = found_one_after_another(&lazy, &mut cache, &object);

        assert!(cache.threads.is_some());
        assert!(found.len() > 2);
        assert_eq!(found, found_by_the_compiled_text(EXPRESSION, &object));
    }

    #[test]
    fn every_walk_of_a_lazy_automaton_is_charged_for_its_start() {
        let expression = compile_text_lazily("ab").unwrap();
        let start = ExpressionWork::LazySearchStarted.parts();
        let object = b"ab";
        let mut cache = LazyExpressionCache::of(&expression, &StepsShared::default());
        let work = WorkMeter::unlimited();
        for walks_known in [false, true] {
            let searched = SearchedWork::charging(&work);
            found_lazily_or_by_threads(
                &expression,
                &mut cache,
                &mut HeldSubject(object),
                0,
                Anchored::No,
                &searched,
            )
            .unwrap();
            assert!(searched.charged_parts() > 2 * start, "{walks_known}");

            let searched = SearchedWork::charging(&work);
            let back = without_turns(start_furthest_back_from(
                expression.reverse(),
                &mut cache.reverse,
                &mut HeldSubject(object),
                (0, 2),
                &searched,
            ));
            assert_eq!(back.unwrap(), Some(0));
            assert!(searched.charged_parts() > start, "{walks_known}");
        }
    }

    #[test]
    fn a_search_from_past_the_end_finds_nothing() {
        let (forward, reverse) = automata("a*");
        for from in [4, 5, 100] {
            let found = search_in_place(
                &forward.as_ref(),
                &reverse.as_ref(),
                &mut HeldSubject(b"aaa"),
                from,
                Anchored::No,
                &SearchedWork::charging(&WorkMeter::unlimited()),
            )
            .unwrap();
            assert_eq!(found, None);
        }
    }

    #[test]
    fn the_end_of_an_object_is_told_apart_from_a_byte_met_in_the_same_state_before() {
        const EXPRESSION: &str = "b+$|b";
        let lazy = compile_text_lazily(EXPRESSION).unwrap();
        let mut cache = LazyExpressionCache::of(&lazy, &StepsShared::default());

        for object in [b"bb\0".as_slice(), b"bb", b"bb\0"] {
            assert_eq!(
                found_one_after_another(&lazy, &mut cache, object),
                found_by_the_compiled_text(EXPRESSION, object),
                "{object:?}"
            );
        }
    }

    fn word_run() -> ExpressionTree {
        ExpressionTree::Repetition(Box::new(TreeRepetition {
            min: 1,
            max: None,
            greed: Greed::Greedy,
            item: ExpressionTree::Byte(ByteSet::of(b"abcd".iter().copied())),
        }))
    }

    #[test]
    fn a_backtracking_search_through_pages_finds_what_it_finds_held() {
        let trees = [
            ExpressionTree::Concat(vec![
                ExpressionTree::Capture {
                    group: 1,
                    item: Box::new(word_run()),
                },
                ExpressionTree::literal(b" "),
                ExpressionTree::Backreference {
                    group: 1,
                    folding: CaseFolding::None,
                },
            ]),
            ExpressionTree::Concat(vec![
                ExpressionTree::Lookaround {
                    direction: LookDirection::Behind,
                    negated: true,
                    item: Box::new(ExpressionTree::literal(b"a")),
                },
                ExpressionTree::literal(b"b"),
                ExpressionTree::Lookaround {
                    direction: LookDirection::Ahead,
                    negated: false,
                    item: Box::new(ExpressionTree::literal(b"\n")),
                },
            ]),
            ExpressionTree::Concat(vec![word_run(), ExpressionTree::literal(b"x")]),
            ExpressionTree::Concat(vec![word_run(), ExpressionTree::literal(b"a")]),
        ];
        for tree in &trees {
            let program = compile_backtracking(tree).unwrap();
            let program = BacktrackingProgram::read(&program).unwrap();
            each_case(|object, subject_start, page_length, from, anchored| {
                let anchored = anchored == Anchored::Yes;
                let haystack = &object[subject_start..];
                let bounds = BacktrackingBounds::default();
                let expected =
                    backtracking_search(&program, haystack, from, anchored, bounds).unwrap();
                let bytes = &object;
                let mut pages = ObjectPages::new(bytes, page_length, 2);
                let mut subject = pages.subject(subject_start as u64, object.len() as u64);
                let through_pages = search_subject(
                    &program,
                    &mut subject,
                    from,
                    anchored,
                    bounds,
                    &mut WorkMeter::unlimited(),
                )
                .unwrap();
                assert_eq!(
                    through_pages, expected,
                    "{haystack:?} from {from}, pages of {page_length}"
                );
            });
        }
    }

    #[test]
    fn a_search_back_from_the_end_that_threads_join_finds_what_the_compiled_text_finds() {
        for expression in [r"[ab]{900}b[ab]*\z", r"c([ab]{900}b[ab]*|x)\z"] {
            let mut drawn = Haystacks(0x1eaf);
            let mostly_as: Vec<u8> = (0..300_000)
                .map(|_| {
                    if drawn.next().is_multiple_of(256) {
                        b'b'
                    } else {
                        b'a'
                    }
                })
                .collect();
            let object = [b"c".to_vec(), mostly_as].concat();
            let lazy = compile_text_lazily(expression).unwrap();
            let mut cache = LazyExpressionCache::of(&lazy, &StepsShared::default());
            let found = found_lazily_or_by_threads(
                &lazy,
                &mut cache,
                &mut HeldSubject(&object),
                0,
                Anchored::No,
                &SearchedWork::charging(&WorkMeter::unlimited()),
            )
            .unwrap();
            assert!(cache.reverse.costs_more_than_threads(), "{expression}");
            let expected = found_by_the_compiled_text(expression, &object);
            assert_eq!(found, expected.first().copied(), "{expression}");
        }
    }

    #[test]
    fn bytes_that_threads_pass_over_are_charged() {
        let expression = compile_text_lazily("#[ab]").unwrap();
        let object = b" ".repeat(1 << 20);
        let work = WorkMeter::unlimited();
        let found = without_turns(ThreadSearch::of(expression.forward().get_nfa()).search(
            &mut HeldSubject(&object),
            0,
            Anchored::No,
            SearchedFor::WhereTheMatchEnds,
            &SearchedWork::charging(&work),
        ))
        .unwrap();
        assert_eq!(found, None);
        assert!(work.spent() > 10_000, "{}", work.spent());
    }
}
