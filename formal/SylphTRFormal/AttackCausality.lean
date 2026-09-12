namespace SylphTRFormal

/-!
  Kernel-checked mathematics for the attack-dependency layer.

  `DependencyPath edge u v` means that `u` may influence `v`.  The backwards
  slice of a violation sink is its set of dependency ancestors.  The relation
  is intentionally abstract: connecting it to concrete Tamarin traces requires
  the explicit edge-overapproximation premise used below.
-/

inductive DependencyPath (edge : Vertex → Vertex → Prop) : Vertex → Vertex → Prop where
  | refl (vertex : Vertex) : DependencyPath edge vertex vertex
  | step
      (head : edge source middle)
      (tail : DependencyPath edge middle target) :
      DependencyPath edge source target

theorem dependency_path_trans
    (left : DependencyPath edge first middle)
    (right : DependencyPath edge middle last) :
    DependencyPath edge first last := by
  induction left with
  | refl => exact right
  | step head _ ih => exact DependencyPath.step head (ih right)

theorem dependency_path_mono
    (included : ∀ {source target}, concrete source target → abstract source target)
    (path : DependencyPath concrete source target) :
    DependencyPath abstract source target := by
  induction path with
  | refl => exact DependencyPath.refl _
  | step head _ ih => exact DependencyPath.step (included head) ih

theorem dependency_path_map
    (erase : ConcreteVertex → AbstractVertex)
    (edgeMap : ∀ {source target},
      concrete source target → abstract (erase source) (erase target))
    (path : DependencyPath concrete source target) :
    DependencyPath abstract (erase source) (erase target) := by
  induction path with
  | refl => exact DependencyPath.refl _
  | step head _ ih => exact DependencyPath.step (edgeMap head) ih

def BackwardSlice
    (edge : Vertex → Vertex → Prop)
    (sink : Vertex)
    (vertex : Vertex) : Prop :=
  DependencyPath edge vertex sink

theorem backward_slice_contains_sink :
    BackwardSlice edge sink sink :=
  DependencyPath.refl sink

theorem backward_slice_predecessor_closed
    (dependency : edge predecessor vertex)
    (member : BackwardSlice edge sink vertex) :
    BackwardSlice edge sink predecessor :=
  DependencyPath.step dependency member

theorem backward_slice_least_predecessor_closed
    (candidate : Vertex → Prop)
    (containsSink : candidate sink)
    (predecessorClosed : ∀ {predecessor vertex},
      edge predecessor vertex → candidate vertex → candidate predecessor)
    (member : BackwardSlice edge sink vertex) :
    candidate vertex := by
  induction member with
  | refl => exact containsSink
  | step dependency _ ih =>
      exact predecessorClosed dependency (ih containsSink)

theorem backward_slice_mono
    (included : ∀ {source target}, concrete source target → abstract source target)
    (member : BackwardSlice concrete sink vertex) :
    BackwardSlice abstract sink vertex :=
  dependency_path_mono included member

theorem actual_ancestors_subset_conservative_slice
    (edgeOverapproximation :
      ∀ {source target}, actualEdge source target → abstractEdge source target)
    (actualAncestor : BackwardSlice actualEdge violation vertex) :
    BackwardSlice abstractEdge violation vertex :=
  backward_slice_mono edgeOverapproximation actualAncestor

/-! A small trace-instance semantics for the declared direct-Tamarin fragment.
    Concrete nodes carry a rule-instance time; the static graph erases time but
    preserves rule names, occurrence positions, fact signatures, and the
    violation sink. -/

inductive StaticDependencyNode (RuleName FactName : Type) where
  | rule (rule : RuleName)
  | premise (rule : RuleName) (index : Nat) (fact : FactName)
  | action (rule : RuleName) (index : Nat) (fact : FactName)
  | conclusion (rule : RuleName) (index : Nat) (fact : FactName)
  | violation (lemmaId : Nat)

inductive TraceDependencyNode (RuleName FactName : Type) where
  | rule (time : Nat) (rule : RuleName)
  | premise (time : Nat) (rule : RuleName) (index : Nat) (fact : FactName)
  | action (time : Nat) (rule : RuleName) (index : Nat) (fact : FactName)
  | conclusion (time : Nat) (rule : RuleName) (index : Nat) (fact : FactName)
  | violation (lemmaId : Nat)

def eraseTraceDependencyNode :
    TraceDependencyNode RuleName FactName →
      StaticDependencyNode RuleName FactName
  | .rule _ rule => .rule rule
  | .premise _ rule index fact => .premise rule index fact
  | .action _ rule index fact => .action rule index fact
  | .conclusion _ rule index fact => .conclusion rule index fact
  | .violation lemmaId => .violation lemmaId

inductive DirectTraceDependency :
    TraceDependencyNode RuleName FactName →
      TraceDependencyNode RuleName FactName → Prop where
  | premiseEnablesRule :
      DirectTraceDependency
        (.premise time rule index fact)
        (.rule time rule)
  | ruleEmitsAction :
      DirectTraceDependency
        (.rule time rule)
        (.action time rule index fact)
  | ruleEmitsConclusion :
      DirectTraceDependency
        (.rule time rule)
        (.conclusion time rule index fact)
  | stateFactFlow
      (before : producerTime < consumerTime) :
      DirectTraceDependency
        (.conclusion producerTime producerRule producerIndex fact)
        (.premise consumerTime consumerRule consumerIndex fact)
  | attackerNetworkFlow
      (before : sendTime < receiveTime) :
      DirectTraceDependency
        (.conclusion sendTime senderRule outputIndex outputFact)
        (.premise receiveTime receiverRule inputIndex inputFact)
  | ruleSupportsViolation :
      DirectTraceDependency
        (.rule time rule)
        (.violation lemmaId)
  | actionWitnessesViolation :
      DirectTraceDependency
        (.action time rule index fact)
        (.violation lemmaId)
  | outputExposesKnowledge :
      DirectTraceDependency
        (.conclusion time rule index fact)
        (.violation lemmaId)

inductive StaticDependency :
    StaticDependencyNode RuleName FactName →
      StaticDependencyNode RuleName FactName → Prop where
  | premiseEnablesRule :
      StaticDependency
        (.premise rule index fact)
        (.rule rule)
  | ruleEmitsAction :
      StaticDependency
        (.rule rule)
        (.action rule index fact)
  | ruleEmitsConclusion :
      StaticDependency
        (.rule rule)
        (.conclusion rule index fact)
  | stateFactFlow :
      StaticDependency
        (.conclusion producerRule producerIndex fact)
        (.premise consumerRule consumerIndex fact)
  | attackerNetworkFlow :
      StaticDependency
        (.conclusion senderRule outputIndex outputFact)
        (.premise receiverRule inputIndex inputFact)
  | ruleSupportsViolation :
      StaticDependency
        (.rule rule)
        (.violation lemmaId)
  | actionWitnessesViolation :
      StaticDependency
        (.action rule index fact)
        (.violation lemmaId)
  | outputExposesKnowledge :
      StaticDependency
        (.conclusion rule index fact)
        (.violation lemmaId)

theorem direct_trace_edge_erases_to_static_dependency
    (edge : DirectTraceDependency source target) :
    StaticDependency
      (eraseTraceDependencyNode source)
      (eraseTraceDependencyNode target) := by
  cases edge with
  | premiseEnablesRule => exact StaticDependency.premiseEnablesRule
  | ruleEmitsAction => exact StaticDependency.ruleEmitsAction
  | ruleEmitsConclusion => exact StaticDependency.ruleEmitsConclusion
  | stateFactFlow _ => exact StaticDependency.stateFactFlow
  | attackerNetworkFlow _ => exact StaticDependency.attackerNetworkFlow
  | ruleSupportsViolation => exact StaticDependency.ruleSupportsViolation
  | actionWitnessesViolation => exact StaticDependency.actionWitnessesViolation
  | outputExposesKnowledge => exact StaticDependency.outputExposesKnowledge

theorem direct_trace_path_erases_to_static_path
    (path : DependencyPath DirectTraceDependency source target) :
    DependencyPath StaticDependency
      (eraseTraceDependencyNode source)
      (eraseTraceDependencyNode target) :=
  dependency_path_map
    eraseTraceDependencyNode
    direct_trace_edge_erases_to_static_dependency
    path

theorem direct_fragment_actual_ancestor_is_in_static_slice
    (actualAncestor :
      BackwardSlice DirectTraceDependency violationNode traceNode) :
    BackwardSlice StaticDependency
      (eraseTraceDependencyNode violationNode)
      (eraseTraceDependencyNode traceNode) :=
  direct_trace_path_erases_to_static_path actualAncestor

/-! A depth-indexed presentation supplies a finite witness for every slice
    member and corresponds to a structurally terminating, fuel-bounded search. -/

inductive DependencyPathN
    (edge : Vertex → Vertex → Prop) : Nat → Vertex → Vertex → Prop where
  | refl (vertex : Vertex) : DependencyPathN edge 0 vertex vertex
  | step
      (head : edge source middle)
      (tail : DependencyPathN edge depth middle target) :
      DependencyPathN edge (Nat.succ depth) source target

theorem dependency_pathN_to_path
    (path : DependencyPathN edge depth source target) :
    DependencyPath edge source target := by
  induction path with
  | refl => exact DependencyPath.refl _
  | step head _ ih => exact DependencyPath.step head ih

theorem dependency_path_has_finite_depth
    (path : DependencyPath edge source target) :
    ∃ depth, DependencyPathN edge depth source target := by
  induction path with
  | refl => exact ⟨0, DependencyPathN.refl _⟩
  | step head _ ih =>
      obtain ⟨depth, tail⟩ := ih
      exact ⟨Nat.succ depth, DependencyPathN.step head tail⟩

def BackwardSliceWithin
    (edge : Vertex → Vertex → Prop)
    (sink : Vertex)
    (fuel : Nat)
    (vertex : Vertex) : Prop :=
  ∃ depth, depth ≤ fuel ∧ DependencyPathN edge depth vertex sink

theorem backward_slice_within_sound
    (member : BackwardSliceWithin edge sink fuel vertex) :
    BackwardSlice edge sink vertex := by
  obtain ⟨_, _, path⟩ := member
  exact dependency_pathN_to_path path

theorem backward_slice_has_sufficient_finite_fuel
    (member : BackwardSlice edge sink vertex) :
    ∃ fuel, BackwardSliceWithin edge sink fuel vertex := by
  obtain ⟨depth, path⟩ := dependency_path_has_finite_depth member
  exact ⟨depth, depth, Nat.le_refl depth, path⟩

theorem backward_slice_within_mono
    (fuelOrder : firstFuel ≤ secondFuel)
    (member : BackwardSliceWithin edge sink firstFuel vertex) :
    BackwardSliceWithin edge sink secondFuel vertex := by
  obtain ⟨depth, depthBound, path⟩ := member
  exact ⟨depth, Nat.le_trans depthBound fuelOrder, path⟩

/-! A finite saturation implementation records a new state only when the
    number of discovered vertices strictly increases.  The following bound
    rules out an overlong strict-growth run without assuming a particular
    worklist order. -/

inductive StrictGrowthRuns
    (measure : SearchState → Nat) :
    SearchState → List SearchState → SearchState → Prop where
  | nil (state : SearchState) : StrictGrowthRuns measure state [] state
  | cons
      (growth : measure state < measure next)
      (tail : StrictGrowthRuns measure next rest final) :
      StrictGrowthRuns measure state (next :: rest) final

theorem strict_growth_run_length_bounded_by_final_measure
    (rank : SearchState → Nat)
    (run : StrictGrowthRuns rank start visited final) :
    rank start + visited.length ≤ rank final := by
  induction run with
  | nil => simp
  | @cons state next rest final growth tail ih =>
      have firstStep : rank state + 1 ≤ rank next := growth
      have lifted := Nat.add_le_add_right firstStep rest.length
      apply Nat.le_trans ?_ ih
      simpa [Nat.add_assoc, Nat.add_comm, Nat.add_left_comm] using lifted

theorem finite_backward_saturation_bound
    (rank : SearchState → Nat)
    (run : StrictGrowthRuns rank start visited final)
    (finiteUniverse : rank final ≤ vertexCount) :
    rank start + visited.length ≤ vertexCount :=
  Nat.le_trans
    (strict_growth_run_length_bounded_by_final_measure rank run)
    finiteUniverse

/-! Generation provenance and conservative rollback. -/

def IsMappedCandidate
    (slice : Node → Prop)
    (mapsToAction : Node → Nat → Prop)
    (index : Nat) : Prop :=
  ∃ node, slice node ∧ mapsToAction node index

structure EarliestRollback (candidate : Nat → Prop) (index : Nat) : Prop where
  selected : candidate index
  earliest : ∀ other, candidate other → index ≤ other

theorem earliest_rollback_is_candidate
    (choice : EarliestRollback candidate index) :
    candidate index :=
  choice.selected

theorem earliest_rollback_precedes_every_candidate
    (choice : EarliestRollback candidate index)
    (otherCandidate : candidate other) :
    index ≤ other :=
  choice.earliest other otherCandidate

theorem mapped_candidate_not_in_preserved_prefix
    (choice : EarliestRollback candidate rollback)
    (mapped : candidate index) :
    ¬ index < rollback :=
  Nat.not_lt_of_ge (choice.earliest index mapped)

theorem conservative_rollback_precedes_actual_cause
    (actualCause conservativeSlice : Node → Prop)
    (mapsToAction : Node → Nat → Prop)
    (choice : EarliestRollback
      (IsMappedCandidate conservativeSlice mapsToAction) rollback)
    (actualIncluded : ∀ node, actualCause node → conservativeSlice node)
    (isActualCause : actualCause cause)
    (mapped : mapsToAction cause causeIndex) :
    rollback ≤ causeIndex := by
  apply choice.earliest causeIndex
  exact ⟨cause, actualIncluded cause isActualCause, mapped⟩

def regenerateSuffix
    (ledger replacement : List Action)
    (rollback : Nat) : List Action :=
  ledger.take rollback ++ replacement

theorem regenerate_suffix_preserves_prefix
    (withinLedger : rollback ≤ ledger.length) :
    (regenerateSuffix ledger replacement rollback).take rollback =
      ledger.take rollback := by
  simp [regenerateSuffix, withinLedger]

theorem regenerate_suffix_discards_mapped_candidate
    (choice : EarliestRollback candidate rollback)
    (mapped : candidate index) :
    ¬ index < rollback :=
  mapped_candidate_not_in_preserved_prefix choice mapped

/-! Hash equality becomes an integrity statement only under an explicit
    injectivity (collision-resistance abstraction) premise. -/

theorem digest_binding_sound_under_injectivity
    (digest : Evidence → Digest)
    (collisionFree : Function.Injective digest)
    (sameDigest : digest first = digest second) :
    first = second :=
  collisionFree sameDigest

end SylphTRFormal
