import Std

/-!
Small certificate checker for the *ordering stage* of Semantic Action plans.

`Step.id` is a natural-number identity assigned by the boundary adapter.
`Step.body` contains the full canonical encoded record (including role and
operations), not a hash and not merely its operation kinds. The checker moves
whole records and never changes their bodies. `Certificate.order` is an
untrusted proposed order, and `edges` is a separately supplied dependency list.

The concrete Python scheduler has three different transformations:
* `_split_leading_sends_before_receive` can split a rule;
* `_canonicalize_state_input_order` can move state input operations;
* `_schedule_semantic_steps` orders complete resulting records.
Only the third transformation is certified here. In particular, the first two
are NOT granted trace-equivalence proofs by their Python atomicity labels.
Set either normalization flag to true to request a raw-input whole-schedule
claim and receive rejection. An adapter may separately certify sorting of
already-normalized records, while reporting raw normalization as unproved.

This file proves arbitrary-input soundness of a concrete checker, not correctness
of Python's Kahn implementation or completeness of its dependency extraction.
Its extractor records same-role succession; a unique send before receives; a
unique state creator before consumers; and unique running before commit.
It skips self edges and ambiguous producers, and does not extract persistent
state reads as consumers. The theorem covers ALL supplied edges, but does not
assert they include every dependency needed by a protocol.

An order here is a CONSTRUCTION RECORD order. Tamarin rules can fire under their
own premises in concurrent traces. No scheduling trace preservation, network
authenticity, security property, or end-to-end compiler refinement is implied.
-/

set_option autoImplicit false

namespace SylphTRFormal.SemanticScheduleCertificate

structure Step where
  id : Nat
  body : List Nat
  deriving DecidableEq, Repr

structure Edge where
  source : Nat
  target : Nat
  deriving DecidableEq, Repr

structure Certificate where
  order : List Nat
  stateInputsMoved : Bool
  leadingSendsSplit : Bool
  deriving DecidableEq, Repr

/-- Consume one exact record; an altered payload cannot match the same id. -/
def removeOnce (wanted : Step) : List Step → Option (List Step)
  | [] => none
  | head :: tail =>
      if head = wanted then some tail
      else (removeOnce wanted tail).map (fun rest => head :: rest)

/-- Executable multiset/permutation check by consuming complete records. -/
def permutationB (source : List Step) : List Step → Bool
  | [] => source.isEmpty
  | head :: tail =>
      match removeOnce head source with
      | none => false
      | some rest => permutationB rest tail

def uniqueB : List Nat → Bool
  | [] => true
  | head :: tail => if tail.contains head then false else uniqueB tail

/-- Locate the source and then scan only the strict suffix for the target. -/
def beforeB (source target : Nat) : List Nat → Bool
  | [] => false
  | head :: tail =>
      if head = source then
        if source = target then false else tail.contains target
      else beforeB source target tail

/-- A source occurrence is strictly left of a distinct target occurrence. -/
def Before (source target : Nat) (order : List Nat) : Prop :=
  source ≠ target ∧ ∃ earlier middle suffix,
    order = earlier ++ source :: (middle ++ target :: suffix)

def check (source output : List Step) (edges : List Edge)
    (cert : Certificate) : Bool :=
  !cert.stateInputsMoved && !cert.leadingSendsSplit &&
  permutationB source output && uniqueB (source.map Step.id) &&
  uniqueB (output.map Step.id) && decide (output.map Step.id = cert.order) &&
  edges.all (fun edge => beforeB edge.source edge.target cert.order)

theorem removeOnce_sound (wanted : Step) (source rest : List Step)
    (accepted : removeOnce wanted source = some rest) :
    source.Perm (wanted :: rest) := by
  induction source generalizing rest with
  | nil => simp [removeOnce] at accepted
  | cons head tail ih =>
      simp only [removeOnce] at accepted
      split at accepted
      next eq =>
        subst head
        cases accepted
        exact List.Perm.refl _
      next ne =>
        cases found : removeOnce wanted tail with
        | none => simp [found] at accepted
        | some remainder =>
            simp only [found, Option.map_some, Option.some.injEq] at accepted
            subst rest
            exact (List.Perm.cons head (ih remainder found)).trans
              (List.Perm.swap wanted head remainder)

theorem permutationB_sound (source output : List Step)
    (accepted : permutationB source output = true) : source.Perm output := by
  induction output generalizing source with
  | nil =>
      have eq : source = [] := List.isEmpty_iff.mp accepted
      subst source
      exact List.Perm.refl _
  | cons head tail ih =>
      simp only [permutationB] at accepted
      cases found : removeOnce head source with
      | none => simp [found] at accepted
      | some remainder =>
          simp only [found] at accepted
          exact (removeOnce_sound head source remainder found).trans
            (List.Perm.cons head (ih remainder accepted))

theorem uniqueB_sound (ids : List Nat) (accepted : uniqueB ids = true) :
    ids.Nodup := by
  induction ids with
  | nil => exact List.nodup_nil
  | cons head tail ih =>
      simp only [uniqueB] at accepted
      split at accepted
      next => cases accepted
      next absent =>
        apply List.nodup_cons.mpr
        refine ⟨?_, ih accepted⟩
        intro member
        exact absent (List.contains_iff_mem.mpr member)

theorem beforeB_sound (source target : Nat) (order : List Nat)
    (accepted : beforeB source target order = true) :
    Before source target order := by
  induction order with
  | nil => simp [beforeB] at accepted
  | cons head tail ih =>
      simp only [beforeB] at accepted
      split at accepted
      next eq =>
        subst head
        split at accepted
        next => cases accepted
        next different =>
          obtain ⟨middle, suffix, eq⟩ :=
            List.mem_iff_append.mp (List.contains_iff_mem.mp accepted)
          exact ⟨different, [], middle, suffix, by simp [eq]⟩
      next =>
        obtain ⟨different, earlier, middle, suffix, eq⟩ := ih accepted
        exact ⟨different, head :: earlier, middle, suffix, by simp [eq]⟩

structure Sound (source output : List Step) (edges : List Edge)
    (cert : Certificate) : Prop where
  permutation : source.Perm output
  sourceIdsUnique : (source.map Step.id).Nodup
  outputIdsUnique : (output.map Step.id).Nodup
  orderMatches : output.map Step.id = cert.order
  declaredEdgesOrdered : ∀ edge ∈ edges,
    Before edge.source edge.target (output.map Step.id)
  noStateInputRewrite : cert.stateInputsMoved = false
  noSendSplit : cert.leadingSendsSplit = false

/-- The checker certifies its concrete input records, with no semantic premise. -/
theorem check_sound (source output : List Step) (edges : List Edge)
    (cert : Certificate) (accepted : check source output edges cert = true) :
    Sound source output edges cert := by
  simp only [check, Bool.and_eq_true, Bool.not_eq_true',
    decide_eq_true_eq, List.all_eq_true] at accepted
  rcases accepted with ⟨⟨⟨⟨⟨⟨noState, noSplit⟩, perm⟩, sourceUnique⟩,
    outputUnique⟩, orderEq⟩, allEdges⟩
  refine ⟨permutationB_sound source output perm,
    uniqueB_sound _ sourceUnique, uniqueB_sound _ outputUnique, orderEq,
    ?_, noState, noSplit⟩
  intro edge member
  rw [orderEq]
  exact beforeB_sound edge.source edge.target cert.order (allEdges edge member)

/-- Body preservation follows from full-record permutation, not from a hash. -/
theorem check_preserves_bodies (source output : List Step) (edges : List Edge)
    (cert : Certificate) (accepted : check source output edges cert = true) :
    ∀ step ∈ output, ∃ original ∈ source,
      original.id = step.id ∧ original.body = step.body := by
  intro step member
  exact ⟨step, (check_sound source output edges cert accepted).permutation.mem_iff.mpr
    member, rfl, rfl⟩

theorem check_respects_declared_edges (source output : List Step) (edges : List Edge)
    (cert : Certificate) (accepted : check source output edges cert = true) :
    ∀ edge ∈ edges, Before edge.source edge.target (output.map Step.id) :=
  (check_sound source output edges cert accepted).declaredEdgesOrdered

theorem check_no_unproved_rewrites (source output : List Step) (edges : List Edge)
    (cert : Certificate) (accepted : check source output edges cert = true) :
    cert.stateInputsMoved = false ∧ cert.leadingSendsSplit = false :=
  ⟨(check_sound source output edges cert accepted).noStateInputRewrite,
    (check_sound source output edges cert accepted).noSendSplit⟩

end SylphTRFormal.SemanticScheduleCertificate
