import SylphTRFormal.Incremental

/-!
Executable finite **construction-time projection** of semantic_action_elaboration.
This is not a parser, full type checker, cryptographic runtime or Python refinement.
An environment-bound exporter must supply the fixed message/state fields, their
Verified-typed subset, public/initial scope and prechecked role/key/type relations.
Those checks, dependency/equality tracking, alias diagnostics, scheduling, DH,
encryption, MAC and final event/requirement coverage are outside this projection.

Lists scope/verified/available/sent denote sets (duplicates are immaterial);
consumed is deliberately a multiset so finish can detect repeated use. Enter
marks a scheduled rule boundary; it does not model arbitrary draft rollback.
An error has no returned next state. This is an external rejection contract,
not a claim that Python's temporary mutable collections roll back atomically.

Unlike experimental/SignatureStateMachine, these are symbolic construction ids,
not ground runtime messages or individual concurrent frame instances. Its trace
theorems and experimental/VerifiedStateFlow are separate complementary models.
-/
namespace SylphTRFormal.SemanticActionConstruction

structure Config where
  scope : List String := []
  verified : List String := []
  boundHere : List String := []
  available : List String := []
  createdHere : List String := []
  createdLinearHere : List String := []
  consumed : List String := []
  sent : List String := []
  terminal : Bool := false
  sawTerminal : Bool := false
  deriving DecidableEq, Repr

inductive Action where
  | enter (initialScope : List String)
  | fresh (output : String)
  | receive (message : String) (fields : List String)
  | construct (output : String) (inputs : List String)
  | sign (output message : String)
  | verify (output : String) (inputs : List String)
  | send (message : String) (fields : List String)
  | create (stateId : String) (fields evidenceFields : List String) (initial persistent : Bool)
  | consume (stateId : String) (fields evidenceFields : List String) (persistent : Bool)
  | read (stateId : String) (fields evidenceFields : List String) (persistent : Bool)
  | emit (args guards : List String)
  | terminate
  deriving DecidableEq, Repr

def subsetB (xs ys : List String) : Bool :=
  xs.all (fun x => decide (x ∈ ys))

def disjointB (xs ys : List String) : Bool :=
  xs.all (fun x => decide (x ∉ ys))

def Shaped : Action → Prop
  | .create _ fields evidence _ _ => ∀ x ∈ evidence, x ∈ fields
  | .consume _ fields evidence _ => ∀ x ∈ evidence, x ∈ fields
  | .read _ fields evidence _ => ∀ x ∈ evidence, x ∈ fields
  | _ => True

def shapedB : Action → Bool
  | .create _ fields evidence _ _ => subsetB evidence fields
  | .consume _ fields evidence _ => subsetB evidence fields
  | .read _ fields evidence _ => subsetB evidence fields
  | _ => true

theorem shapedB_sound (h : shapedB a = true) : Shaped a := by
  cases a <;> simp_all [shapedB, Shaped, subsetB, List.all_eq_true]

-- Match Python's per-field order: scope and evidence for the first field,
-- then scope and evidence for the next. Separate all-scope/all-evidence
-- passes would preserve admission but could return a different diagnosis.
def stateFieldsDiagnostic (s : Config) (evidence : List String) :
    List String → Option String
  | [] => none
  | field :: rest =>
      if field ∉ s.scope then some "scope.unbound_value"
      else if field ∈ evidence ∧ field ∉ s.verified then
        some "capability.unverified_state_write"
      else stateFieldsDiagnostic s evidence rest

theorem stateFieldsDiagnostic_sound
    (h : stateFieldsDiagnostic s evidence fields = none) :
    ∀ field ∈ fields, field ∈ s.scope ∧ (field ∈ evidence → field ∈ s.verified) := by
  induction fields with
  | nil => simp
  | cons first rest ih =>
      by_cases available : first ∈ s.scope
      · by_cases unauthorized : first ∈ evidence ∧ first ∉ s.verified
        · simp [stateFieldsDiagnostic, available, unauthorized] at h
        · simp [stateFieldsDiagnostic, available, unauthorized] at h
          intro field member
          rcases List.mem_cons.mp member with same | later
          · subst field
            refine ⟨available, ?_⟩
            intro isEvidence
            by_cases verified : first ∈ s.verified
            · exact verified
            · exact False.elim (unauthorized ⟨isEvidence, verified⟩)
          · exact ih h field later
      · simp [stateFieldsDiagnostic, available] at h

def localDiagnostic (s : Config) : Action → Option String
  | .enter _ => none
  | .fresh output =>
      if output ∈ s.scope ∨ output ∈ s.boundHere then some "scope.duplicate_binding" else none
  | .receive message fields =>
      if message ∉ s.sent then some "knowledge.message_not_sent"
      else if !disjointB fields s.boundHere then some "scope.receive_fresh_conflict" else none
  | .construct output inputs | .verify output inputs =>
      if !subsetB inputs s.scope then some "scope.unbound_value"
      else if output ∈ s.scope ∨ output ∈ s.boundHere then some "scope.duplicate_binding" else none
  | .sign output message =>
      if message ∉ s.scope then some "scope.unbound_value"
      else if output ∈ s.scope ∨ output ∈ s.boundHere then some "scope.duplicate_binding" else none
  | .send _ fields =>
      if !subsetB fields s.scope then some "scope.unbound_value" else none
  | .create stateId fields evidence initial _ =>
      if initial || decide (stateId ∈ s.available) then some "lifecycle.state_already_exists"
      else stateFieldsDiagnostic s evidence fields
  | .consume stateId _ _ persistent =>
      if stateId ∈ s.createdHere then some "lifecycle.same_transition_linear_state"
      else if stateId ∉ s.available then some "lifecycle.state_unavailable"
      else if persistent then some "lifecycle.persistent_consume" else none
  | .read stateId _ _ persistent =>
      if stateId ∉ s.available then some "lifecycle.state_unavailable"
      else if !persistent then some "lifecycle.linear_read" else none
  | .emit args guards =>
      if !subsetB args s.scope then some "scope.unbound_value"
      else if !subsetB guards s.verified then some "event.commit_before_verification" else none
  | .terminate =>
      if s.createdLinearHere.isEmpty then none else some "lifecycle.terminal_state_output"

def diagnose (s : Config) (a : Action) : Option String :=
  if !shapedB a then some "projection.evidence_fields_not_in_state"
  else match a with
  | .enter _ => none
  | _ => if s.terminal then some "lifecycle.after_terminate" else localDiagnostic s a

-- Pure updates are separate from admission so the invariant proof does not
-- assume the very preservation property it is intended to establish.
def applyAction (s : Config) : Action → Config
  | .enter initial => {s with scope := initial, verified := [], boundHere := [], createdHere := [], createdLinearHere := [], terminal := false}
  | .fresh output | .construct output _ | .sign output _ =>
      {s with scope := output :: s.scope, boundHere := output :: s.boundHere}
  | .verify output _ => {s with scope := output :: s.scope, boundHere := output :: s.boundHere, verified := output :: s.verified}
  | .receive _ fields => {s with scope := fields ++ s.scope, boundHere := fields ++ s.boundHere}
  | .send message _ => {s with sent := message :: s.sent}
  | .create stateId _ _ _ persistent => {s with available := stateId :: s.available, createdHere := stateId :: s.createdHere, createdLinearHere := if persistent then s.createdLinearHere else stateId :: s.createdLinearHere}
  | .consume stateId fields evidence _ => {s with scope := fields ++ s.scope, verified := evidence ++ s.verified, boundHere := fields ++ s.boundHere, available := s.available.filter (fun x => x != stateId), consumed := stateId :: s.consumed}
  | .read _ fields evidence _ => {s with scope := fields ++ s.scope, verified := evidence ++ s.verified, boundHere := fields ++ s.boundHere}
  | .emit _ _ => s
  | .terminate => {s with terminal := true, sawTerminal := true}

def runAction (s : Config) (a : Action) : Except String Config :=
  match diagnose s a with
  | some error => .error error
  | none => .ok (applyAction s a)

def step (s : Config) (a : Action) : Option Config :=
  match diagnose s a with
  | some _ => none
  | none => some (applyAction s a)

def runActions : Config → List Action → Except String Config
  | s, [] => .ok s
  | s, a :: rest => (runAction s a).bind (fun t => runActions t rest)

def finish (linearStates : List String) (s : Config) : Except String Config :=
  if !disjointB linearStates s.available then .error "lifecycle.unconsumed_linear_state"
  else if !decide s.consumed.Nodup then .error "lifecycle.linear_state_reused"
  else if !s.sawTerminal then .error "lifecycle.no_terminal_transition"
  else .ok s

def Invariant (s : Config) : Prop :=
  (∀ x ∈ s.verified, x ∈ s.scope) ∧ (∀ x ∈ s.boundHere, x ∈ s.scope)

theorem initial_invariant : Invariant {} := by simp [Invariant]

theorem applyAction_preserves (inv : Invariant s) (shape : Shaped a) :
    Invariant (applyAction s a) := by
  cases a <;> simp_all [applyAction, Invariant, Shaped, List.mem_cons, List.mem_append]
  · intro x hx
    exact hx.elim Or.inl (fun h => Or.inr (inv.2 x h))
  all_goals
    constructor
    · intro x hx
      exact hx.elim (fun h => Or.inl (shape x h)) (fun h => Or.inr (inv.1 x h))
    · intro x hx
      exact hx.elim Or.inl (fun h => Or.inr (inv.2 x h))

theorem admitted_shape (h : diagnose s a = none) : Shaped a := by
  unfold diagnose at h
  split at h
  · cases h
  · rename_i shape
    apply shapedB_sound
    simpa using shape

theorem runAction_success (h : runAction s a = .ok t) :
    diagnose s a = none ∧ t = applyAction s a := by
  cases hd : diagnose s a with
  | none => simp [runAction, hd] at h; exact ⟨rfl, h.symm⟩
  | some error => simp [runAction, hd] at h

theorem step_success (h : step s a = some t) :
    diagnose s a = none ∧ t = applyAction s a := by
  cases hd : diagnose s a with
  | none => simp [step, hd] at h; exact ⟨rfl, h.symm⟩
  | some error => simp [step, hd] at h

theorem step_preserves_invariant (inv : Invariant s) (h : step s a = some t) :
    Invariant t := by
  cases hd : diagnose s a with
  | none =>
      simp [step, hd] at h
      subst t
      exact applyAction_preserves inv (admitted_shape hd)
  | some error => simp [step, hd] at h

theorem runs_preserve_scope (inv : Invariant s)
    (run : SylphTRFormal.Runs step s actions t) : Invariant t := by
  induction run with
  | nil => exact inv
  | cons h _ ih => exact ih (step_preserves_invariant inv h)

theorem step_iff_runAction : step s a = some t ↔ runAction s a = .ok t := by
  cases hd : diagnose s a <;> simp [step, runAction, hd]

-- Connects the executable replay used by correspondence witnesses to Runs;
-- no success or invariant-preservation oracle is supplied as a hypothesis.
theorem runActions_iff_runs : runActions s actions = .ok t ↔
    SylphTRFormal.Runs step s actions t := by
  induction actions generalizing s with
  | nil =>
      constructor
      · intro h
        simp [runActions] at h
        subst t
        exact .nil
      · intro h
        cases h
        rfl
  | cons a rest ih =>
      constructor
      · intro h
        cases ha : runAction s a with
        | error error => simp [runActions, ha, Except.bind] at h
        | ok next =>
            simp [runActions, ha, Except.bind] at h
            exact .cons (step_iff_runAction.mpr ha) (ih.mp h)
      · intro h
        cases h with
        | cons ha tail =>
            have checked := step_iff_runAction.mp ha
            simp [runActions, checked, Except.bind, ih.mpr tail]

theorem replay_preserves_scope (inv : Invariant s)
    (checked : runActions s actions = .ok t) : Invariant t :=
  runs_preserve_scope inv (runActions_iff_runs.mp checked)

theorem construct_requires_bound_inputs
    (h : step s (.construct output inputs) = some t) :
    ∀ value ∈ inputs, value ∈ s.scope := by
  have hd := (step_success h).1
  cases ready : subsetB inputs s.scope with
  | true => simpa [subsetB, List.all_eq_true] using ready
  | false =>
      cases terminal : s.terminal <;>
        simp [diagnose, shapedB, localDiagnostic, terminal, ready] at hd

theorem verify_requires_bound_inputs
    (h : step s (.verify output inputs) = some t) :
    ∀ value ∈ inputs, value ∈ s.scope := by
  have hd := (step_success h).1
  cases ready : subsetB inputs s.scope with
  | true => simpa [subsetB, List.all_eq_true] using ready
  | false =>
      cases terminal : s.terminal <;>
        simp [diagnose, shapedB, localDiagnostic, terminal, ready] at hd

-- A value declaration alone never grants local availability. Only the explicit
-- input-boundary/binder classes below add a value to this projection's scope.
def BindingSource (a : Action) (value : String) : Prop :=
  match a with
  | .enter inputs => value ∈ inputs
  | .fresh output | .construct output _ | .sign output _ | .verify output _ => value = output
  | .receive _ fields | .consume _ fields _ _ | .read _ fields _ _ => value ∈ fields
  | _ => False

theorem action_binding_source (h : step s a = some t) (hv : value ∈ t.scope) :
    value ∈ s.scope ∨ BindingSource a value := by
  have same := (step_success h).2
  subst t
  cases a <;> simp_all [applyAction, BindingSource, List.mem_cons, List.mem_append]
  all_goals exact hv.symm

-- The only local instructions capable of adding a capability. Restore is an
-- explicit host-state boundary, not proof that a network term is authentic.
def EvidenceSource (a : Action) (value : String) : Prop :=
  match a with
  | .verify output _ => value = output
  | .consume _ _ evidence _ | .read _ _ evidence _ => value ∈ evidence
  | _ => False

theorem action_evidence_source (h : step s a = some t) (hv : value ∈ t.verified) :
    value ∈ s.verified ∨ EvidenceSource a value := by
  cases hd : diagnose s a with
  | some error => simp [step, hd] at h
  | none =>
      simp [step, hd] at h
      subst t
      cases a <;> simp_all [applyAction, EvidenceSource, List.mem_cons, List.mem_append]
      all_goals exact hv.symm

theorem runs_evidence_sources (run : SylphTRFormal.Runs step s actions t)
    (hv : value ∈ t.verified) :
    value ∈ s.verified ∨ ∃ a ∈ actions, EvidenceSource a value := by
  induction run with
  | nil => exact Or.inl hv
  | @cons s a next rest final h tail ih =>
      rcases ih hv with old | ⟨source, member, origin⟩
      · rcases action_evidence_source h old with old | origin
        · exact Or.inl old
        · exact Or.inr ⟨a, List.mem_cons_self, origin⟩
      · exact Or.inr ⟨source, List.mem_cons_of_mem a member, origin⟩

theorem receive_never_authorizes (h : step s (.receive message fields) = some t) :
    t.verified = s.verified := by
  cases hd : diagnose s (.receive message fields) with
  | some error => simp [step, hd] at h
  | none => simp [step, hd] at h; subst t; rfl

theorem missing_guard_rejected
    (missing : value ∈ guards) (absent : value ∉ s.verified) :
    step s (.emit args guards) = none := by
  have failed : subsetB guards s.verified = false := by
    cases hb : subsetB guards s.verified
    · rfl
    · have all : ∀ x ∈ guards, x ∈ s.verified := by
        simpa [subsetB, List.all_eq_true] using hb
      exact False.elim (absent (all value missing))
  by_cases terminal : s.terminal = true <;>
    by_cases scope : subsetB args s.scope = false <;>
    simp [step, diagnose, shapedB, localDiagnostic, failed, terminal, scope]

theorem state_write_requires_capability
    (h : step s (.create stateId fields evidence initial persistent) = some t) :
    ∀ value ∈ evidence, value ∈ s.verified := by
  have hd := (step_success h).1
  have shape := admitted_shape hd
  have checked : stateFieldsDiagnostic s evidence fields = none := by
    cases shapeCheck : subsetB evidence fields <;>
      cases terminal : s.terminal <;>
      cases init : initial <;>
      by_cases present : stateId ∈ s.available <;>
      simp_all [diagnose, shapedB, localDiagnostic]
  intro value member
  exact (stateFieldsDiagnostic_sound checked value (shape value member)).2 member

theorem consume_removes_availability
    (h : step s (.consume stateId fields evidence persistent) = some t) :
    stateId ∉ t.available := by
  cases hd : diagnose s (.consume stateId fields evidence persistent) with
  | some error => simp [step, hd] at h
  | none =>
      simp [step, hd] at h
      subst t
      simp [applyAction]

theorem unavailable_consume_rejected (absent : stateId ∉ s.available) :
    step s (.consume stateId fields evidence persistent) = none := by
  by_cases shape : subsetB evidence fields = false <;>
    by_cases terminal : s.terminal = true <;>
    by_cases created : stateId ∈ s.createdHere <;>
    simp [step, diagnose, shapedB, localDiagnostic, absent, shape, terminal, created]

theorem consecutive_consume_rejected
    (h : step s (.consume stateId fields evidence persistent) = some t) :
    step t (.consume stateId fields' evidence' persistent') = none :=
  unavailable_consume_rejected (consume_removes_availability h)

theorem finish_sound (h : finish linearStates s = .ok t) :
    t = s ∧ (∀ stateId ∈ linearStates, stateId ∉ s.available) ∧
    s.consumed.Nodup ∧ s.sawTerminal = true := by
  unfold finish at h
  split at h <;> simp_all
  split at h <;> simp_all
  split at h <;> simp_all [disjointB, List.all_eq_true]

end SylphTRFormal.SemanticActionConstruction
