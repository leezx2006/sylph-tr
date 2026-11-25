import SylphTRFormal.SortedSubstitutionV12
import SylphTRFormal.RuleExecutionV10

/-! A reference-input-qualified execution relation over the decoded core rule
inventory. State matching/instantiation/fresh primitives are explicitly SHARED
with the custom core; this is not an independent official Tamarin MSR semantics.
The new result replaces network input premises with independent reference DY
and proves exact event/state coverage by the unchanged stronger core. -/
namespace SylphTRFormal.ReferenceExecutionV12
open MessageTheoryV4 AdversaryV4 CanonicalTraceV4 ReferenceIntruderV12

def terms (r : Rule Term) : List Term :=
  (r.linearPremises ++ r.persistentPremises ++ r.linearConclusions ++ r.persistentConclusions ++ r.events).flatMap Fact.arguments ++
  r.inputs ++ r.outputs ++ r.equalities.flatMap (fun p => [p.1,p.2])

def legalRuleB (rho : Nat → Message) (r : Rule Term) : Bool :=
  (terms r).all (SortedSubstitutionV12.legalB rho)

def profileB (vars : List RuleCoreV9.Variable) (r : Rule Term) : Bool :=
  RuleCoreV9.variablesB vars && (terms r).all (SortedSubstitutionV12.templateB vars) &&
  r.freshBinders.all (fun n => vars.any fun v => decide (v.binder = n ∧ v.sort = .fresh)) &&
  decide r.freshBinders.Nodup

theorem profile_sorted (checked : profileB vars r = true)
    (values : SortedSubstitutionV12.valuesB vars rho = true) : legalRuleB rho r = true := by
  simp only [profileB, Bool.and_eq_true] at checked
  have shape := checked.1.1.2
  apply List.all_eq_true.mpr
  intro t ht
  exact SortedSubstitutionV12.template_sorted t (List.all_eq_true.mp shape t ht) values

inductive Step (rules : List (Rule Term)) : State Term → List (Fact Term) → State Term → Prop where
  | fire (r : Rule Term) (rho : Nat → Message) (before : State Term)
      (remainder : List (Fact Term)) (names : List Nat) (known : List Message)
      (member : r ∈ rules)
      (sorted : legalRuleB rho r = true)
      (knowledge : before.knowledge = known.map embed)
      (linear : before.linear.Perm (r.linearPremises.map (instFact sourceAlgebra (fun n => embed (rho n))) ++ remainder))
      (persistent : ∀ f ∈ r.persistentPremises, instFact sourceAlgebra (fun n => embed (rho n)) f ∈ before.persistent)
      (guards : ∀ p ∈ r.equalities, ∃ x y,
        embed x = sourceAlgebra.instantiate (fun n => embed (rho n)) p.1 ∧
        embed y = sourceAlgebra.instantiate (fun n => embed (rho n)) p.2 ∧ Equation x y)
      (inputs : ∀ t ∈ r.inputs, ∃ m,
        embed m = sourceAlgebra.instantiate (fun n => embed (rho n)) t ∧ Derives known m)
      (assignment : AssignsFresh (fun n => embed (rho n)) Term.freshName r.freshBinders names)
      (distinct : names.Nodup) (unused : ∀ n ∈ names, n ∉ before.usedNames) :
      Step rules before (r.events.map (instFact sourceAlgebra (fun n => embed (rho n))))
        ⟨r.linearConclusions.map (instFact sourceAlgebra (fun n => embed (rho n))) ++ remainder,
         r.persistentConclusions.map (instFact sourceAlgebra (fun n => embed (rho n))) ++ before.persistent,
         r.outputs.map (sourceAlgebra.instantiate (fun n => embed (rho n))) ++ before.knowledge,
         names ++ before.usedNames⟩
  | attackerFresh (before : State Term) (name : Nat) (unused : name ∉ before.usedNames) :
      Step rules before [] ⟨before.linear,before.persistent,Term.freshName name :: before.knowledge,name :: before.usedNames⟩

theorem step_covered (step : Step rules before events after) :
    CanonicalTraceV4.Step sourceAlgebra rules before events after := by
  cases step with
  | fire r rho before rest names known member sorted knowledge linear persistent guards inputs assignment distinct unused =>
    apply CanonicalTraceV4.Step.fire r (fun n => embed (rho n)) before rest names member linear persistent
    · intro p hp
      obtain ⟨x,y,hx,hy,eq⟩ := guards p hp
      change EqualModulo _ _
      rw [← hx,← hy]; exact equation_modulo eq
    · intro t ht
      obtain ⟨m,hm,derived⟩ := inputs t ht
      rw [← hm,knowledge]; exact deduction_sound derived
    · intro n; exact embed_ground (rho n)
    · exact assignment
    · exact distinct
    · exact unused
  | attackerFresh before name unused => exact .attackerFresh before name unused

inductive Run (rules : List (Rule Term)) : State Term → List (List (Fact Term)) → State Term → Prop where
  | nil (state) : Run rules state [] state
  | cons : Step rules before events middle → Run rules middle trace after → Run rules before (events :: trace) after

theorem run_covered (run : Run rules before trace after) :
    CanonicalTraceV4.Run sourceAlgebra rules before trace after := by
  induction run with
  | nil s => exact .nil s
  | cons step _ ih => exact .cons (step_covered step) ih

theorem target_run_covered (run : Run (rules.map (mapRule decode)) before trace after) :
    CanonicalTraceV4.Run targetAlgebra rules (mapState encode before)
      (mapTrace encode trace) (mapState encode after) := by
  have cancel : (rules.map (mapRule decode)).map (mapRule encode) = rules := by
    clear run
    induction rules with
    | nil => rfl
    | cons r rest ih =>
      rw [List.map_cons,List.map_cons,ih]
      congr 1
      cases r
      simp [mapRule,mapFact,List.map_map,Function.comp_def]
  simpa only [cancel] using map_run encode_hom (run_covered run)

theorem safety_transfer {property : List (List (Fact Term)) → Prop} (safe : ∀ trace after,
    CanonicalTraceV4.Run sourceAlgebra rules (initialState _) trace after → property trace)
    (run : Run rules (initialState _) trace after) : property trace :=
  safe _ _ (run_covered run)

theorem actual_term_sorted (checked : legalRuleB rho r = true) (member : t ∈ terms r) :
    ∃ m, embed m = substitute (fun n => embed (rho n)) t ∧
      SortedSubstitutionV12.fits (SortedSubstitutionV12.termSort t) m = true :=
  SortedSubstitutionV12.sorted_substitution t (List.all_eq_true.mp checked t member)

/- A sufficient known-input witness checker, separate from the universal DY
relation. A fallback reification never confers evidence: round trips are checked. -/
def proposed (t : Term) : Message := (reify t).getD .truth
def representedB (t : Term) : Bool := decide (embed (proposed t) = t)
def assignmentB (rho : Nat → Message) : List Nat → List Nat → Bool
  | [], [] => true
  | b :: bs, n :: ns => decide (rho b = .freshName n) && assignmentB rho bs ns
  | _, _ => false

theorem assignment_sound (h : assignmentB rho bs ns = true) :
    AssignsFresh (fun n => embed (rho n)) Term.freshName bs ns := by
  induction bs generalizing ns with
  | nil => cases ns <;> simp_all [assignmentB]; exact .nil
  | cons b bs ih =>
    cases ns with
    | nil => simp [assignmentB] at h
    | cons n ns =>
      simp only [assignmentB, Bool.and_eq_true, decide_eq_true_eq] at h
      exact .cons (by rw [h.1]; rfl) (ih h.2)

theorem knowledge_represented {xs : List Term} (h : xs.all representedB = true) :
    xs = (xs.map proposed).map embed := by
  induction xs with
  | nil => rfl
  | cons x xs ih =>
    simp only [List.all_cons, Bool.and_eq_true, representedB, decide_eq_true_eq] at h
    exact (congrArg (fun y => y :: xs) h.1.symm).trans
      (congrArg (List.cons (embed (proposed x))) (ih h.2))

def events (r : Rule Term) (rho : Nat → Message) :=
  r.events.map (instFact sourceAlgebra (fun n => embed (rho n)))
def result (r : Rule Term) (rho : Nat → Message) (s : State Term)
    (rest : List (Fact Term)) (names : List Nat) : State Term :=
  ⟨r.linearConclusions.map (instFact sourceAlgebra (fun n => embed (rho n))) ++ rest,
   r.persistentConclusions.map (instFact sourceAlgebra (fun n => embed (rho n))) ++ s.persistent,
   r.outputs.map (sourceAlgebra.instantiate (fun n => embed (rho n))) ++ s.knowledge,
   names ++ s.usedNames⟩

def readyB (r : Rule Term) (rho : Nat → Message) (s : State Term)
    (rest : List (Fact Term)) (names : List Nat) : Bool :=
  let inst := sourceAlgebra.instantiate (fun n => embed (rho n))
  legalRuleB rho r && (s.knowledge.all representedB &&
  (decide (s.linear.Perm (r.linearPremises.map (instFact sourceAlgebra (fun n => embed (rho n))) ++ rest)) &&
  (r.persistentPremises.all (fun f => decide (instFact sourceAlgebra (fun n => embed (rho n)) f ∈ s.persistent)) &&
  (r.equalities.all (fun p => representedB (inst p.1) && (representedB (inst p.2) && decide (EqualModulo (inst p.1) (inst p.2)))) &&
  (r.inputs.all (fun t => representedB (inst t) && decide (proposed (inst t) ∈ s.knowledge.map proposed)) &&
  (assignmentB rho r.freshBinders names &&
  (decide names.Nodup && names.all (fun n => decide (n ∉ s.usedNames)))))))))

theorem checked_step (member : r ∈ rules) (checked : readyB r rho s rest names = true) :
    Step rules s (events r rho) (result r rho s rest names) := by
  simp only [readyB, Bool.and_eq_true, List.all_eq_true, decide_eq_true_eq] at checked
  rcases checked with ⟨sorted, knowledge, linear, persistent, guards, inputs, assignment, distinct, unused⟩
  apply Step.fire r rho s rest names (s.knowledge.map proposed) member sorted
  · exact knowledge_represented (List.all_eq_true.mpr knowledge)
  · exact linear
  · exact persistent
  · intro p hp
    obtain ⟨left, right, equal⟩ := guards p hp
    have hl := of_decide_eq_true left
    have hr := of_decide_eq_true right
    refine ⟨_, _, hl, hr, (equation_iff _ _).mpr ?_⟩
    simpa only [hl, hr] using equal
  · intro t ht
    obtain ⟨repr, present⟩ := inputs t ht
    exact ⟨_, of_decide_eq_true repr, .known present⟩
  · exact assignment_sound assignment
  · exact distinct
  · exact unused
end SylphTRFormal.ReferenceExecutionV12
