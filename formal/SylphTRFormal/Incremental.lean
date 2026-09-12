namespace SylphTRFormal

inductive Runs (step : State → Action → Option State) :
    State → List Action → State → Prop where
  | nil : Runs step state [] state
  | cons
      (hstep : step state action = some next)
      (htail : Runs step next actions final) :
      Runs step state (action :: actions) final

structure IncrementalKernel (State Action Complete : Type) where
  init : State
  invariant : State → Prop
  step : State → Action → Option State
  finish : State → Option Complete
  wellFormed : Complete → Prop
  initSafe : invariant init
  stepPreserves : ∀ {state action next},
    invariant state → step state action = some next → invariant next
  finishSound : ∀ {state complete},
    invariant state → finish state = some complete → wellFormed complete

theorem runs_preserve_invariant
    (kernel : IncrementalKernel State Action Complete)
    (hrun : Runs kernel.step start actions final)
    (hsafe : kernel.invariant start) :
    kernel.invariant final := by
  induction hrun with
  | nil => exact hsafe
  | cons hstep _ ih =>
      apply ih
      exact kernel.stepPreserves hsafe hstep

theorem constrained_generation_finish_sound
    (kernel : IncrementalKernel State Action Complete)
    (hrun : Runs kernel.step kernel.init actions final)
    (hfinish : kernel.finish final = some complete) :
    kernel.wellFormed complete := by
  apply kernel.finishSound
  · exact runs_preserve_invariant kernel hrun kernel.initSafe
  · exact hfinish

theorem semantic_beam_inherits_safety
    (kernel : IncrementalKernel State Action Complete)
    (beamPath : Runs kernel.step kernel.init actions final)
    (returned : kernel.finish final = some complete) :
    kernel.wellFormed complete :=
  constrained_generation_finish_sound kernel beamPath returned

def finishFromBatch
    (project : State → Option Complete)
    (batchCheck : Complete → Bool)
    (state : State) : Option Complete :=
  match project state with
  | none => none
  | some complete =>
      if batchCheck complete = true then some complete else none

theorem finish_from_batch_iff
    (project : State → Option Complete)
    (batchCheck : Complete → Bool) :
    finishFromBatch project batchCheck state = some complete ↔
      project state = some complete ∧ batchCheck complete = true := by
  cases hproject : project state with
  | none => simp [finishFromBatch, hproject]
  | some candidate =>
      by_cases hchecked : batchCheck candidate = true
      · constructor
        · intro finished
          have same : candidate = complete := by
            simpa [finishFromBatch, hproject, hchecked] using finished
          subst complete
          exact ⟨rfl, hchecked⟩
        · rintro ⟨projected, checked⟩
          have same : candidate = complete := Option.some.inj projected
          subst complete
          simp [finishFromBatch, hproject, hchecked]
      · constructor
        · intro finished
          simp [finishFromBatch, hproject, hchecked] at finished
        · rintro ⟨projected, checked⟩
          have same : candidate = complete := Option.some.inj projected
          subst complete
          exact False.elim (hchecked checked)

theorem finish_from_batch_sound
    (project : State → Option Complete)
    (batchCheck : Complete → Bool)
    (finished : finishFromBatch project batchCheck state = some complete) :
    batchCheck complete = true :=
  (finish_from_batch_iff project batchCheck).mp finished |>.2

inductive Repairs
    (pre : State → Repair → Prop)
    (applyRepair : State → Repair → State) :
    State → List Repair → State → Prop where
  | nil : Repairs pre applyRepair state [] state
  | cons
      (hpre : pre state repair)
      (htail : Repairs pre applyRepair (applyRepair state repair) repairs final) :
      Repairs pre applyRepair state (repair :: repairs) final

theorem repair_invariant_preservation
    (inv : State → Prop)
    (pre : State → Repair → Prop)
    (applyRepair : State → Repair → State)
    (hsingle : ∀ {state repair},
      inv state → pre state repair → inv (applyRepair state repair))
    (hrun : Repairs pre applyRepair start repairs final)
    (hstart : inv start) :
    inv final := by
  induction hrun with
  | nil => exact hstart
  | cons hpre _ ih =>
      apply ih
      exact hsingle hstart hpre

abbrev RepairMeasure := Nat × (Nat × (Nat × Nat))

abbrev RepairLex : RepairMeasure → RepairMeasure → Prop :=
  Prod.Lex Nat.lt (Prod.Lex Nat.lt (Prod.Lex Nat.lt Nat.lt))

theorem strict_lex_repair_measure_well_founded : WellFounded RepairLex := by
  exact (Prod.lex Nat.lt_wfRel
    (Prod.lex Nat.lt_wfRel
      (Prod.lex Nat.lt_wfRel Nat.lt_wfRel))).wf

end SylphTRFormal
