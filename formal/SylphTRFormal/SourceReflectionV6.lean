import SylphTRFormal.SourceStatefulV6

/-! Reflection requires every actual rule to be covered by an original source
transaction (including initialization). It is not obtained from encoding
bijectivity alone. World and batch permutations preserve all multiplicities. -/
namespace SylphTRFormal.SourceReflectionV6
open CanonicalTraceV4 MessageTheoryV4 AdversaryV4 WorldEquivalenceV6 SourceStatefulV6

theorem inst_source (valuation : Nat → MessageTheoryV4.Term) (fact : Fact MessageTheoryV4.Term) :
    instFact sourceAlgebra valuation fact = SourceAtomicV5.normalizeFact (mapFact (substitute valuation) fact) := by
  cases fact
  simp [instFact, sourceAlgebra, SourceAtomicV5.normalizeFact, mapFact, List.map_map, Function.comp_def]

theorem checked_step_reflects (checked : SourceStatefulV6.checkB p target = true)
    (step : Step sourceAlgebra [target] before events after) :
    ∃ sourceEvents next, SourceStep [p] before sourceEvents next ∧
      sourceEvents.Perm events ∧ Equivalent next after := by
  obtain ⟨_, _, effect, lowered, correspondence⟩ := SourceStatefulV6.checkB_sound checked
  rcases correspondence with ⟨_, lp, lc, pc, fresh, persistent, inputs, outputs, actions, guards⟩
  cases step with
  | fire rule valuation before remainder names member linear persistentReady guardsReady inputsReady ground assignment distinct unused =>
    have selected : rule = target := List.mem_singleton.mp member
    subst rule
    let runtime := SourceStatefulV6.mapEffect (substitute valuation) effect
    have evaluated : evaluate p valuation = some runtime := by
      rw [evaluate_lowering, lowered]; rfl
    have functions : instFact sourceAlgebra valuation =
        fun fact => SourceAtomicV5.normalizeFact (mapFact (substitute valuation) fact) := funext (inst_source valuation)
    obtain ⟨sourceNames, assigned, namesPerm⟩ := fresh_assignment_permute fresh.symm assignment
    have ready : Admissible valuation before runtime remainder sourceNames := by
      refine ⟨⟨ground, ?_, ?_, ?_⟩, ?_, assigned, namesPerm.nodup_iff.mp distinct, ?_⟩
      · intro fact present
        change fact ∈ effect.core.required.map (mapFact (substitute valuation)) at present
        obtain ⟨template, member, rfl⟩ := List.mem_map.mp present
        rw [← inst_source]
        exact persistentReady template (persistent.1 _ member)
      · intro term present
        change term ∈ effect.core.inputs.map (substitute valuation) at present
        obtain ⟨template, member, rfl⟩ := List.mem_map.mp present
        exact inputsReady template (inputs.mem_iff.mp member)
      · intro pair present
        change pair ∈ effect.core.guards.map (fun (a,b) => (substitute valuation a, substitute valuation b)) at present
        obtain ⟨template, member, rfl⟩ := List.mem_map.mp present
        simpa [sourceAlgebra, EqualModulo] using guardsReady template (guards.mem_iff.mp member)
      · have mapped := ((lp.map (instFact sourceAlgebra valuation)).symm).append_right remainder
        rw [functions] at mapped
        exact linear.trans (by simpa [runtime, SourceStatefulV6.mapEffect, List.map_map, Function.comp_def, functions] using mapped)
      · intro name present
        exact unused name (namesPerm.mem_iff.mpr present)
    have execution : Execution p valuation before (runtime.core.events.map SourceAtomicV5.normalizeFact)
        (resultState before runtime remainder sourceNames) :=
      ⟨runtime, remainder, sourceNames, evaluated, ready, rfl, rfl⟩
    refine ⟨_, _, .block p (by simp) execution, ?_, ?_⟩
    · have mapped := actions.map (instFact sourceAlgebra valuation)
      rw [functions] at mapped
      simpa [runtime, SourceStatefulV6.mapEffect, SourceAtomicV5.mapEffect, List.map_map, Function.comp_def, functions] using mapped
    · refine ⟨?_, ?_, ?_, namesPerm.symm.append_right before.usedNames⟩
      · have mapped := (lc.map (instFact sourceAlgebra valuation)).append_right remainder
        rw [functions] at mapped
        simpa [runtime, resultState, SourceStatefulV6.mapEffect, List.map_map, Function.comp_def, functions] using mapped
      · have mapped := (pc.map (instFact sourceAlgebra valuation)).append_right before.persistent
        rw [functions] at mapped
        simpa [runtime, resultState, SourceStatefulV6.mapEffect, List.map_map, Function.comp_def, functions] using mapped
      · simpa [runtime, resultState, SourceStatefulV6.mapEffect, SourceAtomicV5.mapEffect, sourceAlgebra,
          List.map_map, Function.comp_def] using
          (outputs.map (sourceAlgebra.instantiate valuation)).append_right before.knowledge
  | attackerFresh before name unused =>
    exact ⟨[], _, .attackerFresh before name unused, .refl _, equivalent_refl _⟩

theorem source_step_mono (subset : ∀ program ∈ small, program ∈ large)
    (step : SourceStep small before events after) : SourceStep large before events after := by
  cases step with
  | block program member execution => exact .block program (subset program member) execution
  | attackerFresh before name unused => exact .attackerFresh before name unused

def Covered (programs : List Program) (rules : List (Rule MessageTheoryV4.Term)) : Prop :=
  ∀ rule ∈ rules, ∃ program ∈ programs, SourceStatefulV6.checkB program rule = true

theorem core_step_reflects (covered : Covered programs rules)
    (step : Step sourceAlgebra rules before events after) :
    ∃ sourceEvents next, SourceStep programs before sourceEvents next ∧
      sourceEvents.Perm events ∧ Equivalent next after := by
  cases step with
  | fire rule valuation before remainder names member linear persistent guards inputs ground assignment distinct unused =>
    obtain ⟨program, present, checked⟩ := covered rule member
    have singleton := Step.fire (a := sourceAlgebra) (rules := [rule]) rule valuation before remainder names
      (by simp) linear persistent guards inputs ground assignment distinct unused
    obtain ⟨batch, next, source, observations, world⟩ := checked_step_reflects checked singleton
    refine ⟨batch, next, source_step_mono ?_ source, observations, world⟩
    intro selected selectedMem
    simpa only [List.mem_singleton.mp selectedMem] using present
  | attackerFresh before name unused =>
    exact ⟨[], _, .attackerFresh before name unused, .refl _, equivalent_refl _⟩

theorem core_run_reflects (covered : Covered programs rules)
    (same : Equivalent before alternate) (run : Run sourceAlgebra rules before trace after) :
    ∃ sourceTrace next, SourceRun programs alternate sourceTrace next ∧
      BatchEquivalent sourceTrace trace ∧ Equivalent next after := by
  induction run generalizing alternate with
  | nil state => exact ⟨[], alternate, .nil _, .nil, equivalent_symm same⟩
  | cons step _ ih =>
    obtain ⟨rebased, actual, related⟩ := step_rebase same step
    obtain ⟨batch, middle, source, observations, world⟩ := core_step_reflects covered actual
    obtain ⟨rest, next, remaining, traces, final⟩ := ih (equivalent_trans related (equivalent_symm world))
    exact ⟨batch :: rest, next, .cons source remaining, .cons observations traces, final⟩

theorem batch_map (f : α → β) (same : BatchEquivalent left right) :
    BatchEquivalent (mapTrace f left) (mapTrace f right) := by
  induction same with
  | nil => exact .nil
  | cons head _ ih => exact .cons (head.map (mapFact f)) ih

theorem target_run_reflects
    (covered : ∀ rule ∈ candidate, ∃ program ∈ programs,
      SourceStatefulV6.checkB program (mapRule decode rule) = true)
    (run : Run targetAlgebra candidate before trace after) :
    ∃ sourceTrace next, SourceRun programs (mapState decode before) sourceTrace next ∧
      BatchEquivalent (mapTrace encode sourceTrace) trace ∧ Equivalent (mapState encode next) after := by
  have sourceCovered : Covered programs (candidate.map (mapRule decode)) := by
    intro rule member
    obtain ⟨target, present, rfl⟩ := List.mem_map.mp member
    exact covered target present
  obtain ⟨sourceTrace, next, source, observations, world⟩ :=
    core_run_reflects sourceCovered (equivalent_refl _) (map_run decode_hom run)
  refine ⟨sourceTrace, next, source, ?_, ?_⟩
  · simpa only [target_trace_roundtrip] using batch_map encode observations
  · simpa only [target_state_roundtrip] using equivalent_map encode world

end SylphTRFormal.SourceReflectionV6
