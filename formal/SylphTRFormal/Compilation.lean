namespace SylphTRFormal

theorem canonical_input_byte_determinism
    (canonicalize : Source → Canonical)
    (render : Canonical → Bytes)
    (sameCanonical : canonicalize left = canonicalize right) :
    render (canonicalize left) = render (canonicalize right) := by
  exact congrArg render sameCanonical

inductive Label (Event : Type) where
  | tau
  | observable (event : Event)

def observableProjection : List (Label Event) → List Event
  | [] => []
  | .tau :: rest => observableProjection rest
  | .observable event :: rest => event :: observableProjection rest

theorem tau_is_unobservable (trace : List (Label Event)) :
    observableProjection (.tau :: trace) = observableProjection trace := rfl

def ObservableTrace
    (traces : List (Label Event) → Prop)
    (observed : List Event) : Prop :=
  ∃ trace, traces trace ∧ observableProjection trace = observed

theorem observable_trace_equivalence_of_two_simulations
    (forward : ∀ source,
      sourceTraces source →
      ∃ target, targetTraces target ∧
        observableProjection source = observableProjection target)
    (reverse : ∀ target,
      targetTraces target →
      ∃ source, sourceTraces source ∧
        observableProjection target = observableProjection source) :
    ∀ observed,
      ObservableTrace sourceTraces observed ↔
      ObservableTrace targetTraces observed := by
  intro observed
  constructor
  · rintro ⟨source, sourceValid, rfl⟩
    obtain ⟨target, targetValid, same⟩ := forward source sourceValid
    exact ⟨target, targetValid, same.symm⟩
  · rintro ⟨target, targetValid, rfl⟩
    obtain ⟨source, sourceValid, same⟩ := reverse target targetValid
    exact ⟨source, sourceValid, same.symm⟩

theorem end_to_end_conditional_safety
    {UserTrace ProtocolTrace ModelTrace : Type}
    (beta : UserTrace → ProtocolTrace)
    (alpha : ProtocolTrace → ModelTrace)
    (userTraces : UserTrace → Prop)
    (protocolTraces : ProtocolTrace → Prop)
    (modelTraces : ModelTrace → Prop)
    (userGood : UserTrace → Prop)
    (protocolGood : ProtocolTrace → Prop)
    (modelGood : ModelTrace → Prop)
    (requirementsCovered : ∀ userTrace,
      userTraces userTrace → protocolTraces (beta userTrace))
    (requirementReflected : ∀ userTrace,
      protocolGood (beta userTrace) → userGood userTrace)
    (compilerSimulation : ∀ protocolTrace,
      protocolTraces protocolTrace → modelTraces (alpha protocolTrace))
    (propertyCompilationSound : ∀ protocolTrace,
      modelGood (alpha protocolTrace) → protocolGood protocolTrace)
    (modelProof : ∀ modelTrace, modelTraces modelTrace → modelGood modelTrace) :
    ∀ userTrace, userTraces userTrace → userGood userTrace := by
  intro userTrace userValid
  have protocolValid := requirementsCovered userTrace userValid
  have modelValid := compilerSimulation (beta userTrace) protocolValid
  have targetGood := modelProof (alpha (beta userTrace)) modelValid
  have sourceGood := propertyCompilationSound (beta userTrace) targetGood
  exact requirementReflected userTrace sourceGood

end SylphTRFormal
