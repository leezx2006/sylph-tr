import Lake

open Lake DSL

package semanticAdequacy where
  version := v!"0.1.0"

@[default_target]
lean_lib SemanticAdequacy where
  roots := #[`SemanticAdequacy, `ContractSemantics, `TamarinCore,
    `WitnessReplay, `BindingBridge, `Renaming, `CertificateSoundness,
    `SemanticSlots, `BoundedUniversal, `CompleteCertificate,
    `TraceExceptionSemantics, `NativeObserverCertificate,
    `ObserverExtensionLogic,
    `ProofExamples, `CompleteProofExamples,
    `SemanticAdequacyAudit]
