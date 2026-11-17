# Lean 4 verification of Paper C refinement formulas

This project formalizes the first machine-checked core of Paper C using Lean
4.33.0. It has no external package dependency.

## Formalized equations

The paper notation

```text
πT(TrT(C(P))) ≈ πD(TrD(P))
πI(TrI(S)) ≼ πT(TrT(C(P)))
πE(TrE(E)) ≼ πI(TrI(S))
```

is represented by `ObservableEquivalent` and `ObservableRefines`.
`end_to_end_refinement` proves:

```text
πE(TrE(E)) ≼ πD(TrD(P))
```

under exactly those three premises. `end_to_end_property_transfer` then
proves that any predicate over the shared observation domain that holds for
all DSL traces also holds for every implementation trace.

## Additional verified results

- one-step observable simulation lifts to finite execution traces;
- the lifted simulation induces observable trace refinement;
- a minimal role-local DSL compiler preserves traces;
- a replacement with a different digest is rejected by hash binding;
- uniqueness under equal digests explicitly requires hash injectivity;
- missing verifier evidence or an unknown source map prevents the final
  `EndToEndVerified` status.

## Relational privacy extension

`Hyperproperty.lean` and `WeakBisimulation.lean` add the machine-checked core
for finite-observation privacy reasoning. The development proves both that
ordinary one-way implementation refinement is insufficient to preserve
observational equivalence and that a four-layer relational refinement square
is sufficient to establish finite implementation trace equivalence.

See `HYPERPROPERTY-VERIFICATION-REPORT.zh-CN.md` for the exact theorem scope
and the remaining Tamarin-to-implementation proof obligations.

## What is not proved yet

Lean currently checks the logical framework and a minimal compiler fragment.
It does not yet prove that:

- the production Python Protocol DSL compiler implements `CoreFragment`;
- Tamigloo implements the abstract I/O refinement premise;
- Gobra is sound;
- SHA-256 is collision free;
- crypto libraries, serialization, network code, or runtime assumptions are
  correct;
- infinite traces or liveness properties are preserved.

These are explicit proof obligations or trusted-computing-base assumptions,
not hidden consequences of the current theorems.

## Verification

From this directory, using the installed standalone Lean toolchain:

```powershell
& 'D:\Lean4\lean\bin\lake.exe' build
& 'D:\Lean4\lean\bin\lake.exe' env lean Verification.lean
```

The second command also prints the theorem signatures and audits the axiom
dependencies of the central results.
