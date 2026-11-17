# Paper B TACAS submission package

This directory is the submission-oriented source package for:

> **Proof-Backed Online Semantic Constrained Generation for Tamarin
> Security-Protocol Specifications**

The paper uses the Springer LNCS class expected by TACAS. The package includes
the official LNCS class and bibliography style used for the archived build.

## Package status

- Formal definitions and implemented-fragment claims are drafted.
- The deterministic gold-prefix, Lean, certificate, and Tamarin conformance
  results are complete.
- The exploratory V6 matrix contains 720 Codex workflows. The generated tables
  are accepted only after the analysis step validates all 720 unique
  task--seed--method cells against the V6 experiment hash.
- The backend owns a fixed event-level PropertyAST and proves executability plus
  requested authentication, secrecy, and forward-secrecy lemmas. Arbitrary
  property discovery and natural-language completeness are not claimed.

After the V6 matrix is complete, run the analysis and package builder from the
repository root. Do not use an incomplete matrix for a method-effect claim.

```text
python tools/reporting/build_paper_b_package.py
```

Then compile `main.tex` with Tectonic or another compatible LaTeX engine.
