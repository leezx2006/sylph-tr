# Verified Protocol Sketch Library v2

This directory is a fail-closed, literature-governed staging area. It currently
contains **24 candidate protocol families and zero certified pairs**. Candidate
metadata is not exposed to the production LLM catalog.

The build order is:

1. map primary literature and pinned licensed artifacts;
2. audit six-axis structural distinctness;
3. build typed Requirement, Threat, Property, and Protocol ASTs;
4. create one-fault executable mutants and obtain real attack traces;
5. repair and regress every unchanged property;
6. bind every input, compiler, tool, command, output, and trace into a signed
   v2 certificate;
7. admit only certificates passing the independent fail-closed audit into the
   public LLM catalog.

Rebuild and audit:

```powershell
python tools/generation/build_verified_sketches_v2.py
python tools/generation/audit_verified_sketches_v2.py
```

`AUDIT.json` validates governance consistency. It is not a protocol proof.
`BUILD_REPORT.json` is the authoritative progress summary and intentionally
reports no certified models until every machine acceptance condition is met.
