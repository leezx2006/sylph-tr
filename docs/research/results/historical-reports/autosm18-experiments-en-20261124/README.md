# Experimental results on the AutoSM protocol set

The English results section follows the three experiments in the project design. Each page pairs one vector figure with one table. This release reanalyses archived runs and adds four requirement traces. The collection contains one first draft per attempted protocol and reported configuration. The 18 protocols were used in method development.

## Method names and execution settings

The figures use GPT-6.2 as the model-family name. The following settings identify the runs behind the paper labels. Model names for the hosted calls are the requested deployment identifiers recorded by the client.

| Paper label | Input and generator | Archived configuration |
| --- | --- | --- |
| AutoSM | English source interpreted into λ-DSL, followed by the AutoSM pipeline | GPT-6.2 Sol, xhigh |
| GPT-6.2 direct | English source supplied directly to the Tamarin code generator | GPT-6.2 Sol, xhigh |
| Six-view GPT-6.2 | English source, retrieval, requirement plan and action plan supplied to the GPT-6.2 code generator | GPT-6.2 Astra, high for code generation |
| V8 LoRA | Fourteen admitted cases supplied with retrieval and both plans to the adapted code generator | SylphTR V8 LoRA, step 450 |

The upstream six-view plans requested GPT-6.2 Astra. The code generator differed between the two SylphTR configurations. The 18-case GPT-6.2 run scored 41.59 after repair. The 14-case V8 LoRA run scored 0.00 after repair. A matched adapter-on/adapter-off comparison is still needed to estimate the effect of LoRA training.

## Reading the figures

1. **Interpretation and handoff.** Figure 1 follows artifact counts at method-specific stages. Table 1 traces four source requirements from Example and Toy into the first draft and handoff. AutoSM used Sol for 16 attempted protocols, with EDHOC and SSH deferred. SylphTR used Astra for the 18 plans and V8 for the 14 cases that passed the experimental admission gate. Native admission and human confirmation were both zero. Neither gate counts nor these four traces estimate full-corpus semantic fidelity.
2. **Direct and plan-conditioned generation.** Figure 2 preserves the proof outcome for every protocol, including memory exhaustion and timeout. Table 2 compares Sol and Astra on 18 common English inputs and shows the V8 branch on its own 14 admitted protocols. The Sol input contained the original text. Astra additionally received retrieved material, the requirement plan and the action plan. Sol used the requested xhigh setting and Astra high. Four plans outside V8 admission were supplied to the exploratory Astra generation condition. Differences apply to these combined configurations.
3. **Repair and component ablation.** Figure 3 locates changes on each edited Astra draft. Table 3 includes all 18 paired Astra files and the 14 paired V8 files. The archived first draft is the no-feedback comparison. The Astra repair path includes diagnostic-conditioned calls and subsequent local edits. Four planned arms remain open in this batch (no plan input, no retrieval, no LoRA and raw-query retrieval). Independent review time, complete costs and protocol-level source-retention rates remain unmeasured.

## Score units and verifier budget

The common file-level evaluation uses Tamarin 1.12.0 and Maude 3.2.1. The recorded limits are 90 seconds for parsing, 120 seconds for strict loading (10-second derivation check), and 360 seconds for the proof process, with one core and a 1,536 MiB heap cap. All attempted protocols stay in the coverage denominator. Naxos has no decisive reference label and none of the three generators in the 18-protocol comparison produced a verdict on it.

At file level, a falsified applicable safety claim yields UNSAFE. A completed file verdict is compared with the corresponding reference file label. The score is 100 times the harmonic mean of coverage and quality, where quality is the harmonic mean of accuracy and F1. File-level F1 treats UNSAFE as positive. The strict variant counts a verdict only after a strict load and a warning-free proof run. The default variant admits a returned verdict with warnings. A file can therefore yield a default verdict despite failing strict loading. A matching file label alone does not establish equivalence of the underlying security claims.

The historical property-level runs used reference properties as units and verified as the positive class. AutoSM returned four matching decisions on 73 properties after evaluation-side observation mapping. Direct Sol returned 16 decisions on 88 properties, 15 matching. The scores were 10.39 and 30.51. Restricting Sol to the 73 registered properties of the common 16 protocols gives 35.61. The archived property evaluations also used different run budgets. Astra’s 41.59 concerns file judgements. The external AutoSM evaluation uses the CrypFormBench Generation aggregation formula. The numbers describe a local evaluation on this development corpus. [Generation metric](https://arxiv.org/html/2606.25561v1#S4.SS5)

## Source identity and reuse

The English inputs are frozen primary-source excerpts for the 18 AutoSM protocol cases. Each source and reference model has its own hash in the comparison input. The historical run records pin AutoSM to c0fd24320cbadea32e97012436395921a67f0516 and CrypFormBench to b5540654533dbb7a491ece75e50c8da67defc604. The Astra generation archive records project HEAD 311a60cabcee12de9cde1d55c8c3cdd07d4550f5 with hashes of the relevant working files. The version record identifies the Tamarin build and its local modifications. [AutoSM benchmark](https://github.com/zerrymore/AutoSM/tree/c0fd24320cbadea32e97012436395921a67f0516/benchmark)

- Open **Experimental_Results.pdf** for the three English results pages. Each figure is also available in SVG, vector PDF and 450 dpi PNG.
- For LaTeX, load booktabs and tabularx, then input the three table files. The starred table environment is suitable for a double-column manuscript. The three CSV files contain the exact displayed rows. The supplementary historical-score-units.csv records both the unit and positive class for each historical score.
- To redraw the figures from the data, place plot_experiments.m beside results.json, select that directory and run plot_experiments in MATLAB or GNU Octave. The supplied SVGs were rendered by GNU Octave 8.4. GNU Octave execution was verified for this release.
- To rebuild results.json from the complete project, run collect.py in its original workspace location. It checks the hashes of the generated candidates against the corresponding verifier records, the source and plan identities, and the eight edited Astra file pairs. It recomputes the scores and the leave-one-protocol-out sensitivity from the frozen comparison input.
- publish.py exports the PDFs, English LaTeX and CSV material and PNG renderings. It requires Python, ReportLab, pypdf, Poppler and Arial/Times New Roman fonts. PAPER_FONT_DIR can point to a directory containing the named TrueType fonts.
- evidence/source-manifest.json lists workspace-relative file paths and SHA-256 digests. The ZIP includes the normalized per-protocol records and selected original artifacts under evidence/workspace, plus proof examples for Woo–Lam, Otway–Rees and sigfox.
