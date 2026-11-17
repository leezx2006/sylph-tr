# Research tool routing

The scripts in this directory are experiment drivers, not runtime library APIs.

- Contract and annotation: `annotation_workflow.py`, `build_paper_a_main_experiment_package.py`.
- Native-fragment validation: `audit_native_fragment_coverage.py`, `run_native_fragment_tamarin_differential.py`.
- Development experiment: `build_native_adequacy_pilot.py`, `build_native_mutation_suite_v1.py`, `build_native_development_report_v1.py`, `verify_and_freeze_native_development_v1.py`.
- Factorial and feedback experiments: `build_native_tamarin_factorial.py`, `run_semantic_drift_ablation.py`, `build_semantic_feedback_experiment.py`, `run_semantic_feedback_main_experiment.py`.
- Analysis and figures: `analyze_semantic_drift.py`, `analyze_semantic_feedback_results.py`, `render_semantic_drift_figures.py`.
- Artifact checks: `verify_semantic_drift_artifact.py`.

New scripts should import experiment functions from `sylph_tr.adequacy.research`
and production certification from `sylph_tr.adequacy.api`.  They must write
new outputs rather than mutate frozen artifacts.
