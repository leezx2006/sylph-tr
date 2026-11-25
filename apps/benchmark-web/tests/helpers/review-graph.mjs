export function graphFixture(source='s', plan='p') {
  return {diagnostic_policy_version:'sylph-tr.review-diagnostics/17.0',
    source_sha256:source, semantic_plan_sha256:plan,
    relation_analysis:{schema_version:'sylph-tr.requirement-relations/1.1', nodes:[], edges:[], binding:{
      source_sha256:source, semantic_plan_sha256:plan, review_input_sha256:'current-evidence',
      analysis_rule_version:'sylph-tr.strand-inspired-relations/1.1',
      dependency_rule_version:'sylph-tr.review-dependencies/1.0', evidence_policy_version:'sylph-tr.relation-evidence/3.0'}}};
}
