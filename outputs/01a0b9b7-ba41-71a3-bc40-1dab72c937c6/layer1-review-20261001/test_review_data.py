import unittest

from review_data import build_view


class ReviewEvidenceTests(unittest.TestCase):
    def setUp(self):
        self.segments = [
            {'segment_id': 's1', 'text': 'If verification fails, reject.', 'start': 0, 'end': 30},
            {'segment_id': 's2', 'text': 'A separate requirement.', 'start': 31, 'end': 54},
        ]

    def test_unlinked_source_is_visible_without_being_declared_omitted(self):
        view = build_view({'sections': {}, 'structure': None}, self.segments)
        self.assertEqual([r['segment_id'] for r in view['source_rows']], ['s1', 's2'])
        self.assertEqual(view['source_rows'][1]['link_state'], 'no_declared_link')

    def test_original_section_text_is_kept_even_when_the_structure_is_invalid(self):
        candidate = {'sections': {'interaction': {'text': 'Reject every request.', 'citation_ids': ['s1']}}, 'structure': None}
        view = build_view(candidate, self.segments)
        self.assertEqual(len(view['source_rows']), 2)
        self.assertIn('Reject every request.', view['source_rows'][0]['module_output'])
        self.assertNotIn('Reject every request.', view['source_rows'][1]['module_output'])

    def test_fact_ids_and_unresolved_object_references_are_not_repaired_by_export(self):
        candidate = {'sections': {}, 'structure': {'objects': [], 'modules': {'cryptography': {'facts': [
            {'id': 'f1', 'kind': 'verify', 'fields': {'key': {'status': 'specified', 'value': 'bad-key-id'}}, 'source': {'citation_ids': ['s1']}}
        ]}}}}
        view = build_view(candidate, self.segments)
        self.assertEqual(len(view['source_rows']), 2)
        self.assertEqual(len(view['fact_rows']), 1)
        self.assertEqual(view['source_rows'][0]['fact_ids'], ['f1'])
        self.assertIn('bad-key-id', view['fact_rows'][0]['raw_json'])
        self.assertEqual(candidate['structure']['modules']['cryptography']['facts'][0]['fields']['key']['value'], 'bad-key-id')

    def test_facts_without_source_references_remain_available_for_review(self):
        candidate = {'structure': {'modules': {'goals': {'security_facts': [
            {'id': 'f2', 'kind': 'secrecy', 'fields': {}, 'source': {'citation_ids': []}}
        ]}}}, 'sections': {}}
        view = build_view(candidate, self.segments)
        self.assertEqual(len(view['fact_rows']), 1)
        self.assertEqual(view['fact_rows'][0]['fact_id'], 'f2')
        self.assertEqual(view['fact_rows'][0]['citation_ids'], [])
        self.assertEqual(view['fact_rows'][0]['source_text'], '')

    def test_misplaced_statement_is_exposed_at_its_original_path(self):
        candidate = {'sections': {}, 'structure': {'modules': {'statements': [
            {'id': 'st1', 'source': {'citation_ids': ['s1']}, 'fact_ids': ['missing-fact']}
        ]}}}
        view = build_view(candidate, self.segments)
        self.assertIn('st1', [r['entity_id'] for r in view['component_rows']])
        row = next(r for r in view['component_rows'] if r['entity_id'] == 'st1')
        self.assertEqual(row['path'], '/structure/modules/statements/0')
        self.assertIn('missing-fact', row['raw_json'])


if __name__ == '__main__':
    unittest.main()
