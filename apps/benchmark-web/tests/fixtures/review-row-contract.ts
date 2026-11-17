import type {ClarificationRecord} from '../../app/lib/structuredRequirementClarification';

type Row = NonNullable<NonNullable<ClarificationRecord['sections']>[string]['rows']>[number];

// Public host-shaped fixture: pending supplementary text is not original-source evidence.
export const supplementaryReviewRow = {
  id: 'messages/Response', value: {fields: ['signature']}, origin: 'user_supplement_proposal',
  review_status: 'proposed', status: 'unknown', source_spans: [],
  supplement_spans: [{quote: 'The response also carries the signature.'}],
  supplement_sha256: 'e'.repeat(64),
  diagnostics: [{target: 'messages/Response/fields', path: 'messages/Response/fields',
    kind: 'needs_clarification', question: 'Confirm the added field.', blocking: true,
    authority: 'host_diagnostic', code: 'review.requires_confirmation', recovery: 'clarify_requirement'}],
} satisfies Row;
