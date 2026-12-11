/* Domain placement per the official SCS-C03 exam guide (topic ids keep their original prefix so saved progress is not lost).
   d1-waf            3.1.2  edge protection              -> D3
   d1-artifact       6.3.2  audit evidence               -> D6
   d5-genai-*        3.2.7  GenAI application guardrails -> D3
   d4-s3-lock        5.2.2  data integrity (Object Lock) -> D5
   d1-inspector-macie stays in D1 (Macie is 1.1.4; Inspector 3.2.3 is covered from D3 topics too) */
Object.assign(SCS.placement, {
  'd1-waf': 'd3',
  'd1-artifact': 'd6',
  'd5-genai-security': 'd3',
  'd5-genai-guardrails': 'd3',
  'd4-s3-lock': 'd5',
});
