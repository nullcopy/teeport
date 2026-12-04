limits:
let
  maximum = 9223372036854775807;
  add =
    a: b:
    if a < 0 || b < 0 || a > maximum - b then
      throw "teeport: memory reservation arithmetic overflow"
    else
      a + b;
  sum = builtins.foldl' add 0;
  multiply =
    a: b:
    if a < 0 || b < 0 || (b != 0 && a > builtins.div maximum b) then
      throw "teeport: memory reservation arithmetic overflow"
    else
      a * b;
  l = limits;
  perRequest = sum [
    l.body_bytes
    l.transcript_bytes
    l.upstream_bytes
    l.plaintext_bytes
    l.local_response_bytes
    l.http_frame_bytes
    l.sse_event_bytes
    l.sse_line_bytes
    l.replay_chunk_bytes
    l.schema_bytes
    l.argument_bytes
    l.tool_definitions_bytes
    l.credential_bytes
  ];
in
sum [
  (multiply (add l.concurrent_requests l.queue_requests) perRequest)
  (multiply l.connections (add l.header_bytes l.body_bytes))
  l.evidence_cache_bytes
  l.collateral_cache_bytes
  (multiply l.concurrent_requests l.verification_bytes)
  (multiply l.verification_fetch_concurrency (sum [
    l.evidence_bytes
    l.collateral_bytes
    l.catalog_bytes
  ]))
  (256 * 1024 * 1024)
]
