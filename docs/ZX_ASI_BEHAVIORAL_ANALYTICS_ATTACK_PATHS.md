# ZX-ASI behavioral analytics and attack-path simulation

This increment adds two deterministic offline analysis primitives:

- **Behavioral deviation analysis:** compares caller-supplied current-window actor/action counts against a historical baseline. Results include baseline counts, observed counts, thresholds, confidence and an explicit non-threat classification. Small baselines are not scored.
- **Attack-path simulation:** traverses a caller-supplied dependency/reachability graph from explicitly internet-exposed nodes to critical assets and returns evidence references and hop counts.

Both modules are analysis-only. They do not collect telemetry, fetch threat feeds, probe networks, exploit systems, call cloud APIs, or execute containment/recovery. The caller must enforce tenant isolation, authorization, time-window selection and graph provenance. A simulated path is not proof of reachability or exploitability. Behavioral deviation is not proof of compromise.

Tests use synthetic fixtures only. Production telemetry integration, scheduled continuous monitoring, threat-intelligence feed ingestion, AI red-team orchestration, approval-gated response and recovery validation remain separate workstreams.
