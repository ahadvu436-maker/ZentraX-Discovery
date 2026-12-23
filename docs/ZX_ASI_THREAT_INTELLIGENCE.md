# ZX-ASI threat-intelligence matching

The `POST /api/v1/asi/threat-intel/analyze` endpoint provides tenant-authenticated, rate-limited, analysis-only IOC matching over caller-supplied indicators and event evidence. Supported indicator types are IPv4, IPv6, domain, HTTP(S) URL and SHA-256 file hash. Matches include the event ID, indicator provenance fields, evidence references and an explicit explanation.

This is an IOC matching primitive, not a threat-feed subscription or automatic threat-intelligence service. The caller must ensure the feed is authentic, licensed for use, current, tenant-authorized and integrity-checked before submission. This endpoint does not fetch remote feeds, resolve DNS, visit URLs, scan networks, block indicators, or perform containment. An exact match is a triage signal, not proof of compromise or attribution. Unknown/untrusted indicators must not be treated as verified intelligence.

Limits: 5,000 indicators and 5,000 events per request. Invalid indicator syntax is rejected. Event observables are matched only against the explicit normalized fields; absent or transformed data may be missed.
