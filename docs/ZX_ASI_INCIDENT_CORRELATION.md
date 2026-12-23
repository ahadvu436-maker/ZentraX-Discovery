# ZX-ASI Incident Correlation

## Status

This change adds a deterministic, offline correlation engine for caller-supplied security signals. It groups signals only when they share an explicit scope and fall within a configured time window. Each result includes a timeline, evidence references, contributing signal IDs, severity, explanation, and limitations.

## Safety and interpretation

- A correlated group is a review hypothesis, not a confirmed incident.
- Shared scope and time proximity do not prove causality, a common actor, compromise, or attribution.
- The engine does not retrieve telemetry, verify source authenticity, establish tenant ownership, or access cloud/network services.
- Callers must enforce tenant isolation, authorization, event integrity, and evidence ownership before invoking it.
- No containment, remediation, failover, restore, or other state-changing action is available.

## Bounds

- Up to 5,000 signals per call.
- Each signal requires a unique ID, explicit scope, timezone-aware timestamp, severity, category, and evidence references.
- Correlation window is bounded from 1 second to 7 days.
- Signals in separate scopes are never grouped.

## Verification

Run `pytest -q tests/test_asi_incident_correlation.py`. Tests use synthetic data and make no external calls.
