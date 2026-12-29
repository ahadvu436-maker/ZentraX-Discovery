# Exposure Intelligence core

This package ports the passive-evidence analysis core from the legacy integration branch into the current repository layout.

## Internet exposure analysis

`analyze_internet_exposure(records)` accepts supplied records with a timezone-aware observation timestamp, evidence source, and domain or IP. It normalizes the evidence and reports globally routable IP observations as informational exposure observations, not vulnerability verdicts.

It performs no DNS lookup, port scan, active network probing, exploitation, or third-party enumeration.

## Historical exposure timelines

`build_exposure_timeline(observations)` groups observations by asset and calculates the span between exposed observations. It does not infer asset creation time, interpolate missing history, or claim continuous exposure between snapshots.

## Integration boundary

These functions are pure analysis helpers with unit tests. They are not yet connected to a customer-facing API, persistent PostgreSQL exposure ledger, scheduled collector, or frontend view. Do not treat this package alone as an operational exposure-history feature. API integration must use the current cloud authorization grant and tenant-scoped persistence architecture; the legacy route from the old branch uses a retired authentication/persistence stack and is intentionally not copied.
