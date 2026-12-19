# Discovery, Backup/DR and Risk Engines

## Dependency mapping

`dependency_engine.build_dependency_map(assets)` builds nodes and directed edges only from explicit resource identifiers in collected metadata (`depends_on`, `dependency_ids`, attachment/network references and backup references). Unresolved references are reported separately. Blast radius is the number of transitively dependent assets in the discovered graph. This is not an application call graph; missing metadata does not prove no dependency exists.

## Backup and DR analysis

`backup_discovery.analyze_backup_assets(assets)` performs deterministic checks over discovered backup metadata. It flags only explicit unhealthy status or encryption-off evidence and missing schedule metadata. It never performs a restore and never claims that configured backups are recoverable. Restore tests and RPO/RTO require separate evidence and customer-defined targets.

## Risk analysis

`risk_analysis.analyze_risks(assets, dependency_map, backup_analysis)` evaluates explicit public-access, encryption, health-status, dependency blast-radius and backup findings. Every finding includes an evidence object. This is an initial deterministic rule set, not a certification or guarantee of security.

## Current boundary

These engines are pure Python modules and are unit-testable. API persistence, customer-specific policies, live provider validation, independent security review and production operations remain separate integration tasks.
