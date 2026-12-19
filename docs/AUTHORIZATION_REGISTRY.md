# Customer Authorization Registry

## Purpose

The registry is a prerequisite for live cloud scans. A free-form reference in an
API request is not authorization. A scan must match a tenant-owned registry row,
provider, exact requested scope, approved status, approver identity, and validity
window. Revoked, expired, missing, mismatched, or scope-expanding requests fail
closed.

## Data model and isolation

Migration `002_authorization_registry.sql` adds `authorization_records`.
The table has tenant-scoped uniqueness and PostgreSQL Row-Level Security. The
runtime database role must not own the table, be a superuser, or have BYPASSRLS.
Migrations are applied in numeric filename order and recorded individually.

## Important trust boundary

This code validates a record that a trusted onboarding/administrative workflow
has already created. It does not independently authenticate the approval
 document, identify the customer's legal authority, or verify an external
change-management system. That workflow must be implemented and reviewed before
customer-facing live scan routes are enabled.

## Scope semantics

Requested identifiers must be a non-empty subset of the approved identifiers.
Wildcards, implicit expansion, blank identifiers, and timezone-naive validity
timestamps are rejected. Provider-specific scope canonicalization must happen
before registration and must be covered by provider contract tests.

## Verification boundary

Unit tests exercise fail-closed policy decisions and tenant-scoped registry
lookup. A passing unit test does not prove PostgreSQL RLS on a deployed database;
the live PostgreSQL integration workflow and later authorized customer-owned
test environments are required for that evidence.
