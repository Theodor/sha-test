# Architecture TODO

## JSON-schema export removed — configs are type-checked

- **Date:** 2026-09-01
- **Related:** [ADR-004](adr/ADR-004.md), `README.md` item 6

The original design (ADR-004) called for pydantic models exported to JSON
schema via `model_json_schema()` and published so editors validate component
YAML inline. Removed — there are only ~3 aij-custom models (Profile,
Repository, Image), so the export / publish / IDE-association pipeline is
disproportionate.

Instead: **all configs are type-checked.** `aij check` validates aij-custom
kinds against the pydantic models directly (no JSON-schema export). Native
Kubernetes manifests are validated by k8s tooling, not by aij. The pydantic
discriminated union (drives parsing) and the `apiVersion` guard (schema-drift
migration path) remain.
