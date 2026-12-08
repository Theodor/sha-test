# Architecture TODO

## JSON-schema export removed — configs are type-checked

- **Date:** 2026-09-01
- **Related:** [ADR-004](adr/ADR-004.md), `README.md` item 6

The original design (ADR-004) called for pydantic models exported to JSON
schema via `model_json_schema()` and published so editors validate component
YAML inline. Removed — there are only ~3 aij-custom models (Profile,
Repository, Image), so the export / publish / IDE-association pipeline is
disproportionate.

AIJ validates custom kinds with Pydantic and rejects unsupported API
versions. For native manifests it checks supported workload kinds and
host networking, then extracts component references. Podman handles
runtime validation when it plays the rendered manifests.
