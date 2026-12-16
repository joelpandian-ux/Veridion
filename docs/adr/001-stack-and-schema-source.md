# ADR 001: MVP stack and schema source of truth

Status: accepted (2026-12-16)

## Context
The architecture blueprint names many components (Go/Rust workers, Kafka, Neo4j,
Qdrant, S3 Object Lock). Building all of them before the first end-to-end slice
would delay feedback by months.

## Decision
- Python 3.12 + FastAPI for edge and control-plane services.
- OPA (Rego) as a local sidecar for policy evaluation (FR-B02 requires Rego).
- PostgreSQL 16 with row-level security; pgvector for embeddings; Apache AGE
  before Neo4j for the lineage graph.
- NATS JetStream before Kafka (lighter on customer edge nodes).
- Next.js console (from the next increment).
- Pydantic models in `src/uecp/cdm` are the source of truth for the Canonical
  Data Model. `scripts/export_schemas.py` writes JSON Schema 2020-12 files to
  `schemas/cdm/`, and CI fails if they drift.

## Consequences
Each choice has a named upgrade path in the roadmap. Throughput-critical
connectors may move to Go later; the HTTP contracts stay the same.
