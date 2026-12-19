# CAIN-42 Governed Memory (Open Core)

Provenance-aware, append-logged memory store for agent systems (C42-2027-01 mapping).

## Features
- Key/value memory with actor, timestamp, version, prev_hash, hash
- Append-only JSONL audit log + verification (`govmem verify`)
- Policy controls (allowed/denied actors, namespace prefixes)
- Optimistic concurrency (`expected_version`)
- Local HTTP API (`/health`, `/entries`, `/entry`, `/put`, `/verify`) with optional bearer token
- C42-2027-01 demo-rule evaluator (`govmem evaluate-p01`)

## Quickstart
```bash
pip install -e .
govmem put --store mem.json --key notes/plan --value '"ship"' --actor agent:planner
govmem get --store mem.json --key notes/plan
govmem verify --store mem.json
govmem serve --store mem.json --host 127.0.0.1 --port 8787 --token secret
```

## Status
MVP hardened (local tests + stress). Not a production multi-tenant service.

License: Apache-2.0.
