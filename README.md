# CAIN-42 Governed Memory (Open Core)

**Provenance-aware agent memory with write policies and an audit log.**

A small local memory store for agent systems where every write records *who* wrote it, *when*, a hash, and a version chain. Conflicts are detectable; writes can be policy-limited.

Open Core #7 in the CAIN-42 open-core series.

## Quickstart

```bash
pip install -e .
govmem put --store mem.json --key notes/plan --value "ship #7" --actor agent:planner
govmem get --store mem.json --key notes/plan
govmem verify --store mem.json
```

## Features
- Key/value memory with actor, timestamp, version, prev_hash, hash
- Append-only JSONL audit log (`mem.log.jsonl`)
- Policy hooks (allowed/denied actors, namespace prefixes)
- Conflict detection (writes to existing key increment version and link prev_hash)
- Offline log verification

## License
Apache-2.0 © 2026 FIRME AI CORPORATION.
