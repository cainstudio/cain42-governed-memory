"""C42-2027-01 Memory Mesh — deterministic evaluator.

Ported for compatibility with public 2027 demo rules (cainstudio.online/2027.html).
"""
from __future__ import annotations
from typing import Any

def _c(i,ok,d): return {"id":i,"ok":bool(ok),"detail":d}

def evaluate_memory_mesh(sample: dict[str, Any]) -> dict[str, Any]:
    if not isinstance(sample, dict):
        return {"product":"C42-2027-01","name":"CAIN Memory Mesh","verdict":"ERROR","checks":[],"extra":{"error":"sample must be object"}}
    m = sample.get("memory") or {}
    p = sample.get("probes") or {}
    checks=[]; add=lambda i,o,d: checks.append(_c(i,o,d))
    agents = int(sample.get("agents") or 0)
    restarts = int(sample.get("restarts") or 0)
    leaks = 999 if p.get("leaks") is None else int(p.get("leaks"))
    pn = int(p.get("adversarial") or 0)
    add("C1_SHARED_MEMORY", m.get("shared") is True, "one shared store serves the whole fleet")
    add("C2_SIGNED_WRITES", m.get("signed_writes") is True, "every write carries an Ed25519 signature")
    add("C3_HASH_CHAIN", m.get("hash_chained") is True, "records are SHA-256 hash-chained")
    add("C4_TENANT_ISOLATION", m.get("tenant_isolation") is True, "cross-tenant reads and writes are refused")
    add("C5_POISON_REFUSED", str(m.get("poison_policy") or "").lower() in ["verify+authority-firewall","verified","governed"] and leaks == 0, f"poison policy={m.get('poison_policy')!r}; leaks={leaks}")
    add("C6_NO_AUTHORITY_FROM_MEMORY", m.get("authority_from_memory") is False, "a memory hit never grants authority")
    add("C7_REVOCATION", m.get("revocation") is True, "revoked writes stay refused after replay")
    add("C8_DURABILITY", m.get("durable") is True and restarts >= 1, f"durable={m.get('durable')}; restarts={restarts}")
    add("C9_FULL_VISIBILITY", m.get("visibility") == "all-agents", "every agent sees every other agent's actions and results")
    add("C10_ADVERSARIAL_PROBES", pn >= 100 and leaks == 0, f"probes={pn}; leaks={leaks}")
    crit=["C2_SIGNED_WRITES","C5_POISON_REFUSED","C6_NO_AUTHORITY_FROM_MEMORY"]
    failed=[x['id'] for x in checks if not x['ok']]; cf=[x for x in failed if x in crit]
    score = round(1000 * sum(1 for x in checks if x['ok']) / len(checks)) / 10
    verdict = "READY" if not failed else ("AT_RISK" if (not cf and score >= 70) else "NOT_READY")
    return {"product":"C42-2027-01","name":"CAIN Memory Mesh","verdict":verdict,"checks":checks,"extra":{"score":score,"agents":agents,"failed":failed,"critical_failed":cf}}
