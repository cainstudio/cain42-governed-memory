"""Attacks found while preparing Scan 15."""
import pytest
from govmem.store import MemoryStore

def allowed(tmp_path, key, actor="x", **policy):
    try: MemoryStore(tmp_path / "m.json", policy=policy).put(key, 1, actor); return True
    except PermissionError: return False

@pytest.mark.parametrize("ns,key,want", [("tenant1", "tenant1/a", True), ("tenant1", "tenant1:a", True), ("tenant1/", "tenant1/a", True), ("tenant1", "tenant1", True),
                                         ("tenant1", "tenant10/a", False), ("tenant1", "tenant1-b/a", False), ("tenant1/", "tenant10/a", False)])
def test_a_namespace_ends_at_a_separator(tmp_path, ns, key, want):
    assert allowed(tmp_path, key, namespaces=[ns]) is want

def test_default_deny_denies(tmp_path):
    assert not allowed(tmp_path, "a", default="deny")
    assert allowed(tmp_path, "a", default="deny", allowed_actors=["x"])

def test_a_denied_actor_stays_denied_in_other_spelling(tmp_path):
    assert not allowed(tmp_path, "a", actor="Eve ", denied_actors=["eve"])
