"""Findings of the Scan 16 audit: the look-alike names that got past the Scan 15 repair."""
import pytest
from govmem.store import MemoryStore

DISGUISED = ["eve\ufe0f", "eve\ufe00", "eve\u034f", "eve\u3164", "eve\u2800", "ev\u0435", "\u0435ve", "EVE\u200b", " eve\u00a0"]

@pytest.mark.parametrize("actor", DISGUISED)
def test_denied_actor_in_disguise(tmp_path, actor):
    s = MemoryStore(tmp_path / "m.json", policy={"default": "allow", "denied_actors": ["eve"]})
    with pytest.raises(PermissionError): s.put("k", 1, actor)

@pytest.mark.parametrize("actor", ["adm\u0131n", "\u0251dmin", "admi\u0274", "\u0430dmin"])
def test_look_alike_letters(tmp_path, actor):
    s = MemoryStore(tmp_path / "m.json", policy={"default": "allow", "denied_actors": ["admin"]})
    with pytest.raises(PermissionError): s.put("k", 1, actor)

@pytest.mark.parametrize("key", ["tenant1/sec\u0280et", "tenant1/\u2800x", "tenant1/a\ufe0f"])
def test_disguised_keys(tmp_path, key):
    s = MemoryStore(tmp_path / "m.json", policy={"namespaces": ["tenant1"]})
    with pytest.raises(PermissionError): s.put(key, 1, "alice")

def test_plain_names_and_keys_still_work(tmp_path):
    s = MemoryStore(tmp_path / "m.json", policy={"namespaces": ["tenant1"], "denied_actors": ["eve"]})
    for key in ("tenant1/a.b", "tenant1:c..d", "tenant1/notes-2026"):
        s.put(key, 1, "Anna")
    assert len(s.list()) == 3
