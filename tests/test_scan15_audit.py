"""Findings of the Scan 15 audit."""
import pytest
from govmem.store import MemoryStore

@pytest.mark.parametrize("actor",["mal\u200blory","\uff4d\uff41\uff4c\uff4c\uff4f\uff52\uff59","m\u0430llory"])
def test_denied_actor_in_disguise(tmp_path,actor):
    s=MemoryStore(tmp_path/"m.json",policy={"default":"allow","denied_actors":["mallory"]})
    with pytest.raises(PermissionError): s.put("k",1,actor)

@pytest.mark.parametrize("key",["tenant1/../tenant2/secret","tenant1/./x","tenant1\\..\\x","tenant1/s\u0435cret","tenant1/\uff53","tenant1/a\u200b"])
def test_disguised_key(tmp_path,key):
    s=MemoryStore(tmp_path/"m.json",policy={"namespaces":["tenant1"]})
    with pytest.raises(PermissionError): s.put(key,1,"alice")

def test_empty_namespace_covers_nothing(tmp_path):
    with pytest.raises(PermissionError): MemoryStore(tmp_path/"m.json",policy={"namespaces":[""]}).put("any",1,"alice")

def test_ordinary_names_still_work(tmp_path):
    s=MemoryStore(tmp_path/"m.json",policy={"namespaces":["tenant1"],"denied_actors":["mallory"]})
    for key in ("tenant1/a.b","tenant1:c..d","tenant1/\u043a\u043b\u044e\u0447"): s.put(key,1,"\u0410\u043d\u043d\u0430")
