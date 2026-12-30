"""Findings of the Scan 17 audit: accented look-alikes got in, and keys that another program can read as another path were accepted."""
import unicodedata
import pytest
from govmem.store import MemoryStore
PAIRS = [("eve", "\u00e9ve"), ("eve", "\u0113ve"), ("eve", "\u1eb9ve"), ("admin", "adm\u00edn"), ("bob", "b\u00f8b"), ("lukas", "\u0142ukas"), ("eve", "\u0435v\u0435"),
         ("aesop", "\u00e6sop"), ("ana smith", "ana  smith"), ("ana-smith", "ana\u2010smith"), ("o'neil", "o\u2019neil")]

@pytest.mark.parametrize("form", ["NFC", "NFD"])
@pytest.mark.parametrize("denied,actor", PAIRS + [(b, a) for a, b in PAIRS])
def test_denied_name_in_another_spelling(tmp_path, denied, actor, form):
    s = MemoryStore(tmp_path / "m.json", policy={"default": "allow", "denied_actors": [denied]})
    with pytest.raises(PermissionError): s.put("k", 1, unicodedata.normalize(form, actor))

@pytest.mark.parametrize("actor", ["ren\u00e9e", "\u0418\u0432\u0430\u043d", "\u0393\u03b9\u03ce\u03c1\u03b3\u03bf\u03c2", "\u0928\u0947\u0939\u093e"])
def test_other_names_may_write(tmp_path, actor):
    MemoryStore(tmp_path / "m.json", policy={"default": "allow", "denied_actors": ["eve", "\u0928\u0939\u093e"]}).put("caf\u00e9/plan", 1, actor)

@pytest.mark.parametrize("key", ["tenant1//x", "tenant1/", "tenant1/%2e%2e/tenant2/secret", "tenant1/ ../x", "tenant1:../tenant2"])
def test_keys_with_a_second_reading(tmp_path, key):
    with pytest.raises(PermissionError): MemoryStore(tmp_path / "m.json", policy={"namespaces": ["tenant1"]}).put(key, 1, "alice")

@pytest.mark.parametrize("actor", ["b\u1d0fb", "b0b", "b.ob"])
def test_known_limit_names_that_still_get_in(tmp_path, actor):
    """Stated in the README, not hidden."""
    MemoryStore(tmp_path / "m.json", policy={"default": "allow", "denied_actors": ["bob"]}).put("k", 1, actor)
