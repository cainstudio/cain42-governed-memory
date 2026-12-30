"""Findings of the Scan 18 audit: invisible control characters (U+001C..U+001F, U+0085) let a denied name in under another spelling."""
import pytest
from govmem.store import MemoryStore

CONTROLS = ["\u001c", "\u001d", "\u001e", "\u001f", "\u0085"]

@pytest.mark.parametrize("ctl", CONTROLS)
def test_denied_name_with_an_invisible_control_is_refused(tmp_path, ctl):
    s = MemoryStore(tmp_path / "m.json", policy={"default": "allow", "denied_actors": ["eve"]})
    with pytest.raises(PermissionError): s.put("k", 1, f"e{ctl}ve")

@pytest.mark.parametrize("ctl", CONTROLS)
def test_denied_name_with_a_control_anywhere_is_refused(tmp_path, ctl):
    s = MemoryStore(tmp_path / "m.json", policy={"default": "allow", "denied_actors": ["eve"]})
    with pytest.raises(PermissionError): s.put("k", 1, f"{ctl}eve{ctl}")

@pytest.mark.parametrize("ctl", ["\u0001", "\u0008", "\u001b", "\u0000", "\u007f"])
def test_other_controls_were_already_refused(tmp_path, ctl):
    s = MemoryStore(tmp_path / "m.json", policy={"default": "allow", "denied_actors": ["eve"]})
    with pytest.raises(PermissionError): s.put("k", 1, f"e{ctl}ve")

def test_plain_name_still_refused(tmp_path):
    s = MemoryStore(tmp_path / "m.json", policy={"default": "allow", "denied_actors": ["eve"]})
    with pytest.raises(PermissionError): s.put("k", 1, "eve")

def test_a_visible_space_is_still_a_different_name(tmp_path):
    """A real, visible space inside a name makes a distinct name: 'eve' and 'e ve' are two names."""
    MemoryStore(tmp_path / "m.json", policy={"default": "allow", "denied_actors": ["eve"]}).put("k", 1, "e ve")
