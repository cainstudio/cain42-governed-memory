from govmem.store import MemoryStore
from govmem.p01_rules import evaluate_memory_mesh

def test_many_writes_and_verify(tmp_path):
    s=MemoryStore(tmp_path/'m.json')
    for i in range(500):
        s.put(f'ns/k{i}', {'i':i}, 'agent:1')
    assert len(s.list())==500
    v=s.verify_log()
    assert v['ok'] and v['count']==500

def test_bad_input_eval():
    r=evaluate_memory_mesh(None)
    assert r['verdict']=='ERROR'
