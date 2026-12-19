from govmem.store import MemoryStore

def test_put_get_verify(tmp_path):
    s=MemoryStore(tmp_path/'m.json')
    e1,_=s.put('notes/a','hello','agent:1')
    e2,_=s.put('notes/a','world','agent:2')
    assert e2['version']==2
    assert e2['prev_hash']==e1['hash']
    assert s.get('notes/a')['value']=='world'
    v=s.verify_log()
    assert v['ok'] and v['count']==2
