"""Each changed history passed `govmem verify` before 28 December 2026."""
import json
import threading
import pytest
from govmem.store import MemoryStore, sha

@pytest.fixture
def store(tmp_path):
    s = MemoryStore(tmp_path / 'm.json')
    for i in range(4): s.put(f'k{i}', i, 'a')
    s.put('k1', 'new', 'b')
    return s

def verify(s, **k): return MemoryStore(s.path).verify_log(**k)
def rewrite(s, change): s.log_path.write_text('\n'.join(change(s.log_path.read_text().splitlines())) + '\n')

def test_untouched_history_passes(store):
    assert verify(store) == {'ok': True, 'count': 5, 'unchained': 0, 'head': store.head(), 'issues': []}

@pytest.mark.parametrize('change', [lambda L: L[:-1], lambda L: L[1:], lambda L: L[:1] + L[2:], lambda L: L[::-1], lambda L: L + L[-1:], lambda L: L + ['no json'], lambda L: L + ['5']],
                         ids=['end cut', 'start cut', 'line removed', 'reordered', 'line repeated', 'not json', 'not an event'])
def test_a_changed_log_is_found(store, change):
    rewrite(store, change); assert not verify(store)['ok']

def test_a_missing_log_is_found(store):
    store.log_path.unlink(); assert not verify(store)['ok']

@pytest.mark.parametrize('rehash', [False, True])
def test_a_changed_stored_value_is_found(store, rehash):
    state = json.loads(store.path.read_text()); e = state['entries']['k2']; e['value'] = 999
    if rehash: e['hash'] = sha({k: v for k, v in e.items() if k != 'hash'})
    store.path.write_text(json.dumps(state)); assert not verify(store)['ok']

def test_a_removed_stored_value_is_found(store):
    state = json.loads(store.path.read_text()); del state['entries']['k2']
    store.path.write_text(json.dumps(state)); assert not verify(store)['ok']

def test_a_completely_rewritten_history_needs_the_head_kept_elsewhere(store, tmp_path):
    head = store.head(); store.path.unlink(); store.log_path.unlink()
    s = MemoryStore(store.path); s.put('k0', 'forged', 'a')
    assert verify(s)['ok']                              # the known limit: nothing is signed
    assert not verify(s, expected_head=head)['ok']

def test_refused_writes_are_in_the_chain(store):
    with pytest.raises(ValueError): store.put('k0', 1, 'a', expected_version=9)
    assert verify(store)['ok']; rewrite(store, lambda L: L[:-2] + L[-1:]); assert not verify(store)['ok']

def test_an_older_log_still_passes_and_is_reported(tmp_path):
    s = MemoryStore(tmp_path / 'm.json'); s.put('a', 1, 'x'); L = []
    for line in s.log_path.read_text().splitlines():     # the format before the chain
        e = {k: v for k, v in json.loads(line).items() if k not in ('event_hash', 'prev_event_hash')}; L.append(json.dumps({**e, 'event_hash': sha(e)}))
    s.log_path.write_text('\n'.join(L) + '\n'); s = MemoryStore(s.path); s.put('b', 2, 'x')
    r = verify(s); assert r['ok'] and (r['count'], r['unchained']) == (2, 1)

def test_threads_keep_one_chain(tmp_path):
    s = MemoryStore(tmp_path / 'm.json')
    T = [threading.Thread(target=lambda n=n: [s.put(f'{n}/{i}', i, 'a') for i in range(20)]) for n in range(5)]
    [t.start() for t in T]; [t.join() for t in T]
    r = verify(s); assert r['ok'] and r['count'] == 100

def test_two_open_stores_keep_both_writes(tmp_path):
    a, b = MemoryStore(tmp_path / 'm.json'), MemoryStore(tmp_path / 'm.json')
    a.put('x', 1, 'a'); b.put('y', 2, 'b')
    assert len(MemoryStore(a.path).list()) == 2 and verify(a)['ok']
