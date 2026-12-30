import json, threading, time, urllib.request, urllib.error
from govmem.api import serve

import socket
with socket.socket() as _s: _s.bind(('127.0.0.1',0)); PORT=_s.getsockname()[1]      # a free port: a fixed one fails when two runs overlap

def _post(url, body, token=None):
    headers={'Content-Type':'application/json'}
    if token: headers['Authorization']=f'Bearer {token}'
    req=urllib.request.Request(url, data=json.dumps(body).encode(), headers=headers)
    return json.loads(urllib.request.urlopen(req).read())

def test_api_auth_and_conflict(tmp_path):
    store=tmp_path/'m.json'
    t=threading.Thread(target=serve,args=(str(store),'127.0.0.1',PORT,'secret'),daemon=True)
    t.start(); time.sleep(0.2)
    # unauthorized
    try:
        urllib.request.urlopen(f'http://127.0.0.1:{PORT}/health')
        assert False, 'should fail'
    except urllib.error.HTTPError as e:
        assert e.code==401
    # put
    r=_post(f'http://127.0.0.1:{PORT}/put', {'key':'ns/a','value':1,'actor':'agent:1'}, token='secret')
    assert r['ok'] and r['entry']['version']==1
    # conflict
    try:
        _post(f'http://127.0.0.1:{PORT}/put', {'key':'ns/a','value':2,'actor':'agent:1','expected_version':99}, token='secret')
        assert False
    except urllib.error.HTTPError as e:
        assert e.code==400
