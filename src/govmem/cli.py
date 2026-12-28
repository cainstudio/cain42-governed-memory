from __future__ import annotations
import argparse, json
from .store import MemoryStore

def main(argv=None):
    p=argparse.ArgumentParser(prog='govmem', description='CAIN-42 Governed Memory: provenance-aware agent memory store.')
    sub=p.add_subparsers(dest='cmd', required=True)
    pp=sub.add_parser('put'); pp.add_argument('--store',required=True); pp.add_argument('--key',required=True); pp.add_argument('--value',required=True); pp.add_argument('--actor',required=True); pp.add_argument('--json',action='store_true')
    gg=sub.add_parser('get'); gg.add_argument('--store',required=True); gg.add_argument('--key',required=True)
    ll=sub.add_parser('list'); ll.add_argument('--store',required=True)
    v=sub.add_parser('verify'); v.add_argument('--store',required=True); v.add_argument('--head',help='hash of the last log line, kept elsewhere')
    e=sub.add_parser('evaluate-p01'); e.add_argument('sample')
    sv=sub.add_parser('serve'); sv.add_argument('--store',required=True); sv.add_argument('--host',default='127.0.0.1'); sv.add_argument('--port',type=int,default=8787); sv.add_argument('--token')
    a=p.parse_args(argv)
    if a.cmd=='put':
        val=a.value
        try: val=json.loads(a.value)
        except: pass
        s=MemoryStore(a.store)
        entry,ev=s.put(a.key,val,a.actor)
        print(json.dumps({"ok":True,"entry":entry}, ensure_ascii=False, indent=2)); return 0
    if a.cmd=='get':
        s=MemoryStore(a.store); print(json.dumps(s.get(a.key), ensure_ascii=False, indent=2)); return 0
    if a.cmd=='list':
        s=MemoryStore(a.store); print(json.dumps(s.list(), ensure_ascii=False, indent=2)); return 0
    if a.cmd=='verify':
        s=MemoryStore(a.store); r=s.verify_log(expected_head=a.head); print(json.dumps(r,indent=2)); return 0 if r['ok'] else 2
    if a.cmd=='evaluate-p01':
        from .p01_rules import evaluate_memory_mesh
        r=evaluate_memory_mesh(json.loads(open(a.sample).read())); print(json.dumps(r,indent=2)); return 0 if r['verdict']=='READY' else 2
    if a.cmd=='serve':
        from .api import serve
        print(json.dumps({'ok':True,'host':a.host,'port':a.port,'store':a.store}))
        serve(a.store, host=a.host, port=a.port, token=a.token); return 0
if __name__=='__main__': raise SystemExit(main())
