from __future__ import annotations
import json, os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlparse, parse_qs
from .store import MemoryStore

def serve(store_path: str, host='127.0.0.1', port=8787, token: str | None=None):
    store=MemoryStore(store_path)
    token = token or os.environ.get('CAIN_GOVMEM_TOKEN')
    class H(BaseHTTPRequestHandler):
        def _auth(self):
            if not token: return True
            return self.headers.get('Authorization') == f'Bearer {token}'
        def _json(self, code, obj):
            b=json.dumps(obj,ensure_ascii=False).encode(); self.send_response(code); self.send_header('Content-Type','application/json'); self.send_header('Content-Length',str(len(b))); self.end_headers(); self.wfile.write(b)
        def _body(self):
            n=int(self.headers.get('Content-Length','0')); raw=self.rfile.read(n) or b'{}'; return json.loads(raw)
        def do_GET(self):
            if not self._auth(): return self._json(401,{'error':'unauthorized'})
            u=urlparse(self.path)
            if u.path=='/health': return self._json(200,{'ok':True})
            if u.path=='/entries': return self._json(200,{'ok':True,'items':store.list()})
            if u.path=='/entry':
                k=parse_qs(u.query).get('key',[''])[0]; return self._json(200,{'ok':True,'item':store.get(k)})
            if u.path=='/verify': return self._json(200,store.verify_log())
            return self._json(404,{'error':'not found'})
        def do_POST(self):
            if not self._auth(): return self._json(401,{'error':'unauthorized'})
            try: body=self._body()
            except Exception: return self._json(400,{'error':'invalid json'})
            if self.path=='/put':
                try:
                    e,_=store.put(body['key'], body.get('value'), body.get('actor','api'), metadata=body.get('metadata'), expected_version=body.get('expected_version'))
                    return self._json(200,{'ok':True,'entry':e})
                except PermissionError as e:
                    return self._json(403,{'ok':False,'error':str(e)})
                except Exception as e:
                    return self._json(400,{'ok':False,'error':str(e)})
            return self._json(404,{'error':'not found'})
        def log_message(self, fmt, *args): pass
    HTTPServer((host,port),H).serve_forever()
