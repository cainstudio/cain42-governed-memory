from __future__ import annotations
import json, hashlib
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

MAX_KEY_LEN=256
MAX_VALUE_BYTES=256_000

def now(): return datetime.now(timezone.utc).isoformat()
def sha(obj): return hashlib.sha256(json.dumps(obj,sort_keys=True,separators=(',',':'),ensure_ascii=False).encode()).hexdigest()

class MemoryStore:
    def __init__(self, path: str|Path, log_path: str|Path|None=None, policy: dict|None=None):
        self.path = Path(path)
        self.log_path = Path(log_path) if log_path else self.path.with_suffix('.log.jsonl')
        self.policy = policy or {"default":"allow","allowed_actors":[],"denied_actors":[],"namespaces":[]}
        self.state = {"type":"cain42.govmem.v1","entries":{}}
        if self.path.exists():
            self.state = json.loads(self.path.read_text())

    def save(self):
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self.path.write_text(json.dumps(self.state, ensure_ascii=False, indent=2)+"\n")

    def _log(self, event: dict):
        self.log_path.parent.mkdir(parents=True, exist_ok=True)
        event["event_hash"] = sha(event)
        with self.log_path.open("a", encoding="utf-8") as f: f.write(json.dumps(event, ensure_ascii=False)+"\n")
        return event

    def _check_policy(self, actor:str, key:str):
        if not isinstance(actor,str) or not actor: return False,'actor required'
        if not isinstance(key,str) or not key or len(key)>MAX_KEY_LEN: return False,'invalid key'
        p=self.policy
        if actor in p.get('denied_actors',[]): return False, 'actor denied'
        allowed=p.get('allowed_actors',[])
        if allowed and actor not in allowed: return False, 'actor not in allowed_actors'
        namespaces=p.get('namespaces',[])
        if namespaces and not any(key.startswith(ns) for ns in namespaces): return False, 'key namespace not allowed'
        return True, 'ok'

    def put(self, key:str, value:Any, actor:str, metadata:dict|None=None, expected_version:int|None=None):
        ok, reason = self._check_policy(actor,key)
        if not ok:
            self._log({"ts":now(),"op":"deny","key":key,"actor":actor,"reason":reason})
            raise PermissionError(reason)
        payload=json.dumps(value,ensure_ascii=False,separators=(',',':')).encode()
        if len(payload)>MAX_VALUE_BYTES:
            raise ValueError('value too large')
        prev = self.state['entries'].get(key)
        if expected_version is not None and (prev or {}).get('version') != expected_version:
            self._log({"ts":now(),"op":"conflict","key":key,"actor":actor,"expected_version":expected_version,"actual_version":(prev or {}).get('version')})
            raise ValueError('version conflict')
        conflict = prev is not None
        entry = {"key":key,"value":value,"actor":actor,"ts":now(),"version": (prev.get('version',0)+1) if prev else 1, "prev_hash": prev.get('hash') if prev else None, "metadata": metadata or {}}
        entry['hash']=sha(entry)
        self.state['entries'][key]=entry
        self.save()
        ev = self._log({"ts":entry['ts'],"op":"put","key":key,"actor":actor,"version":entry['version'],"conflict":conflict,"hash":entry['hash'],"prev_hash":entry['prev_hash']})
        return entry, ev

    def get(self, key:str):
        return self.state['entries'].get(key)

    def list(self):
        return list(self.state['entries'].values())

    def verify_log(self):
        if not self.log_path.exists(): return {"ok":True,"count":0,"issues":[]}
        issues=[]; count=0
        for line in self.log_path.read_text().splitlines():
            if not line.strip(): continue
            count+=1
            obj=json.loads(line); claimed=obj.pop('event_hash',None)
            if claimed != sha(obj): issues.append({"line":count,"message":"event hash mismatch"})
        return {"ok":len(issues)==0,"count":count,"issues":issues}
