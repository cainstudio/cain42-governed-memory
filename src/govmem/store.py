from __future__ import annotations
import json, hashlib, os, re, threading, unicodedata
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path
from typing import Any
try: import fcntl
except ImportError: fcntl = None      # Windows: one process at a time

MAX_KEY_LEN=256
MAX_VALUE_BYTES=256_000

def now(): return datetime.now(timezone.utc).isoformat()
def sha(obj): return hashlib.sha256(json.dumps(obj,sort_keys=True,separators=(',',':'),ensure_ascii=False).encode()).hexdigest()

# Characters that show nothing but are not spaces. Marks (Mn, Me) and format characters (Cf, Cc) are dropped as well.
BLANK = {'\u115f', '\u1160', '\u17b4', '\u17b5', '\u180e', '\u2060', '\u2800', '\u3164', '\ufeff'}
# Letters that look like an ASCII letter but are not named after one. Letters named "... LETTER X" are found automatically.
LOOKS_LIKE = {'\u0251': 'a', '\u0131': 'i', '\u0237': 'j', '\u0261': 'g', '\u0269': 'i', '\u026a': 'i', '\u0280': 'r',
              '\u029f': 'l', '\u0274': 'n', '\u028f': 'y', '\u0299': 'b', '\u0262': 'g', '\u029c': 'h', '\u029e': 'k',
              '\u0279': 'r', '\u0250': 'a', '\u0254': 'c', '\u025b': 'e', '\u028b': 'v', '\u028c': 'v', '\u025c': 'e',
              '\u0283': 's', '\u0282': 's', '\u01ad': 't', '\u0185': 'b', '\u03bf': 'o', '\u03c1': 'p', '\u03c5': 'u',
              '\u0585': 'o', '\u0581': 'g', '\u0578': 'n', '\u057d': 'u', '\u0584': 'f', '\u13a0': 'd', '\u13de': 'l'}
# Cyrillic and Greek letters that look like an ASCII letter, small or capital, although their name does not say so (Cyrillic e is called IE),
# joined letters, and signs that look like - or '. Used for names, not for keys.
TWINS = {'\u0435': 'e', '\u0441': 'c', '\u0440': 'p', '\u0445': 'x', '\u0443': 'y', '\u0455': 's', '\u0458': 'j', '\u0501': 'd', '\u04bb': 'h', '\u04cf': 'l',
         '\u051b': 'q', '\u051d': 'w', '\u0432': 'b', '\u043a': 'k', '\u043c': 'm', '\u043d': 'h', '\u0442': 't',
         '\u03b1': 'a', '\u03b2': 'b', '\u03b5': 'e', '\u03b6': 'z', '\u03b7': 'h', '\u03b9': 'i', '\u03ba': 'k', '\u03bc': 'm', '\u03bd': 'n', '\u03c4': 't', '\u03c7': 'x',
         '\u0275': 'o', '\u00e6': 'ae', '\u0153': 'oe', '\u2212': '-', '\u02d7': '-', '\u2018': "'", '\u2019': "'", '\u201b': "'", '\u02bc': "'", '\u02b9': "'", '\u2032': "'", '`': "'"}

def _letter(c, accents=True):
    """The ASCII letter this character imitates, or the character itself. accents: also a letter with a stroke or hook, such as o with stroke."""
    if accents and c in TWINS: return TWINS[c]
    if accents and unicodedata.category(c) == 'Pd': return '-'
    if c in LOOKS_LIKE: return LOOKS_LIKE[c]
    m = re.search(r'\bLETTER ([A-Z])( WITH .+)?$', unicodedata.name(c, ''))
    return m.group(1).lower() if m and (accents or not m.group(2)) else c

def _keeps(mark, base) -> bool:
    """Vowel signs of Hindi, Thai and similar scripts are letters of the name, not decoration. They stay when they stand on a letter of their own script."""
    script = unicodedata.name(mark, '').split(' ')[0]
    return script not in ('', 'COMBINING', 'VARIATION', 'ARABIC', 'HEBREW') and unicodedata.name(base, '').startswith(script + ' ')

# Cc controls that str.split() treats as whitespace but must be removed, not
# turned into spaces (S18-01: U+001C..U+001F and U+0085).
_CC_SPLIT_WS = frozenset('\x1c\x1d\x1e\x1f\x85')

def _skeleton(value, accents=True) -> str:
    """One spelling for names that look alike: compatibility forms resolved, accents, other marks and invisible characters removed,
    look-alike letters written as the ASCII letter they imitate, case removed.
    It catches the imitations in LOOKS_LIKE and every letter named after an ASCII letter, for example Cyrillic a and e.
    Letters outside the tables, digits (b0b) and letter pairs (rn for m) stay different. Names are not proof of identity."""
    if not isinstance(value, str): return ''
    if accents:
        value = ''.join(c for c in value if c not in _CC_SPLIT_WS)
    text = unicodedata.normalize('NFKD' if accents else 'NFKC', ' '.join(value.split()) if accents else value)      # NFKC would join letter and accent again, and the accent would stay
    kept, base = [], ' '
    for c in text.casefold():
        kind = unicodedata.category(c)
        if kind in ('Cf', 'Cc', 'Cs', 'Co', 'Cn') or c in BLANK: continue
        if kind in ('Mn', 'Me'):
            if not (accents and _keeps(c, base)): continue
        else: base = c
        kept.append(c)
    return ''.join(_letter(c, accents) for c in kept).strip().casefold()

def _plain(text) -> str:
    """The text as it is seen: compatibility forms joined, invisible characters and outer spaces removed."""
    return ''.join(c for c in unicodedata.normalize('NFKC', str(text)) if unicodedata.category(c) not in ('Cf', 'Cc') and c not in BLANK).strip()

def _mixed(text) -> bool:
    """Latin, Greek or Cyrillic letters mixed inside one word: the usual look-alike trick. A word wholly in another alphabet is not caught."""
    for word in re.split(r'[\W\d_]+', text):
        if len({s for c in word for s in ('LATIN','GREEK','CYRILLIC') if unicodedata.name(c,'').startswith(s)}) > 1: return True
    return False

def _inside(key, ns):
    """A namespace ends at a separator: 'tenant1' covers 'tenant1/x' and 'tenant1:x', not 'tenant10/x'."""
    if not isinstance(ns,str) or not ns or not key.startswith(ns): return False     # an empty namespace covers nothing
    word=lambda c: c.isalnum() or c in '_-'
    return len(key)==len(ns) or not (word(ns[-1]) and word(key[len(ns)]))

class MemoryStore:
    def __init__(self, path: str|Path, log_path: str|Path|None=None, policy: dict|None=None):
        self.path = Path(path)
        self.log_path = Path(log_path) if log_path else self.path.with_suffix('.log.jsonl')
        self.policy = policy or {"default":"allow","allowed_actors":[],"denied_actors":[],"namespaces":[]}
        self._thread_lock = threading.Lock()
        self._load()

    def _load(self):
        self.state = json.loads(self.path.read_text(encoding="utf-8")) if self.path.exists() else {"type":"cain42.govmem.v1","entries":{}}

    @contextmanager
    def _locked(self):
        """One writer at a time, across threads and processes; it always starts from what is on disk."""
        self.log_path.parent.mkdir(parents=True, exist_ok=True)
        with self._thread_lock, open(f"{self.log_path}.lock", "w") as f:
            if fcntl: fcntl.flock(f, fcntl.LOCK_EX)
            self._load(); yield

    def save(self):
        self.path.parent.mkdir(parents=True, exist_ok=True)
        new = Path(f"{self.path}.new")
        new.write_text(json.dumps(self.state, ensure_ascii=False, indent=2)+"\n", encoding="utf-8"); os.replace(new, self.path)

    def head(self):
        """Hash of the last log line. Keep it somewhere else: it is what shows that a whole history was replaced."""
        if not self.log_path.exists() or not self.log_path.stat().st_size: return None
        with self.log_path.open("rb") as f:
            size, step, tail = f.seek(0, 2), 4096, b""
            while True:
                f.seek(max(0, size-step)); tail = f.read()
                if step >= size or tail.rstrip(b"\n").count(b"\n"): break
                step *= 2
        try:
            if not tail.endswith(b"\n"): raise ValueError
            return json.loads(tail.splitlines()[-1])["event_hash"]
        except (ValueError, KeyError, TypeError, IndexError): raise ValueError("the last log line is damaged; run verify") from None

    def _log(self, event: dict, head):
        event["prev_event_hash"] = head
        event["event_hash"] = sha(event)
        with self.log_path.open("a", encoding="utf-8") as f: f.write(json.dumps(event, ensure_ascii=False)+"\n")
        return event

    def _check_policy(self, actor:str, key:str):
        if not isinstance(actor,str) or not actor: return False,'actor required'
        if not isinstance(key,str) or not key or len(key)>MAX_KEY_LEN: return False,'invalid key'
        if key!=_plain(key) or _mixed(key) or _skeleton(key, accents=False)!=key.casefold() or {'.','..'} & {part.strip() for part in re.split(r'[/\\:]',key)}: return False,'invalid key'
        if self.policy.get('namespaces') and ('' in re.split(r'[/\\]',key) or re.search(r'%[0-9A-Fa-f]{2}',key)): return False,'invalid key'      # another program could read these as another path
        if not _plain(actor) or _mixed(actor): return False,'invalid actor'
        p=self.policy
        same=_skeleton
        if same(actor) in map(same, p.get('denied_actors',[])): return False, 'actor denied'
        allowed=p.get('allowed_actors',[])
        if allowed and actor not in allowed: return False, 'actor not in allowed_actors'
        namespaces=p.get('namespaces',[])
        if namespaces and not any(_inside(key, ns) for ns in namespaces): return False, 'key namespace not allowed'
        if p.get('default')=='deny' and not allowed and not namespaces: return False, 'denied by default'
        return True, 'ok'

    def put(self, key:str, value:Any, actor:str, metadata:dict|None=None, expected_version:int|None=None):
        with self._locked(): return self._put(key, value, actor, metadata, expected_version)

    def _put(self, key, value, actor, metadata, expected_version):
        head = self.head()
        ok, reason = self._check_policy(actor,key)
        if not ok:
            self._log({"ts":now(),"op":"deny","key":key,"actor":actor,"reason":reason}, head)
            raise PermissionError(reason)
        payload=json.dumps(value,ensure_ascii=False,separators=(',',':')).encode()
        if len(payload)>MAX_VALUE_BYTES:
            raise ValueError('value too large')
        prev = self.state['entries'].get(key)
        if expected_version is not None and (prev or {}).get('version') != expected_version:
            self._log({"ts":now(),"op":"conflict","key":key,"actor":actor,"expected_version":expected_version,"actual_version":(prev or {}).get('version')}, head)
            raise ValueError('version conflict')
        conflict = prev is not None
        entry = {"key":key,"value":value,"actor":actor,"ts":now(),"version": (prev.get('version',0)+1) if prev else 1, "prev_hash": prev.get('hash') if prev else None, "metadata": metadata or {}}
        entry['hash']=sha(entry)
        self.state['entries'][key]=entry
        self.save()
        ev = self._log({"ts":entry['ts'],"op":"put","key":key,"actor":actor,"version":entry['version'],"conflict":conflict,"hash":entry['hash'],"prev_hash":entry['prev_hash']}, head)
        return entry, ev

    def get(self, key:str):
        return self.state['entries'].get(key)

    def list(self):
        return list(self.state['entries'].values())

    def verify_log(self, expected_head: str|None=None):
        """Every line, the chain between the lines, and the stored values against the log.
        Nothing is signed: someone who can write both files can build a new history. Only a head kept elsewhere shows that."""
        with self._locked(): return self._verify(expected_head)

    def _verify(self, expected_head):
        issues=[]; count=unchained=0; last=None; chained=False; latest={}
        say=lambda line, message: issues.append({"line":line,"message":message})
        lines=self.log_path.read_text(encoding="utf-8", errors="replace").splitlines() if self.log_path.exists() else []
        for n, line in enumerate(lines, 1):
            if not line.strip(): continue
            count+=1
            try:
                obj=json.loads(line); claimed=obj.pop('event_hash',None)
            except (ValueError, AttributeError): say(n,"not a log event"); last=None; continue
            if claimed != sha(obj): say(n,"event hash mismatch")
            if 'prev_event_hash' in obj:
                chained=True
                if obj['prev_event_hash'] != last: say(n,"does not follow the line before it")
            elif chained: say(n,"line without a link inside the chain")
            else: unchained+=1                                  # written before the chain existed
            last=claimed
            if obj.get('op')=='put': latest[obj.get('key')]=obj.get('hash')
        for key, entry in self.state['entries'].items():
            if entry.get('hash') != sha({k:v for k,v in entry.items() if k!='hash'}): say(None,f"stored value does not fit its hash: {key}")
            if latest.pop(key,None) != entry.get('hash'): say(None,f"stored value is not the last one in the log: {key}")
        for key in latest: say(None,f"in the log but not stored: {key}")
        if expected_head is not None and expected_head != last: say(None,"the log does not end with the expected head")
        return {"ok":not issues,"count":count,"unchained":unchained,"head":last,"issues":issues}
