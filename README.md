# CAIN-42 Governed Memory (Open Core)

Provenance-aware, append-logged memory store for agent systems (C42-2027-01 mapping).

## Features
- Key/value memory with actor, timestamp, version, prev_hash, hash
- Append-only JSONL audit log + verification (`govmem verify`)
- Policy controls (allowed/denied actors, namespace prefixes)
- Optimistic concurrency (`expected_version`)
- Local HTTP API (`/health`, `/entries`, `/entry`, `/put`, `/verify`) with optional bearer token
- C42-2027-01 demo-rule evaluator (`govmem evaluate-p01`)

## Quickstart
```bash
pip install -e .
govmem put --store mem.json --key notes/plan --value '"ship"' --actor agent:planner
govmem get --store mem.json --key notes/plan
govmem verify --store mem.json
govmem serve --store mem.json --host 127.0.0.1 --port 8787 --token secret
```

## Role, tests and limits

- **Role:** a small memory for agents with a history that can be checked. It works on its own.
- **Tests:** 133, most of them attacks and edge cases. Run `pip install -e . pytest && pytest`.
- **Fixed on 28 December 2026:** `govmem verify` checked each log line alone. Removed or reordered lines and changed stored values passed. Now every line names the one before it, and the stored values are compared with the log. Older logs still work; their lines are counted as `unchained`.
- **Also fixed, found while preparing Scan 15:** the namespace `tenant1` also covered `tenant10/...`; `"default": "deny"` had no effect; a denied actor could write under another spelling (`Eve ` for `eve`).
- **Changed after the Scan 15 audit:** `tenant1/../tenant2/x`, keys with mixed alphabets and an empty namespace covering every key were refused. **The repair for look-alike names was not enough, and this README wrongly called it fixed.** The Scan 16 audit showed `eve` getting in as `eve` plus an invisible character and `admin` as `adm\u0131n` or `\u0251dmin`.
- **Changed after the Scan 16 audit:** names are now compared by a *skeleton*: compatibility forms resolved, invisible characters removed, blanks collapsed to one space, look-alike letters written as the ASCII letter they imitate, case removed. Refused now, each with a test: `eve\ufe0f`, `eve\ufe00`, `eve\u034f`, `eve\u3164`, `eve\u2800`, `ev\u0435` (Cyrillic e), `adm\u0131n` (dotless i), `\u0251dmin` (Latin alpha). **This README also said that marks are removed. That was wrong for accents:** the Scan 17 audit got in as `éve` and `admín`.
 - **Changed after the Scan 17 audit:** Accents, strokes and hooks on letters no longer make a different name (`éve`, `admín`, `bøb`), nor do joined letters, several spaces, or other hyphens and apostrophes. **The price:** José and Jose are one name here. If both are real people, use names that differ otherwise, such as an e-mail address or a staff number. With `namespaces` set, keys with an empty part (`tenant1//x`), a `%2e` style code or a disguised `..` are refused. Keys with accents, such as `café/plan`, stay allowed, and `café` and `cafe` are two different keys.
- **Changed after the Scan 18 audit:** the invisible control characters `U+001C` to `U+001F` and `U+0085` were turned into a space, so a denied actor could write under another spelling (`eve` as `e\u001fve`). They are now removed before whitespace is collapsed: `e\u001fve` and `eve` are one name. A real, visible space still makes a different name (`eve` and `e ve` are two).
- **Still open, keys:** a slash look-alike (`tenant1/a\u2215b`), `tenant1/..;/x` and `tenant1/...` are accepted. If another program turns keys into paths, it must check them itself.
- **Still open, and this one cannot be closed by spelling rules:** Digits, letter pairs and extra signs are not recognised as imitations (`b0b`, `a1ice`, `rnary`, `e.ve`), nor are letters outside the tables. They get past. There is a test that shows one (`\u1d0f`). **Names are not proof of identity. A deny list by name keeps honest callers apart; it does not stop an attacker who picks their own name.** Nobody checks that `actor` is true.
- **Still open:** reading needs no permission, the policy covers writes only. A process killed in the middle of a write can leave the log one line behind the stored values; `verify` reports it, nothing repairs it. Refused writes cut from the end of the log are noticed only with a head kept elsewhere.
- **Still open:** nothing is signed. Someone who can write both files can build a completely new history. To notice that, keep the `head` that `verify` prints somewhere else and pass it with `--head`. Actor names are believed as given.

**Independent checks: none.** All tests are our own. What FIRME AI claims about CAIN-42, with evidence and failures, is kept in one place: [status](https://github.com/cainstudio/cain-42-public-evidence/blob/main/README.md). This repository holds no result of the CAIN-42 research.

## Status
MVP hardened (local tests + stress). Not a production multi-tenant service.

License: Apache-2.0.
