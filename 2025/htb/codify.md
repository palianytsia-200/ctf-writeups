# Codify — HackTheBox

**Platform:** HackTheBox
**Difficulty:** easy
**Category:** web → vm escape
**Date solved:** 2025-02-10
**Time spent:** ~3h

## Going in

Wanted experience with sandbox escapes — vm2 has had a lot of CVEs.

## Recon

```bash
nmap -p- -sC -sV 10.10.11.239
# 22, 80, 3000
```

## Walk-through

App on :3000 runs vm2 sandbox; the version is vulnerable to CVE-2023-30547 (sandbox escape via Proxy/getPrototypeOf trap). Pop a shell as svc, find a sqlite DB with a hash, crack to john's password, lateral. Root via a `mysql-backup.sh` script with weak permissions.

## What I learned

vm2 is one of those 'don't trust user code in JS sandboxes' cautionary tales — even sandbox-by-design libs ship with escape primitives.
