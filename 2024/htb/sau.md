# Sau — HackTheBox

**Platform:** HackTheBox
**Difficulty:** medium
**Category:** web → linux PE
**Date solved:** 2024-11-03
**Time spent:** ~5h (got stuck on the SSRF for an hour)

## Going in

Wanted SSRF practice. Sau exposes Maltrail and request-baskets — perfect chain.

## Recon

```bash
nmap -p- -sC -sV 10.10.11.224
# 22, 80 (request-baskets v1.2.1)
```

## Walk-through

request-baskets 1.2.1 is vulnerable to CVE-2023-27163 — SSRF via the proxy_response setting. Use it to reach internal Maltrail (port 8338), exploit Maltrail RCE in the username field. User. Then `sudo /usr/bin/systemctl status` is exploitable via pager-escape (sudo systemctl → !sh).

## What I learned

Two CVEs chained — neither would land alone. Reading the request-baskets docs to understand `forward_url` was the unlock.
