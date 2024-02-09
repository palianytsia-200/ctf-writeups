# Cap — HackTheBox

**Platform:** HackTheBox
**Difficulty:** easy
**Category:** web → linux PE
**Date solved:** 2024-08-12
**Time spent:** ~1.5h

## Going in

Wanted practice with pcap-driven creds. Cap is the canonical box for that.

## Recon

```bash
nmap -p- -sC -sV 10.10.10.245
# 21 (FTP), 22, 80
```

## Walk-through

App at port 80 exposes a `/data/N` route where N is sequential. Browse to `/data/0` and download a pcap that has the user's FTP credentials in cleartext. Login as nathan, abuse python capability `cap_setuid+ep` for root.

## What I learned

Linux capabilities (`getcap -r / 2>/dev/null`) are a quiet PE path — easy to miss if you only check sudo.
