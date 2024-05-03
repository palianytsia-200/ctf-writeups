# Vulnversity — TryHackMe

**Platform:** TryHackMe
**Difficulty:** easy
**Category:** web → linux PE
**Date solved:** 2024-06-15
**Time spent:** ~1h

## Going in

Practising file-upload-bypass tricks for the upcoming KPI internal CTF.

## Recon

```bash
nmap -p- -sC -sV $IP
```

## Walk-through

Fuzz directories, find /internal upload form, MIME-type-only filter — bypass with `.phtml`. Web shell, find `/bin/systemctl` with SUID. Privilege escalate with a custom .service file calling `chmod +s /bin/bash`.

## What I learned

SUID systemctl → write a service file that sets the SUID bit on bash. Saved this trick in the cheatsheet.
