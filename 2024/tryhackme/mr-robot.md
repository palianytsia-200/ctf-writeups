# Mr Robot — TryHackMe

**Platform:** TryHackMe
**Difficulty:** medium
**Category:** web → linux PE
**Date solved:** 2024-10-09
**Time spent:** ~3h

## Going in

Themed room — wanted to do it because the show was a re-watch comfort during exam stress.

## Recon

```bash
nmap -p- -sC -sV $IP
# wpscan against the wordpress at /
```

## Walk-through

Three flags. /robots.txt → key-1, also a fsocity.dic dict. Use it for wpscan against admin user. WP shell-upload via theme editor → user. Find a hashed password, crack it, su to robot. Root: `nmap` SUID + `--interactive` (an old exploit in the SUID list).

## What I learned

Old SUID-binary tricks (`nmap --interactive`) still pop up in beginner CTFs. Worth remembering even though no one ships nmap SUID anymore.
