# Operation Oni — picoCTF 2025

**Platform:** picoCTF
**Difficulty:** medium
**Category:** forensics / linux
**Date solved:** 2025-04-12
**Time spent:** ~1h

## Going in

Wanted forensics practice for the thesis defence prep period.

## Recon

```bash
Download the disk image, mount it with `kpartx`.
```

## Walk-through

The challenge gives a disk image and a private SSH key. SSH in to the VM (locally — challenge tells you what IP and port). Crack `/etc/shadow` hashes for `oni` user. SSH as oni, find a root-only file via SUID-binary chain. Flag is in `/root/flag.txt`.

## What I learned

John the Ripper with `--format=sha512crypt` is faster than `--format=crypt` on modern hashes. Tiny detail, big speed-up.
