# Pickle Rick — TryHackMe

**Platform:** TryHackMe
**Difficulty:** easy
**Category:** web
**Date solved:** 2024-02-21
**Time spent:** ~45m

## Going in

Free room. Doing it as a warm-up to a club CTF day.

## Recon

```bash
nmap -p- -sC -sV $IP
```

## Walk-through

Source view on the index has a username. robots.txt has a password. login.php → command injection in the search field, but blocklist filters `cat`/`less`/`head`. Use `tail` instead. Three flags scattered in writable dirs.

## What I learned

When `cat` is filtered, `tac`, `tail`, `more`, `less`, `nl`, `od -c`, `xxd` all read files; if everything text-y is filtered, `awk '{print}'` works. Made myself a one-pager of 'cat-substitutes' after this room.
