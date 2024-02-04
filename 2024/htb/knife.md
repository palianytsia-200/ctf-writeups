# Knife — HackTheBox

**Platform:** HackTheBox
**Difficulty:** easy
**Category:** web → linux PE
**Date solved:** 2024-04-19
**Time spent:** ~2.5h

## Going in

First time looking at PHP 8.1.0-dev backdoor — heard about it in club, wanted to actually walk through it.

## Recon

```bash
nmap -p- -sC -sV 10.10.10.242
# 22, 80 open
whatweb http://10.10.10.242
# php 8.1.0-dev
```

## Walk-through

PHP 8.1.0-dev shipped with a backdoor in the User-Agent parsing — `User-Agentt: zerodiumsystem("id")` runs commands. Got user via that, root via knife sudo (had `sudo /usr/bin/knife` NOPASSWD).

## What I learned

Knife the binary has a `knife exec` subcommand that runs Ruby — instant root if it's NOPASSWD.
