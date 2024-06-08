# Cookies — picoCTF 2024

**Platform:** picoCTF
**Difficulty:** easy
**Category:** web / cookies
**Date solved:** 2024-09-29
**Time spent:** ~15m

## Going in

Continued picoCTF web track.

## Recon

```bash
Visit, set the cookie via the form, watch the response.
```

## Walk-through

The form sets a `name` cookie based on dropdown selection. Server responds with 'how do you like X cookies'. Iterate cookie integer values 0..N until the response leaks the flag at id 18 (or thereabouts).

## What I learned

Server-side checks should never trust integer-keyed lookups without bounds. Trivial but easy to forget when writing my own little Flask apps.
