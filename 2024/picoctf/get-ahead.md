# GET aHEAD — picoCTF 2024

**Platform:** picoCTF
**Difficulty:** easy
**Category:** web
**Date solved:** 2024-09-28
**Time spent:** ~10m

## Going in

Doing picoCTF 2024 web track on a Saturday afternoon.

## Recon

```bash
Read the source. The page has buttons that send GET and POST.
```

## Walk-through

The flag is in the response to a HEAD request. `curl -I <url>` shows it in a custom header. That's it.

## What I learned

HTTP verbs other than GET / POST are real. HEAD and OPTIONS are useful for recon. Made myself add HEAD-checks to my standard recon checklist.
