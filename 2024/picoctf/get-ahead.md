# GET aHEAD — picoCTF 2024

| Field | Value |
|---|---|
| Platform | picoCTF (annual challenge) |
| Difficulty | Easy |
| Category | Web |
| Date solved | 2024-09-28 |
| Time spent | ~10m |
| Author | Sofia Dubchak (KPI ФТІ Cybersecurity '25) |

## Going in

A Saturday afternoon early in picoCTF 2024. I was working through the web track sequentially — picoCTF is the right calibration for "Saturday afternoon casual practice" CTF: short challenges, clear lessons, generally one specific HTTP concept per problem.

The challenge name itself is a hint — "GET aHEAD" — and reading the title in the right way is half the answer. I expected this to be about HTTP verbs other than GET.

## Recon

Open the challenge URL — a styled "RED vs BLUE" team-picker page. Two buttons:
- "Choose Red" — submits a GET request
- "Choose Blue" — submits a POST request

Click each. The response just renders "You chose red." or "You chose blue.". No flag.

Page source:

```html
<form action="" method="get">
  <button name="choose" value="red">Choose Red</button>
</form>
<form action="" method="post">
  <button name="choose" value="blue">Choose Blue</button>
</form>
```

Two forms, two HTTP verbs. Title says "GET aHEAD" — the answer is HEAD.

## Walk-through

```bash
curl -s -I http://<challenge-host>:<port>/
```

`-I` sends a HEAD request and prints response headers only. The output:

```
HTTP/1.1 200 OK
Content-Type: text/html; charset=utf-8
flag: picoCTF{r3j3ct_th3_du4l1ty_8d72e16d}
Content-Length: 0
```

The flag is set as a custom HTTP response header `flag:`. Standard tooling (browser address-bar GETs, JS fetch GETs, etc.) only ever sees response *bodies*, so the flag was effectively invisible from the click-the-button surface. HEAD is the verb that returns headers without a body — perfect for this little puzzle.

That's the whole challenge. Three minutes of clicking + thinking, then `curl -I` for the answer.

## What I learned

The lesson from this challenge that I want to internalise — and bring to the KPI club's beginner-CTF teaching — is **HTTP has more verbs than GET and POST**. The full set worth knowing:

| Verb | What it does | When to send it during recon |
|---|---|---|
| `GET` | Retrieve resource | Default; you do this implicitly via every browser navigation |
| `POST` | Submit data, often state-changing | Default for forms |
| `HEAD` | Like GET but only headers, no body | **Always run on a target during recon** — costs nothing, sometimes leaks |
| `OPTIONS` | List allowed methods on this URL | Useful for finding hidden methods (`PUT`, `DELETE`, `PATCH`) the app accepts |
| `PUT` | Create/replace resource at URL | Sometimes accidentally enabled via dev WebDAV configs — RCE-shaped |
| `DELETE` | Remove resource | Same caveat as PUT |
| `PATCH` | Partial update | Mostly REST APIs |
| `TRACE` | Echo back the request (XSS via cookie reflection in old browsers) | Mostly historical concern but worth identifying |
| `CONNECT` | Establish proxy tunnel | Useful for finding open proxies |

Practical recon checklist I now run on every web target:

```bash
# 1. HEAD — get response headers without body, sometimes leaks data
curl -sI "$URL"

# 2. OPTIONS — see what's allowed
curl -sX OPTIONS "$URL" -i | grep -i 'allow\|method'

# 3. TRACE — usually 405, but if 200 with Cookie reflected, that's interesting
curl -sX TRACE "$URL"

# 4. Try a PUT with a small body — see if it 200s (rare but devastating when it does)
echo "test" | curl -sX PUT "$URL/upload-test.txt" --data-binary @-
```

I added this to my standard web-recon notes and also to the Suricata-elk-lab repo's `docs/web-recon.md` for the KPI club.

For the SOC / blue-team angle: a Suricata rule that fires on `OPTIONS /` requests can be a useful policy alert — most legitimate browser traffic never sends OPTIONS (only AJAX preflight does, and that's to specific endpoints, not `/`). An OPTIONS to root is often a recon scanner.

```
alert http any any -> $HOME_NET any (msg:"HTTP OPTIONS recon to root";
  flow:established,to_server; http.method; content:"OPTIONS";
  http.uri; content:"/"; depth:1;
  classtype:attempted-recon; sid:9001200; rev:1;)
```

(Threshold appropriately to avoid noise from legitimate CORS preflight.)

## Things I tried that didn't work

- **First-attempt mental model was "the flag is in the response body"** — clicked Red, clicked Blue, looked at HTML, didn't see anything. The challenge name was the unlock; took me a full minute to put the title clue together. Lesson: when a CTF problem has a title that reads as a pun, the pun is usually the answer.

## Reference

- MDN HTTP method reference: <https://developer.mozilla.org/en-US/docs/Web/HTTP/Methods>.
- HackTricks "Methodology > Web > HTTP-methods" page has the recon checklist in a more structured form.

A 10-minute challenge with one specific lesson. The right shape for picoCTF web track.
