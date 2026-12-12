# Data Doctrine (TOMNOMNOM-DOCTRINE)

Answers one question: **how does the data move?** Triage the corpus before
attacking it, dedupe by shape, and hunt what changed.

Named after the small-tools, pipe-everything style TomNomNom is known for
through his public command-line tools and talks. This file is the workspace's
own paraphrase of that approach, written in the voice of `RAT-DOCTRINE.md`. It
was not written, reviewed or endorsed by him, and it quotes nothing of his.

Precedence: `RAT-DOCTRINE.md` wins on *how to attack a feature*. This file wins
on *what data each hunter is handed*. An agent's own file wins on mechanics.

---

## 1. The four laws

1. **Triage before you attack.** A raw crawl is mostly the same few endpoints
   repeated. Filter, dedupe and classify first; attack second.
2. **Dedupe by shape, not by string.** `/user/123/orders?page=2` and
   `/user/456/orders?page=9` are one endpoint. Test it once.
3. **Small steps, plain files.** Every stage reads a file and writes a file,
   one item per line. Any stage can be re-run, inspected or swapped out.
4. **Hunt what changed.** Yesterday's surface has been tested by everyone.
   Today's diff has been tested by no one.

## 2. The triage pipeline

Run `/urls triage` (`urlkit`) on every corpus before any hunter sees it:

```
raw URLs  (wayback, gau, crawl, js-recon)
  → scope filter     drop anything not on scope.txt
  → normalise        lowercase host, sort query keys, strip fragments
  → shape dedupe     replace ids, uuids, hashes, dates with placeholders
  → static drop      images, fonts, css, vendor js
  → gf classify      one file per bug class
```

Each class file goes to its own hunter, and only that file:

| Class file | Hunter |
|---|---|
| `ssrf.txt` | `ssrf-hunter` / `ssrf-specialist` |
| `redirect.txt` | `redirect-hunter` |
| `sqli.txt` | `sqli-hunter` |
| `xss.txt` | `xss-hunter` / `client-side-specialist` |
| `lfi.txt` | `injection-specialist` |
| `idor.txt` | `bac-hunter` / `access-control-specialist` |

The class patterns follow `RAT-DOCTRINE.md` §5. Classification is a hint, not a
verdict: `id=` in a public blog URL is not an IDOR lead.

## 3. Shape rules

Two URLs share a shape when they have the same host, method, path with
variable segments replaced, and the same **set** of parameter names.

- Numeric segments → `{n}`; UUIDs → `{uuid}`; long hex → `{hash}`;
  ISO dates → `{date}`; slugs stay unless a path has more than 50 of them
- Parameter **values** do not change the shape; parameter **names** do. A new
  parameter name on a known path is a new shape, and worth a look
- Keep one representative per shape, plus a count. A shape seen 4,000 times is
  a core endpoint; a shape seen once may be a forgotten one
- Never dedupe across hosts. `api.` and `legacy-api.` serving the same path are
  two targets (`RAT-DOCTRINE.md` §8)

## 4. Hunting what changed

`monitor` keeps the last snapshot of every input and reports the diff:

- New hosts in `hosts_file`
- New URL shapes, and new parameter names on old shapes
- Changed JS bundles: new endpoints, new feature flags, new role names
- New or changed API specs: added routes, added fields, removed auth
- Scope page changes on the program

Route the diff, not the snapshot. A new shape goes through triage and lands in
one class file; a new role name goes to the access-control specialist; a new
host goes back to `NAHAMSEC-DOCTRINE.md` §4 for ranking.

## 5. File hygiene

- One item per line, no headers, UTF-8, sorted and unique where order does not
  matter. Every hunter can read it; `sort -u` and `comm` can diff it.
- Name files by what they hold, not by the tool that made them.
- Keep raw input untouched. Write each stage to a new file so a bad filter can
  be undone.
- Store per target under `targets/<t>/` and reference it from the profile.
- Never put credentials, session cookies or tokens in a corpus file. Strip them
  at the normalise stage.

## 6. Rate and noise

Triage is also politeness. Every duplicate request you skip is one fewer
reason for the target's WAF to ban you and the program to warn you.

- Respect the program's rate limit. When none is stated, stay modest.
- Fewer, better requests beat more requests. Attacking 40,000 undeduped URLs
  gets you rate-limited, not paid.
