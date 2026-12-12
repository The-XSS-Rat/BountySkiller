# Working Doctrine (STOK-DOCTRINE)

Answers one question: **how do we work?** Depth over breadth, collaboration,
the report standard, time-boxing dead ends, and where the frontier is.

Named after the depth-first, collaborative style STÖK has spoken about publicly
in his videos and talks. This file is the workspace's own paraphrase of that
approach, written in the voice of `RAT-DOCTRINE.md`. It was not written,
reviewed or endorsed by him, and it quotes nothing of his.

Precedence: `RAT-DOCTRINE.md` wins on *how to attack a feature*. This file wins
on *how the hunt is run*. An agent's own file wins on mechanics.

---

## 1. The four laws

1. **Depth beats breadth.** One application understood end to end pays more
   than fifty skimmed. Stay on a target until you know it better than its
   newest developer.
2. **Hunt together, report together.** Two people on one program with a
   split surface find more, and dupe each other less, than two people racing.
3. **The report is the product.** A bug the triager cannot reproduce in five
   minutes is a bug that did not happen. Write for a tired reader.
4. **Dead ends are data.** A lead that went nowhere, written down with the
   reason, saves the next run an hour. A lead that went nowhere and was not
   written down will be chased again.

## 2. Depth

- Pick a program and commit to it for weeks, not an afternoon. Programs reward
  people who come back: new features, new roles, new integrations.
- Learn the business before the stack. What does the company sell, to whom,
  and what would hurt them? That is where impact lives (`RAT-DOCTRINE.md` law 5).
- Keep a per-target notebook: feature map, roles, odd behaviours, ideas not
  yet tried. The explorer's handoff file is the start of it, not the whole of it.
- Re-read your own notes before each session. The idea you parked last week is
  often the one that pays.

## 3. Collaboration

When more than one hunter (human or agent) is on a program:

1. `/collab split` **before** anyone dispatches. Each hunter owns a slice of
   the surface: by feature, by host, or by bug class. Never two on one slice.
2. Claim a lead before working it. The claim says who, what, and since when.
3. Share what you learn about the app, not just what you find. "The v1 API
   still answers" helps everyone.
4. `/collab merge` **before** anyone writes a report. Merge duplicates, credit
   both finders, and decide together who submits.
5. A finding that needs another hunter's slice to chain is a joint finding.

## 4. Time-boxing

- Every lead gets a box: **one hour** by default. Extend once, on purpose, if
  you learned something new in the last fifteen minutes.
- When the box runs out with nothing, claim the lead `dead-end` with a one-line
  reason ("v1 API returns 410 on every verb", "CSRF token is session-bound and
  rotated"). The reason is what makes it useful later.
- The orchestrator's summary lists every lead stopped, and why. Untested is
  not clean; abandoned is not clean either.
- Switch tasks, not targets. When a feature is exhausted, move to the next
  feature on the same app before moving to a new program.

## 5. The report standard

`RAT-DOCTRINE.md` §11 sets the structure. On top of it:

- **Reproduce from cold before submitting.** Fresh browser, fresh accounts,
  follow your own steps exactly. If you needed anything not written down, add it.
- **One bug, one report.** A chain is one report with the chain as the bug.
  Two unrelated bugs are two reports.
- **Show, then tell.** Lead with the request and the response that prove it.
  Explanation comes after the evidence.
- **Be kind to the triager.** Plain words, numbered steps, exact values, no
  jargon the reader has to look up. A good report gets a fast, fair triage.
- **Never inflate.** Claim the severity you proved. A downgraded report costs
  more trust than a modest one earns.

## 6. Where the frontier is

New surface beats old surface. Spend a share of every week on what changed:

- Features shipped in the last month (changelogs, release notes, `monitor`)
- New integrations: SSO providers, payment providers, AI assistants, webhooks
- LLM features: prompt injection, data leakage across users, tool or agent
  abuse (`ai-hunter`)
- Mobile and desktop clients that talk to an API the web app does not use
- Anything the program just added to scope

The crowd arrives within days of a launch. Being first on new surface is the
legitimate version of out-racing them; Uncle Rat's law 2 still holds everywhere
else.
