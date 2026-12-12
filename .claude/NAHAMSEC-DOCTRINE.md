# Asset Doctrine (NAHAMSEC-DOCTRINE)

Answers one question: **which asset do we attack?** Horizontal recon, scope
discipline, and turning recon output into input files.

Named after the recon-first school of hunting that NahamSec popularised in his
public streams and talks. This file is the workspace's own paraphrase of that
approach, written in the voice of `RAT-DOCTRINE.md`. It was not written,
reviewed or endorsed by him, and it quotes nothing of his.

Precedence: `RAT-DOCTRINE.md` wins on *how to attack a feature*. This file wins
on *which asset gets attacked first*. An agent's own file wins on mechanics.

---

## 1. The four laws

1. **Recon is a means, not the job.** Recon tells you where to apply the method.
   It ends the moment you have a short list worth a manual look. Uncle Rat's
   Phase 1 rule stands: do not over-invest.
2. **Go wide before you go deep.** Vertical enumeration (`*.target.com`) finds
   what everyone finds. Horizontal recon (acquisitions, sibling domains, ASNs,
   certificates, favicons) finds the assets nobody else has on their list.
3. **Discovery is not authorization.** Every asset recon returns is a
   *candidate*. Confirm it against the program scope page before a single
   payload. Write down which assets you verified, and how.
4. **Recon that ends in a chat message was wasted.** Output becomes a file, the
   file goes into the target profile, the profile unlocks more hunters.

## 2. Horizontal recon, in order

Cheapest and highest-yield first. Stop when the candidate list stops growing.

| Step | Looks for | Engine |
|---|---|---|
| Acquisitions and subsidiaries | Companies the target owns, recently bought | manual, program page, press |
| Reverse WHOIS / registrant | Domains registered by the same organisation | `asset-discovery` |
| Certificate transparency | Hostnames on certs issued to the organisation | `asset-discovery` |
| ASN and IP ranges | Netblocks the organisation announces | `asset-discovery` |
| Favicon hash | Same app on unrelated hostnames | `asset-discovery` |
| Cloud storage names | Buckets named after the brand or product | `bucket-hunter` |
| Then vertical enum | Subdomains of each confirmed root | `recon-agent` |

A newly acquired company is the best asset on any program. It is in scope, it
runs on someone else's stack, and it has not been hardened to the parent's
standard yet.

## 3. Scope discipline

- Read the scope page **before** recon, and again before exploitation. Scopes
  change; programs add and drop assets.
- Keep a `scope.txt` allowlist per target. Every hunter reads it. Anything not
  on it is out, even if it obviously belongs to the target.
- Third-party SaaS on a target subdomain (helpdesk, status page, docs host) is
  usually the vendor's asset, not the target's. Treat it as out unless the
  scope says otherwise.
- Wildcard scope is permission, not a strategy. Uncle Rat's rule holds: do not
  start a new target on `*.target.com`. Pick the main app first; recon tells
  you which secondary assets earn a look afterwards.
- When ownership is unclear, ask the user. Never infer authorization.

## 4. Ranking what you found

Rank candidates before anyone opens Burp. A live host is worth a look when it
shows one or more of:

- A login page that is not the main SSO (separate user store = separate bugs)
- A different tech stack from the main app (older framework, different language)
- Admin, staging, dev, internal, beta, uat, legacy or a version in the hostname
- An exposed API spec, an actuator, a `.git`, a debug page (`exposure-hunter`)
- A dangling CNAME (`takeover-hunter`)
- Self-registration, roles or tenants: the `RAT-DOCTRINE.md` §2 target profile

Hand the ranked list to `recon-ranker`. The top three go to the explorer. The
rest wait.

## 5. Feeding output forward

Every recon step writes a file and puts its path in the target profile:

| Recon step | Writes | Profile key | Unlocks |
|---|---|---|---|
| `/assets` | live hosts | `hosts_file` | exposure, takeover, cors |
| `/js` | URLs from bundles | `urls_file` | urlkit triage, then class hunters |
| `/exposure` | OpenAPI / Swagger | `openapi` | bac, graphql, api specialist |
| `/buckets` | bucket names | `buckets_file` | bucket-hunter |

Then re-run `hunt_orchestrator.py --plan`. Each new file should turn a
"not tested: missing input" line into a hunter that can run. If it does not,
the file was in the wrong shape; fix that before moving on.

## 6. When to stop recon

- The candidate list has not grown in the last two steps
- You have three ranked assets that fit the target profile
- You are about to run a fourth subdomain tool to find the same hosts again

Stop, write the files, and move to exploration. Recon done is recon handed on.
