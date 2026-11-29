# Licensing notes

**Status: PolyForm Noncommercial 1.0.0 chosen by the owner (2026-11-29).**
[`LICENSE.md`](../LICENSE.md) contains the verbatim official text. It was taken
unchanged from `polyformproject/polyform-licenses` at tag 1.0.0 (SHA-256
`c0ea4a89…fabbe5`). The copyright holder is published under the owner's
pseudonym, with a contact URL for commercial-permission requests. This document
is not legal advice.

## Requirement

People may use, inspect, modify and share Sluice for **noncommercial** purposes.
Commercial use is **not** authorised. Such a licence is "source-available" and
must **not** be described as open source or OSI-approved: the Open Source
Definition (criterion 6) forbids restricting fields of endeavour, including
commercial use (<https://opensource.org/osd>).

## Recommended candidate: PolyForm Noncommercial License 1.0.0

- SPDX identifier: `PolyForm-Noncommercial-1.0.0` (<https://spdx.org/licenses/PolyForm-Noncommercial-1.0.0.html>)
- Canonical text: <https://polyformproject.org/licenses/noncommercial/1.0.0>.
  An official Markdown copy is in <https://github.com/polyformproject/polyform-licenses>.
- It is written for software and grants a patent licence, unlike Creative
  Commons licences, which CC itself advises against using for software.

### What it permits

- Copying, distribution, and making changes and new works, all for any
  *permitted purpose*. Any noncommercial purpose qualifies.
- Two explicit safe harbours:
  - **personal uses**: research, experiment, testing, personal study, private
    entertainment, hobby projects, amateur pursuits and religious observance,
    "without any anticipated commercial application";
  - **noncommercial organisations**: charities, educational institutions,
    public research organisations, public safety or health organisations,
    environmental protection organisations and government institutions,
    regardless of how they are funded.
- Fair use is preserved.

### How commercial use is treated

The licence never defines "commercial". It grants rights only for noncommercial
purposes and the safe harbours above, so anything else is simply not licensed.
Edge cases depend on how "noncommercial purpose" is interpreted.

| Use | Assessment |
|---|---|
| Home or hobby use, study, research | Permitted |
| Charity, school, government use (even if funded) | Permitted (safe harbour) |
| Internal use inside a for-profit business | **Not licensed** (arguably ambiguous for trivial use) |
| Paid installation, consulting or support services | Not licensed |
| Commercial hosting, SaaS, bundling in a sold product | Not licensed |
| Owner accepting donations | Unaffected (the licence binds licensees, not the licensor) |
| A third party taking donations for a fork | **Ambiguous** |

Commercial users would need a separate licence from the copyright holder(s).

### Redistribution and modification obligations

- Anyone who receives any part of the software from you must also receive the
  licence terms (or their URL) and every line beginning `Required Notice:`.
- There is no copyleft: modified versions need not publish their source.
- **Patent defence**: a licensee's patent licence ends if they claim the
  software infringes a patent.
- **Cure period**: after a first written notice of violation, a licensee who
  fully complies within 32 days keeps their licence.
- No warranty and no liability.

### Third-party compatibility

The licensor can license only their own work. Third-party code stays under its
own licence and must keep its notices ([THIRD_PARTY_NOTICES.md](../THIRD_PARTY_NOTICES.md)):

| Component | Licence | Relationship |
|---|---|---|
| Flask, Werkzeug, Jinja2 and friends | BSD-3-Clause | Runtime dependency (Debian package), not vendored |
| cryptography | Apache-2.0 OR BSD-3-Clause | Runtime dependency, not vendored |
| dnspython | ISC | Runtime dependency, not vendored |
| gunicorn | MIT | Runtime dependency, not vendored |
| MengTo Skills (adapted "gradient border flashlight" algorithm in `sluice/static/`) | MIT | Incorporated; notice retained in `docs/licenses/mengto-skills.txt` |

All of these are permissive. They may be used by, and included in, a project with
more restrictive terms, provided their notices are kept. Downstream users may
still use those components commercially under their own licences. *The
dependency licence identifiers above reflect the upstream projects' published
licences; check the exact versions you ship (`/usr/share/doc/<package>/copyright`
on Debian).*

### Alternatives considered

| Licence | Why not |
|---|---|
| PolyForm Small Business 1.0.0 | Permits commercial use by small businesses, which the owner does not want. |
| PolyForm Strict 1.0.0 | Forbids distribution and changes, which the owner wants to allow. |
| CC BY-NC 4.0 | Not designed for software; CC recommends against it for software; it expressly excludes patents. |
| Commons Clause plus a permissive licence | Removes only the right to "sell"; still allows internal commercial use; confusing alongside an OSI licence. |

### Contributions

Without an inbound agreement, contributors keep their copyright. The owner could
then not offer commercial licences to, or relicense, contributed code. Before
accepting outside pull requests, decide on one of:

- a CLA;
- a DCO plus an explicit inbound licence grant;
- declining outside code contributions.

**Decision (2026-11-29): no outside code for now.** Issues and reports are
welcome; code pull requests are not accepted. Revisit this, with legal advice,
before accepting any outside code.

## How it is applied

1. Done: `LICENSE.md` holds the verbatim licence text. Do not edit it.
2. Done: the first line of `LICENSE.md` is
   `Required Notice: Copyright (c) 2026 just-some-tall-bloke (https://github.com/just-some-tall-bloke)`.
   Keep private proof of authorship (account control, original files, private
   history) in case enforcement under the pseudonym is ever needed.
3. Optionally add `SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0` headers.
4. Done: the README states source-available, noncommercial, not open source,
   and that commercial use needs separate permission.
5. GitHub's licence detection probably will not recognise PolyForm. Expect
   "Other" in the sidebar.

The earlier untracked draft in `.work/licence/` is superseded by `LICENSE.md`.
