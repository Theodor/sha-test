Provenance — a section `## Provenance` in `plan.md`, for work meant to go
upstream (OpenJDK, LLVM, …): where each part of the change came from,
under what terms, and how AI tools were involved, so the person who submits
it can sign the upstream's agreements honestly. The agents never submit
anything upstream.

When `plan.md` carries `Upstream: <project> — <how it is submitted>`
(@taskmaster writes it from the user's words), the final report needs this
section in `plan.md` (the records check looks for its four parts):

```md
## Provenance

### Origin

| Commit | Origin | Evidence |
|---|---|---|
| <hash> | written in this task / ported from <repo>@<commit> / backport of <upstream commit> | <link, review> |

### License

<the license of each origin; anything outside the upstream's license
(copied code, a new dependency) and its terms>

### AI involvement

<which agents and model wrote or changed which commits, which parts a
person wrote or rewrote, and the person's decisions — with evidence;
prompting or accepting output alone is not a human contribution>

### Upstream policy

<the upstream's current rules for contributions — contributor agreement,
and its policy on AI-generated material — read on <date> at <link>; what
it requires here>
```

Check the upstream's policy before the work starts, not at the end: if it
does not accept AI-generated contributions, say so to the user at intake.
Legal questions go to the user (and counsel), never decided by an agent.
