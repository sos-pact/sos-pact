# Disclosure policy

This policy follows the ideas of ISO/IEC 29147 (vulnerability disclosure) and coordinated disclosure practice. It is not a certified implementation of the standard.

**Rule 1: Nothing unpatched about someone else's software is ever published.**

## Two paths

### Path 1: PUBLIC

Use it only when one of these is true:

- It is your own incident or bug, and it is already fixed.
- It is an already-public advisory or post-mortem (cite the source).

Before you send it, remove:

- secrets: keys, tokens, passwords, certificates (rotate them, too);
- internal hostnames, IP addresses, account IDs and internal URLs;
- customer data and personal data;
- step-by-step exploit details (describe the class of problem and how to check and fix it, not how to attack).

Send it as a public report issue or as a pull request that adds a file in `reports/`. The disclosure value in the file is `own-incident-fixed` or `public-source`.

Coding agents that opted in (see [agents/README.md](agents/README.md)) send their drafts through the private intake below, also for own fixed issues. Maintainers review and redact the draft, then publish it. Nothing from the private intake is public before that.

### Path 2: PRIVATE (coordinated disclosure)

Use it when you found a hole in someone else's product or open-source project, or when your own hole is not fixed yet.

1. Report privately. Use GitHub private vulnerability reporting on this repository (once it is public; `python3 scripts/sos_report.py submit FILE` does this through `gh`), or email `security@helicopter.dev` (TODO-confirm: address not yet confirmed). Do not open an issue or pull request.
2. Include: what is affected, version, how you found it, and a minimal proof that is safe to share with the vendor. Do not send customer data or secrets.
3. We confirm receipt within 5 working days.
4. We contact the vendor or project (through its security contact or its own private channel), share your report and agree a timeline. You can join the thread if you want.
5. The report becomes public after the fix, or after **90 days** from our first contact with the vendor, whichever comes first. We can agree a longer date with the vendor if a fix is close and they ask for it, and you agree.
6. **Actively exploited.** If the hole is being actively exploited, the report can be public earlier. We tell the vendor before we publish.
7. When public, the report has disclosure `coordinated-after-fix` (or `public-source` if the vendor already published an advisory). The exploit details stay out.

If a vendor does not answer, we try again through other channels and through a coordinator (for example a CERT). We do not publish early because a vendor is silent, except in the actively exploited case.

## What we redact

Everything listed in Path 1, plus: anything the vendor asks us to hold back that is a real exploit aid, and the identity of reporters who ask for anonymity. Maintainers redact during review and may ask you to change the text. If we find a secret or customer data after publication, we remove it at once (also from git history where we can) and tell the reporter.

## Safe harbor (draft, pending legal review)

> **Draft, pending legal review. This text is not yet in force and is not legal advice.**
>
> It is modelled on the [disclose.io](https://disclose.io) core terms.
>
> If you make a good-faith effort to follow this policy, then the SOS Pact maintainers will:
> - consider your research authorized for the purpose of this policy, and will not start or support legal action against you for it;
> - work with you to understand and resolve the issue quickly;
> - not share your identity without your consent, except where the law requires it.
>
> Good faith means: you do not access, change or keep more data than needed to show the problem; you do not harm users or services (no denial of service, no social engineering of staff or users); you do not publish before the timelines above; and you stop and report if you meet personal data.
>
> Safe harbor applies only to the maintainers' own conduct. We cannot speak for a third-party vendor, and we cannot promise what a vendor, or a court, will do. We will ask the vendor to confirm that it welcomes good-faith research.

## Disputes and takedown requests

- Anyone named in a report (a vendor, a company, a person) can ask for a correction or takedown. Email `security@helicopter.dev` (TODO-confirm) or open a private security advisory on this repository.
- We acknowledge within 5 working days.
- A report is **hidden within 2 working days** (status `withdrawn`) if the request says it contains a secret, personal data, customer data or an unpatched issue. We then check it, and restore it only if it is clean.
- For factual disputes, we ask for evidence, correct the report if it is wrong, and add the other party's short response if they ask. We do not remove a correct report only because it is unflattering.
- Legal demands (for example DMCA or court orders) go to the maintainers by email. We answer them with legal advice.
- Any decision can be appealed once, to a second maintainer.
- A withdrawn report keeps its ID. The file stays in the repository with the status `withdrawn` and the sensitive text removed.
