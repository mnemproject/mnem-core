# Security policy

## Reporting a problem

Please report security problems **privately**. Never open a public issue, comment or pull request about
one.

- If this repository offers **Report a vulnerability** under its Security tab, use that: it is GitHub's
  private vulnerability reporting, and only the maintainers can see it.
- Otherwise, email <info@mnem.com> with "Security" in the subject.

Tell us what you found, how to reproduce it, and which mnem-core version you ran. Do not send real keys,
recovery words, grants or private archive content; describe them instead. We will acknowledge your report,
keep you told of progress, and credit you when the fix ships, if you would like that.

## In scope

mnem-core itself: record formats and their verification, sealing, key wrapping and key delivery, the
post-quantum binding, the book tree and kilai, the mnembook transport, and the `release` record verifier.

## Out of scope

Problems in third-party dependencies that are not specific to how mnem-core uses them, and reports that
need physical access to an unlocked machine.

This is not a bug bounty programme, and we cannot promise a reward.
