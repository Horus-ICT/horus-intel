# Security Policy

This repository builds and signs the daily threat-intelligence pack and `control.json` consumed by Horus Shield on Android and Windows (`RSA-SHA256`).

## Reporting a Vulnerability

Please **do not** open a public GitHub issue for a security vulnerability.

Email **support@horusict.com** with details, affected commit/workflow, and impact (especially signing-key safety, feed poisoning, or control-file domain separation).

## Verification

- Public signing key: `keys/horus-intel-public.json`
- Control files (`control.json`) are signed with domain prefix `horus-control-v1\n` and a strictly monotonic `seq`.
