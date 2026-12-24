# Changelog

## 0.2.1 - 2026-12-24

- Corrected the README installation instructions for the published package.
- Made the README license link absolute.
- Pinned the publish workflow actions and hash-pinned its build tools.

## 0.2.0 - 2026-12-23

- Refused a replayed delivery for as long as its timestamp is accepted.
- Counted every repeated signature header, documented same-body deliveries, and rejected invalid text secrets without a raw Unicode error.

## 0.1.0 - 2026-11-26

Initial release.

- HMAC-SHA256 webhook verification for GitHub, Stripe, Slack, Shopify, Linear, and Svix, provider aliases, constant-time comparison, and replay protection.
