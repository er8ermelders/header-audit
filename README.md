# header-audit

Security header auditor for HTTP endpoints that receive webhook payloads. It reads URLs from a text file or stdin, fetches each response, and scores five baseline headers so weak receiver configurations are easy to spot before they become an incident.

## What it checks

- Strict-Transport-Security: requires a non-zero max-age directive.
- Content-Security-Policy: requires a non-empty policy.
- X-Content-Type-Options: requires nosniff.
- X-Frame-Options: accepts DENY or SAMEORIGIN.
- Referrer-Policy: requires a value and rejects unsafe-url.

Each URL receives an integer score from 0 to 5. A failed check is reported by header name, and the process exits 1 when any URL falls below --min-score.

## Usage

```sh
go run . urls.txt --min-score 3
```

`urls.txt` contains one URL per line; blank lines and lines beginning with # are ignored.

```
https://hooks.receiver.test/receive
https://billing.receiver.test/webhook
```

Sample output:

```
https://hooks.receiver.test/receive  5/5  all five baseline headers present
https://billing.receiver.test/webhook  2/5  missing: strict-transport-security, x-frame-options, referrer-policy
```

Flags: `--min-score` (0-5), `--timeout` (per request), and `--workers` (parallel audits).

## Caveats

The audit is a baseline, not a full browser policy review. It does not execute JavaScript, follow redirects intentionally, or validate CSP against every asset. HEAD is not used because many webhook receivers answer GET differently. Some services terminate TLS upstream, so test the public edge rather than an internal hop.

## Tests

```sh
go test ./...
```
