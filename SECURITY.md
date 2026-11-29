# Security policy

## Reporting a vulnerability

Email [contact@urlquery.net](mailto:contact@urlquery.net) with "Security" in
the subject. Please don't open a public issue or pull request for it.

Include what you can of:

- the version (from your `go.mod`);
- what is affected, and how an attacker could use it;
- the steps to reproduce it, or a proof of concept.

We will confirm that we received your report, keep you informed while we fix
it, and credit you in the changelog if you want.

## Supported versions

Fixes are released in a new version; only the latest release is supported.
Upgrade with `go get github.com/urlquery/urlquery-api-go@latest`.

## Scope

This repository holds urlquery-api-go, the Go library for the urlquery API.
Report vulnerabilities in urlquery.net or its API to the same address.

Not vulnerabilities: malicious URLs or content found in urlquery reports, and
requests to remove or reclassify a report. Send those to
[abuse@urlquery.net](mailto:abuse@urlquery.net); see
[Support](https://docs.urlquery.net/docs/support).

## Verifying a release

The Go command checks every module version against the
[checksum database](https://sum.golang.org), so a published version can't be
changed. `go mod verify` checks your module cache.
