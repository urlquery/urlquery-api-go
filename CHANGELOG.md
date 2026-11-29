# Changelog

Notable changes in each release of urlquery-api-go. Versions follow
[semantic versioning](https://semver.org); while they are 0.x, a minor
version may change names.

## 0.9.0 - 2026-11-29

- `WaitForSubmission` returns the context's error when the caller's context
  ends first, and `ErrWaitTimeout` only when its own timeout passes, so the
  two can be told apart.
- The default HTTP client uses Go's default transport, with its dial, TLS
  handshake and idle connection timeouts, and keeps the two-minute bound on
  the wait for response headers.
- `AllSearchResults` sends a `Limit` above 100, the API's largest search
  page, as 100 instead of failing.
- A path with an empty, `.` or `..` ID or host name is refused with an error
  before anything is sent. Such a value could reach another endpoint through
  a proxy that resolves dot segments.
- `UpdateYARARule` documents that a replacement needs both visibilities.
- Live tests against the real API, `TestLive`, run when
  `URLQUERY_E2E_APIKEY` is set.
- A security policy (`SECURITY.md`) and this changelog.

## 0.8.0 - 2026-11-29

- A new client for the urlquery v2 API, under the module path of the
  earlier client for the deprecated v1 API; its calls, names and types are
  new. Every operation is a method, every response a type generated from the
  API's OpenAPI description, with paging iterators, retries for rate limits
  and server errors, and `WaitForSubmission`.
