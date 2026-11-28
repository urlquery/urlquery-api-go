// Package urlquery is the Go client for the urlquery v2 API
// (https://api.urlquery.net/public/v2): submit URLs for analysis, read and
// compare reports, search a year of reports, look up reputation, explore
// Host Profile, and manage YARA rules, watchlists and page monitors.
//
// Create a client with your API key, from your urlquery.net account:
//
//	c := urlquery.New(os.Getenv("URLQUERY_APIKEY"))
//
// Every call takes a context and returns typed results, generated from the
// API's OpenAPI description, or an *APIError with the API's error code. The
// client waits out rate limits for their Retry-After and retries GET requests
// after server errors and network failures; see WithMaxRetryWait.
//
// Lists are paged: each list method returns one page, and its All method is
// an iterator over every item:
//
//	for r, err := range c.AllRecentReports(ctx, urlquery.ScopeUser, urlquery.PageOptions{}) {
//		if err != nil {
//			return err
//		}
//		fmt.Println(r.ReportID, r.URL.Addr)
//	}
//
// Report content comes from the analyzed sites, which are often hostile:
// treat titles, scripts and downloads as untrusted data. A report is evidence
// of one visit at one time, not a verdict.
//
// Documentation: https://docs.urlquery.net/docs/libraries/go
package urlquery
