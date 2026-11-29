package urlquery

import (
	"cmp"
	"context"
	"io"
	"iter"
	"net/http"
	"net/url"
)

// Report returns the full report: the overview's fields plus every HTTP
// transaction, script and artifact. Captured content is not included;
// download it with ResourceContent.
func (c *Client) Report(ctx context.Context, reportID string) (*Report, error) {
	var out Report
	return &out, c.call(ctx, http.MethodGet, "/reports/"+escape(reportID), nil, nil, &out)
}

// ReportOverview returns a report's overview: URLs, IP, title, tags,
// settings, alerts and hosts.
func (c *Client) ReportOverview(ctx context.Context, reportID string) (*ReportOverview, error) {
	var out ReportOverview
	return &out, c.call(ctx, http.MethodGet, "/reports/"+escape(reportID)+"/overview", nil, nil, &out)
}

// CompareReports returns what changed from report a, the earlier or the
// baseline, to report b. It counts as two report lookups.
func (c *Client) CompareReports(ctx context.Context, a, b string) (*ReportComparison, error) {
	var out ReportComparison
	return &out, c.call(ctx, http.MethodGet, "/reports/"+escape(a)+"/compare/"+escape(b), nil, nil, &out)
}

// DeleteReport deletes a report you own.
func (c *Client) DeleteReport(ctx context.Context, reportID string) error {
	return c.call(ctx, http.MethodDelete, "/reports/"+escape(reportID), nil, nil, nil)
}

// Screenshot writes a report's screenshot to w and returns its media type.
func (c *Client) Screenshot(ctx context.Context, reportID string, w io.Writer) (string, error) {
	return c.download(ctx, "/reports/"+escape(reportID)+"/screenshot", nil, w)
}

// ResourceContent writes content the report captured, by its SHA-256, to w.
// The content comes from the analyzed site and may be malicious: don't open
// or run it outside an isolated environment.
func (c *Client) ResourceContent(ctx context.Context, reportID, sha256 string, w io.Writer) error {
	_, err := c.download(ctx, "/reports/"+escape(reportID)+"/resources/"+escape(sha256)+"/content", nil, w)
	return err
}

// Report list scopes.
const (
	ScopeAll     = "all"     // your reports and the others your key may see
	ScopeUser    = "user"    // your own reports
	ScopeTeam    = "team"    // your team's reports
	ScopeAlerted = "alerted" // reports from the last year your or your team's YARA rules matched
)

// RecentReports returns a page of recent reports, newest first. scope is one
// of the Scope constants; empty is ScopeAll.
func (c *Client) RecentReports(ctx context.Context, scope string, opts PageOptions) (*ReportPage, error) {
	query := url.Values{}
	setString(query, "scope", scope)
	setInt(query, "limit", opts.Limit)
	setString(query, "cursor", opts.Cursor)
	var out ReportPage
	return &out, c.call(ctx, http.MethodGet, "/reports/recent", query, nil, &out)
}

// AllRecentReports yields recent reports, newest first, across pages. Stop
// when you have enough: the list goes back a year.
func (c *Client) AllRecentReports(ctx context.Context, scope string, opts PageOptions) iter.Seq2[ReportOverview, error] {
	return all(ctx, opts, func(ctx context.Context, opts PageOptions) ([]ReportOverview, cursorPage, error) {
		p, err := c.RecentReports(ctx, scope, opts)
		if err != nil {
			return nil, cursorPage{}, err
		}
		return p.Items, cursorPage{p.Page.HasMore, p.Page.NextCursor}, nil
	})
}

// Related report scopes: what the reports share with value.
const (
	RelatedIP     = "ip"
	RelatedASN    = "asn"
	RelatedDomain = "domain"
)

// RelatedReports returns a page of recent reports for the same target IP
// address, ASN or domain. They are public reports, plus restricted ones for
// RelatedIP when your account has restricted access.
func (c *Client) RelatedReports(ctx context.Context, scope, value string, opts PageOptions) (*ReportPage, error) {
	query := url.Values{"scope": {scope}, "value": {value}}
	setInt(query, "limit", opts.Limit)
	setString(query, "cursor", opts.Cursor)
	var out ReportPage
	return &out, c.call(ctx, http.MethodGet, "/reports/related", query, nil, &out)
}

// AllRelatedReports yields related reports across pages.
func (c *Client) AllRelatedReports(ctx context.Context, scope, value string, opts PageOptions) iter.Seq2[ReportOverview, error] {
	return all(ctx, opts, func(ctx context.Context, opts PageOptions) ([]ReportOverview, cursorPage, error) {
		p, err := c.RelatedReports(ctx, scope, value, opts)
		if err != nil {
			return nil, cursorPage{}, err
		}
		return p.Items, cursorPage{p.Page.HasMore, p.Page.NextCursor}, nil
	})
}

// SearchOptions pages through search results by offset.
type SearchOptions struct {
	// Limit is the most results per page, 1-100; zero is 25.
	Limit int
	// Offset is how many results to skip; Offset plus Limit is at most
	// 10,000.
	Offset int
}

// maxSearchLimit is the most results a search page can hold.
const maxSearchLimit = 100

// maxSearchWindow is the most results a search can reach.
const maxSearchWindow = 10_000

// SearchReports searches the last year of reports your key can see, in the
// search syntax: https://docs.urlquery.net/docs/concepts/search-syntax.
func (c *Client) SearchReports(ctx context.Context, query string, opts SearchOptions) (*ReportSearchResult, error) {
	q := url.Values{"query": {query}}
	setInt(q, "limit", opts.Limit)
	setInt(q, "offset", opts.Offset)
	var out ReportSearchResult
	return &out, c.call(ctx, http.MethodGet, "/reports/search", q, nil, &out)
}

// AllSearchResults yields search results across pages, up to the first
// 10,000. A page can hold fewer results than Limit when a matching report
// was removed or changed access since it was indexed; paging goes on until
// TotalHits or the window is reached.
func (c *Client) AllSearchResults(ctx context.Context, query string, opts SearchOptions) iter.Seq2[ReportOverview, error] {
	return func(yield func(ReportOverview, error) bool) {
		limit := min(cmp.Or(opts.Limit, maxSearchLimit), maxSearchLimit) // the API refuses larger pages
		for offset := opts.Offset; offset < maxSearchWindow; offset += limit {
			p, err := c.SearchReports(ctx, query, SearchOptions{Limit: min(limit, maxSearchWindow-offset), Offset: offset})
			if err != nil {
				yield(ReportOverview{}, err)
				return
			}
			for _, item := range p.Items {
				if !yield(item, nil) {
					return
				}
			}
			if offset+limit >= p.Page.TotalHits {
				return
			}
		}
	}
}
