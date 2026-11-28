package urlquery

import (
	"context"
	"iter"
	"net/http"
	"net/url"
)

// Page monitors and watchlists are yours and your team's; see
// https://docs.urlquery.net/docs/concepts/monitoring. Changes count against
// the monitoring_write quota.

// PageMonitors returns your page monitors.
func (c *Client) PageMonitors(ctx context.Context) ([]PageMonitor, error) {
	var out PageMonitorList
	return out.Items, c.call(ctx, http.MethodGet, "/monitoring/pages", nil, nil, &out)
}

// PageMonitor returns one page monitor.
func (c *Client) PageMonitor(ctx context.Context, monitorID string) (*PageMonitor, error) {
	var out PageMonitor
	return &out, c.call(ctx, http.MethodGet, "/monitoring/pages/"+escape(monitorID), nil, nil, &out)
}

// CreatePageMonitor rescans a report's URL on a schedule and compares each
// scan with the report. Every scan is a submission on your account, and the
// first runs within a minute.
func (c *Client) CreatePageMonitor(ctx context.Context, request PageMonitorCreateRequest) (*PageMonitor, error) {
	var out PageMonitor
	return &out, c.call(ctx, http.MethodPost, "/monitoring/pages", nil, request, &out)
}

// UpdatePageMonitor changes, pauses or resumes a page monitor; nil fields
// keep their values, and a list replaces the monitor's.
func (c *Client) UpdatePageMonitor(ctx context.Context, monitorID string, request PageMonitorUpdateRequest) (*PageMonitor, error) {
	var out PageMonitor
	return &out, c.call(ctx, http.MethodPatch, "/monitoring/pages/"+escape(monitorID), nil, request, &out)
}

// DeletePageMonitor deletes a page monitor and its runs; the reports stay.
func (c *Client) DeletePageMonitor(ctx context.Context, monitorID string) error {
	return c.call(ctx, http.MethodDelete, "/monitoring/pages/"+escape(monitorID), nil, nil, nil)
}

// PageMonitorRuns returns a monitor's latest runs, newest first, and how
// each differs from the baseline; limit is at most 100, zero is 25.
func (c *Client) PageMonitorRuns(ctx context.Context, monitorID string, limit int) ([]PageMonitorRun, error) {
	query := url.Values{}
	setInt(query, "limit", limit)
	var out PageMonitorRunList
	return out.Items, c.call(ctx, http.MethodGet, "/monitoring/pages/"+escape(monitorID)+"/runs", query, nil, &out)
}

// SetPageMonitorBaseline makes another report of the monitor's URL its
// baseline, for example a run after an intended change.
func (c *Client) SetPageMonitorBaseline(ctx context.Context, monitorID, reportID string) (*PageMonitor, error) {
	var out PageMonitor
	return &out, c.call(ctx, http.MethodPost, "/monitoring/pages/"+escape(monitorID)+"/baseline", nil, BaselineRequest{ReportID: reportID}, &out)
}

// Watchlists returns your watchlists.
func (c *Client) Watchlists(ctx context.Context) ([]Watchlist, error) {
	var out WatchlistList
	return out.Items, c.call(ctx, http.MethodGet, "/monitoring/watchlists", nil, nil, &out)
}

// Watchlist returns one watchlist.
func (c *Client) Watchlist(ctx context.Context, watchlistID string) (*Watchlist, error) {
	var out Watchlist
	return &out, c.call(ctx, http.MethodGet, "/monitoring/watchlists/"+escape(watchlistID), nil, nil, &out)
}

// maxIndicatorsPerRequest is the most indicators the API takes at once.
const maxIndicatorsPerRequest = 500

// CreateWatchlist creates a watchlist with indicators: SHA256 hashes, IPs,
// domains, FQDNs, URLs, or URL patterns with *; defanged values are
// accepted. More than 500 are sent 500 at a time. Values not added are in
// Skipped, with why.
func (c *Client) CreateWatchlist(ctx context.Context, name string, indicators []string) (*CreatedWatchlist, error) {
	first := indicators[:min(len(indicators), maxIndicatorsPerRequest)]
	request := WatchlistCreateRequest{Name: name}
	if len(first) > 0 {
		request.Indicators = &first
	}
	var out CreatedWatchlist
	if err := c.call(ctx, http.MethodPost, "/monitoring/watchlists", nil, request, &out); err != nil {
		return nil, err
	}
	if len(indicators) > len(first) {
		rest, err := c.AddWatchlistIndicators(ctx, out.Watchlist.ID, indicators[len(first):])
		if rest != nil {
			out.Added = append(out.Added, rest.Added...)
			out.Skipped = append(out.Skipped, rest.Skipped...)
		}
		if err != nil {
			return &out, err
		}
		w, err := c.Watchlist(ctx, out.Watchlist.ID)
		if err != nil {
			return &out, err
		}
		out.Watchlist = *w
	}
	return &out, nil
}

// UpdateWatchlist renames, pauses or resumes a watchlist; nil fields keep
// their values.
func (c *Client) UpdateWatchlist(ctx context.Context, watchlistID string, request WatchlistUpdateRequest) (*Watchlist, error) {
	var out Watchlist
	return &out, c.call(ctx, http.MethodPatch, "/monitoring/watchlists/"+escape(watchlistID), nil, request, &out)
}

// DeleteWatchlist deletes a watchlist, its indicators and its reports list.
func (c *Client) DeleteWatchlist(ctx context.Context, watchlistID string) error {
	return c.call(ctx, http.MethodDelete, "/monitoring/watchlists/"+escape(watchlistID), nil, nil, nil)
}

// WatchlistIndicators returns a watchlist's indicators.
func (c *Client) WatchlistIndicators(ctx context.Context, watchlistID string) ([]Indicator, error) {
	var out IndicatorList
	return out.Items, c.call(ctx, http.MethodGet, "/monitoring/watchlists/"+escape(watchlistID)+"/indicators", nil, nil, &out)
}

// AddWatchlistIndicators adds indicators, 500 at a time, and combines the
// answers. On an error it returns what was added before it.
func (c *Client) AddWatchlistIndicators(ctx context.Context, watchlistID string, indicators []string) (*IndicatorBatch, error) {
	out := &IndicatorBatch{Added: []Indicator{}, Skipped: []SkippedIndicator{}}
	for start := 0; start < len(indicators); start += maxIndicatorsPerRequest {
		var part IndicatorBatch
		batch := indicators[start:min(start+maxIndicatorsPerRequest, len(indicators))]
		if err := c.call(ctx, http.MethodPost, "/monitoring/watchlists/"+escape(watchlistID)+"/indicators", nil, IndicatorsRequest{Indicators: batch}, &part); err != nil {
			return out, err
		}
		out.Added = append(out.Added, part.Added...)
		out.Skipped = append(out.Skipped, part.Skipped...)
	}
	return out, nil
}

// RemoveWatchlistIndicator removes an indicator; the reports it matched stay
// listed. kind is sha256, ip, domain, fqdn, url or url_pattern.
func (c *Client) RemoveWatchlistIndicator(ctx context.Context, watchlistID, kind, value string) error {
	query := url.Values{"kind": {kind}, "value": {value}}
	return c.call(ctx, http.MethodDelete, "/monitoring/watchlists/"+escape(watchlistID)+"/indicators", query, nil, nil)
}

// WatchlistReports returns a page of the reports a watchlist matched, newest
// first. Hidden counts matches in reports you can't see.
func (c *Client) WatchlistReports(ctx context.Context, watchlistID string, opts PageOptions) (*WatchlistReportList, error) {
	query := url.Values{}
	setInt(query, "limit", opts.Limit)
	setString(query, "cursor", opts.Cursor)
	var out WatchlistReportList
	return &out, c.call(ctx, http.MethodGet, "/monitoring/watchlists/"+escape(watchlistID)+"/reports", query, nil, &out)
}

// AllWatchlistReports yields the reports a watchlist matched, across pages.
func (c *Client) AllWatchlistReports(ctx context.Context, watchlistID string, opts PageOptions) iter.Seq2[WatchlistReport, error] {
	return all(ctx, opts, func(ctx context.Context, opts PageOptions) ([]WatchlistReport, cursorPage, error) {
		p, err := c.WatchlistReports(ctx, watchlistID, opts)
		if err != nil {
			return nil, cursorPage{}, err
		}
		return p.Items, cursorPage{p.Page.HasMore, p.Page.NextCursor}, nil
	})
}

// WatchlistStats returns a watchlist's activity over the last 7, 30 or 90
// days; zero is 30.
func (c *Client) WatchlistStats(ctx context.Context, watchlistID string, days int) (*WatchlistStats, error) {
	query := url.Values{}
	setInt(query, "days", days)
	var out WatchlistStats
	return &out, c.call(ctx, http.MethodGet, "/monitoring/watchlists/"+escape(watchlistID)+"/stats", query, nil, &out)
}
