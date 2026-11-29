package urlquery

// Live tests against the real API, skipped unless URLQUERY_E2E_APIKEY is set:
//
//	URLQUERY_E2E_APIKEY=<key> go test -run Live -v -timeout 15m
//
// Use a key of a test account. A run analyzes one example.com URL as a
// restricted report, and creates a YARA set and rule, a watchlist and a page
// monitor, whose first scan is a second analysis; it deletes everything it
// creates, the report last. The account needs restricted access and YARA
// rules; the reputation export is skipped without the reputation_export
// capability.
//
// Besides checking values, every JSON answer is compared with what the
// library decoded: a non-empty field the API sent that the Go types drop
// fails the test.

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"os"
	"slices"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"
)

// recorder keeps the newest JSON answer of each path.
type recorder struct {
	next    http.RoundTripper
	mu      sync.Mutex
	answers map[string][]byte
}

func (r *recorder) RoundTrip(req *http.Request) (*http.Response, error) {
	resp, err := r.next.RoundTrip(req)
	if err != nil || !strings.HasPrefix(resp.Header.Get("Content-Type"), "application/json") {
		return resp, err
	}
	body, err := io.ReadAll(resp.Body)
	resp.Body.Close()
	if err != nil {
		return nil, err
	}
	r.mu.Lock()
	r.answers[req.URL.Path] = body
	r.mu.Unlock()
	resp.Body = io.NopCloser(bytes.NewReader(body))
	return resp, nil
}

// complete fails when the answer at path had non-empty fields that decoded
// lost.
func (r *recorder) complete(t *testing.T, path string, decoded any) {
	t.Helper()
	r.mu.Lock()
	body := r.answers[apiPrefix+path]
	r.mu.Unlock()
	var envelope struct {
		Data any `json:"data"`
	}
	if err := json.Unmarshal(body, &envelope); err != nil {
		t.Fatalf("%s: %v", path, err)
	}
	again, err := json.Marshal(decoded)
	if err != nil {
		t.Fatal(err)
	}
	var back any
	if err := json.Unmarshal(again, &back); err != nil {
		t.Fatal(err)
	}
	lost := map[string]bool{}
	dropped(envelope.Data, back, "", lost)
	if len(lost) > 0 {
		paths := make([]string, 0, len(lost))
		for p := range lost {
			paths = append(paths, p)
		}
		sort.Strings(paths)
		t.Errorf("%s: the API sent fields the Go types drop: %v", path, paths)
	}
}

func dropped(raw, back any, path string, lost map[string]bool) {
	switch raw := raw.(type) {
	case map[string]any:
		backMap, _ := back.(map[string]any)
		for key, value := range raw {
			if emptyJSON(value) {
				continue
			}
			if b, ok := backMap[key]; ok {
				dropped(value, b, path+"."+key, lost)
			} else {
				lost[path+"."+key] = true
			}
		}
	case []any:
		backList, _ := back.([]any)
		for i, value := range raw {
			if i < len(backList) {
				dropped(value, backList[i], path+"[]", lost)
			}
		}
	}
}

func emptyJSON(v any) bool {
	switch v := v.(type) {
	case nil:
		return true
	case string:
		return v == ""
	case float64:
		return v == 0
	case bool:
		return !v
	case []any:
		return len(v) == 0
	case map[string]any:
		return len(v) == 0
	}
	return false
}

func ptr[T any](v T) *T { return &v }

const liveYARA = `rule e2e_example_domain { strings: $title = "Example Domain" condition: $title }`

func TestLive(t *testing.T) {
	key := os.Getenv("URLQUERY_E2E_APIKEY")
	if key == "" {
		t.Skip("URLQUERY_E2E_APIKEY is not set")
	}
	run := make([]byte, 5)
	_, _ = rand.Read(run)
	id := hex.EncodeToString(run)
	tag := "e2e_" + id
	rawURL := "https://example.com/?e2e=" + id + "go"

	rec := &recorder{next: defaultTransport(), answers: map[string][]byte{}}
	opts := []Option{WithUserAgent("urlquery-e2e"), WithHTTPClient(&http.Client{Transport: rec})}
	if base := os.Getenv("URLQUERY_E2E_BASE_URL"); base != "" {
		opts = append(opts, WithBaseURL(base))
	}
	c := New(key, opts...)
	ctx, cancel := context.WithTimeout(t.Context(), 12*time.Minute)
	defer cancel()

	// One restricted analysis for the run, deleted at the end.
	s, err := c.Submit(ctx, SubmissionRequest{URL: rawURL, Access: ptr(SubmissionRequestAccessRestricted),
		Tags: &[]string{tag}, Meta: &map[string]string{"e2e": id}})
	if err != nil {
		t.Fatal(err)
	}
	if s, err = c.WaitForSubmission(ctx, s.QueueID, 5*time.Minute); err != nil || s.Status != SubmissionStatusDone {
		t.Fatalf("%+v %v", s, err)
	}
	rec.complete(t, "/submissions/"+s.QueueID, s)
	rid := s.ReportID
	t.Cleanup(func() {
		ctx := context.Background()
		if err := c.DeleteReport(ctx, rid); err != nil {
			t.Errorf("delete report: %v", err)
		}
		if _, err := c.Report(ctx, rid); !IsNotFound(err) {
			t.Errorf("deleted report: %v", err)
		}
	})

	t.Run("Reports", func(t *testing.T) {
		r, err := c.Report(ctx, rid)
		if err != nil {
			t.Fatal(err)
		}
		rec.complete(t, "/reports/"+rid, r)
		if r.ReportID != rid || r.URL.Fqdn != "example.com" || r.Final.Title != "Example Domain" ||
			r.Settings.Access != "restricted" || !slices.Contains(r.Submit.Tags, tag) || len(r.HTTP) == 0 {
			t.Errorf("report: %+v %+v %+v", r.URL, r.Final.Title, r.Settings.Access)
		}
		o, err := c.ReportOverview(ctx, rid)
		if err != nil {
			t.Fatal(err)
		}
		rec.complete(t, "/reports/"+rid+"/overview", o)
		if o.ReportID != rid || o.Final.Title != r.Final.Title || o.IP.Addr != r.IP.Addr {
			t.Errorf("overview: %+v", o)
		}

		var png bytes.Buffer
		if contentType, err := c.Screenshot(ctx, rid, &png); err != nil || !bytes.HasPrefix(png.Bytes(), []byte("\x89PNG")) {
			t.Errorf("screenshot: %s %v", contentType, err)
		}
		for _, tr := range r.HTTP {
			if tr.IsNavigationRequest && tr.Response.Data.Sha256 != "" {
				var body bytes.Buffer
				if err := c.ResourceContent(ctx, rid, tr.Response.Data.Sha256, &body); err != nil ||
					!bytes.Contains(body.Bytes(), []byte("Example Domain")) {
					t.Errorf("resource content: %v", err)
				}
				break
			}
		}

		if _, err := c.Report(ctx, "00000000-0000-4000-8000-000000000000"); !IsNotFound(err) {
			t.Errorf("missing report: %v", err)
		}
	})

	t.Run("Search", func(t *testing.T) {
		query := "submit.tags:" + tag
		var page *ReportSearchResult
		for deadline := time.Now().Add(2 * time.Minute); ; time.Sleep(5 * time.Second) {
			if page, err = c.SearchReports(ctx, query, SearchOptions{Limit: 10}); err != nil {
				t.Fatal(err)
			}
			if len(page.Items) > 0 || time.Now().After(deadline) {
				break
			}
		}
		rec.complete(t, "/reports/search", page)
		if len(page.Items) != 1 || page.Items[0].ReportID != rid || page.Page.TotalHits != 1 {
			t.Errorf("search: %+v", page)
		}
		var ids []string
		for o, err := range c.AllSearchResults(ctx, query, SearchOptions{}) {
			if err != nil {
				t.Fatal(err)
			}
			ids = append(ids, o.ReportID)
		}
		if !slices.Equal(ids, []string{rid}) {
			t.Errorf("all search results: %v", ids)
		}

		mine, err := c.RecentReports(ctx, "user", PageOptions{Limit: 10})
		if err != nil {
			t.Fatal(err)
		}
		rec.complete(t, "/reports/recent", mine)
		if !slices.ContainsFunc(mine.Items, func(o ReportOverview) bool { return o.ReportID == rid }) {
			t.Error("recent reports: the run's report is missing")
		}
		related, err := c.RelatedReports(ctx, "domain", "example.com", PageOptions{Limit: 5})
		if err != nil {
			t.Fatal(err)
		}
		rec.complete(t, "/reports/related", related)
		for _, o := range related.Items {
			if o.URL.Domain != "example.com" {
				t.Errorf("related report on %s", o.URL.Domain)
			}
		}

		other, err := c.SearchReports(ctx, "url.fqdn:example.com AND NOT submit.tags:"+tag, SearchOptions{Limit: 1})
		if err != nil || len(other.Items) == 0 {
			t.Skipf("no other report to compare with: %v", err)
		}
		oid := other.Items[0].ReportID
		cmp, err := c.CompareReports(ctx, oid, rid)
		if err != nil {
			t.Fatal(err)
		}
		rec.complete(t, "/reports/"+oid+"/compare/"+rid, cmp)
		i := slices.IndexFunc(cmp.Page, func(f ComparedFact) bool { return f.Name == "Title" })
		if cmp.A.ReportID != oid || cmp.B.ReportID != rid || i < 0 || cmp.Page[i].Changed {
			t.Errorf("compare: %+v", cmp.Page)
		}
	})

	t.Run("SubmissionAndReputation", func(t *testing.T) {
		got, err := c.Submission(ctx, s.QueueID)
		if err != nil || got.ReportID != rid || got.Status != SubmissionStatusDone {
			t.Errorf("submission: %+v %v", got, err)
		}
		rep, err := c.LookupReputation(ctx, "https://example.com/")
		if err != nil {
			t.Fatal(err)
		}
		rec.complete(t, "/reputation/lookup", rep)
		if !slices.Contains([]string{"malicious", "suspicious", "benign", "unknown"}, string(rep.Verdict)) {
			t.Errorf("verdict %q", rep.Verdict)
		}
		var export bytes.Buffer
		err = c.ExportReputation(ctx, ExportOptions{Timeframe: "1h", Types: []string{"domain"}}, &export)
		var apiErr *APIError
		if errors.As(err, &apiErr) && apiErr.StatusCode == http.StatusForbidden {
			t.Log("reputation export skipped: no reputation_export capability")
			return
		}
		if err != nil {
			t.Fatal(err)
		}
		lines := strings.Split(strings.TrimSpace(export.String()), "\n")
		if !strings.Contains(lines[0], `"meta"`) || !strings.Contains(lines[len(lines)-1], `"complete"`) {
			t.Errorf("export: %s … %s", lines[0], lines[len(lines)-1])
		}
	})

	t.Run("Hosts", func(t *testing.T) {
		h, err := c.Host(ctx, "example.com", 5)
		if err != nil {
			t.Fatal(err)
		}
		rec.complete(t, "/hosts/example.com", h)
		if h.Host.Host != "example.com" || len(h.Ips) == 0 {
			t.Fatalf("host: %+v", h.Host)
		}
		byDomain, err := c.ListHosts(ctx, HostPivot{Domain: "example.com"}, HostOrder{}, PageOptions{Limit: 5})
		if err != nil {
			t.Fatal(err)
		}
		rec.complete(t, "/hosts", byDomain)
		for _, item := range byDomain.Items {
			if !strings.HasSuffix(item.Host.Host, "example.com") {
				t.Errorf("domain pivot: %s", item.Host.Host)
			}
		}
		since := time.Now().Add(-72 * time.Hour)
		found, err := c.SearchHosts(ctx, HostSearch{FirstSeenAfter: since}, HostOrder{}, PageOptions{Limit: 5})
		if err != nil {
			t.Fatal(err)
		}
		rec.complete(t, "/hosts/search", found)
		for _, item := range found.Items {
			if item.Host.FirstSeen.Before(since) {
				t.Errorf("first seen %s, before %s", item.Host.FirstSeen, since)
			}
		}
		rel, err := c.Relations(ctx, RelationFilter{Type: "redirects_to"}, HostOrder{}, PageOptions{Limit: 5})
		if err != nil {
			t.Fatal(err)
		}
		rec.complete(t, "/hosts/relations", rel)
		for _, r := range rel.Items {
			if r.RelationType != "redirects_to" {
				t.Errorf("relation type %s", r.RelationType)
			}
		}
		if _, err := c.HostRelations(ctx, "example.com", RelationFilter{Direction: "both"}, HostOrder{}, PageOptions{Limit: 5}); err != nil {
			t.Error(err)
		}
	})

	t.Run("YARA", func(t *testing.T) {
		v, err := c.ValidateYARA(ctx, liveYARA)
		if err != nil || !v.Valid || v.RuleCount != 1 {
			t.Fatalf("validate: %+v %v", v, err)
		}
		rec.complete(t, "/detection/yara/validate", v)
		if bad, err := c.ValidateYARA(ctx, "rule broken {"); err != nil || bad.Valid || len(bad.Diagnostics) == 0 {
			t.Errorf("validate broken: %+v %v", bad, err)
		}
		test, err := c.TestYARA(ctx, liveYARA, rid)
		if err != nil {
			t.Fatal(err)
		}
		rec.complete(t, "/detection/yara/test", test)
		matched := false
		for _, m := range test.Matches {
			for _, r := range m.Rules {
				matched = matched || r.Name == "e2e_example_domain"
			}
		}
		if test.Scanned == 0 || !matched {
			t.Errorf("test: %+v", test)
		}

		set, err := c.CreateYARASet(ctx, YARASetRequest{Name: "e2e " + id, Description: ptr("live test"),
			Visibility: ptr(YARASetRequestVisibilityPrivate)})
		if err != nil {
			t.Fatal(err)
		}
		defer func() {
			if err := c.DeleteYARASet(context.Background(), set.ID); err != nil {
				t.Errorf("delete set: %v", err)
			}
		}()
		rec.complete(t, "/detection/yara/sets", set)
		set, err = c.UpdateYARASet(ctx, set.ID, YARASetUpdateRequest{Name: "e2e " + id + " renamed",
			Description: ptr("live test"), Visibility: ptr(YARASetUpdateRequestVisibilityPrivate)})
		if err != nil || set.Name != "e2e "+id+" renamed" {
			t.Errorf("update set: %+v %v", set, err)
		}

		rule, err := c.CreateYARARule(ctx, set.ID, YARARuleRequest{Name: "e2e " + id, Content: liveYARA,
			Visibility: ptr(YARARuleRequestVisibilityPrivate), AlertVisibility: ptr(YARARuleRequestAlertVisibilityPrivate)})
		if err != nil {
			t.Fatal(err)
		}
		rec.complete(t, "/detection/yara/sets/"+set.ID+"/rules", rule)
		if rules, err := c.YARARules(ctx, set.ID); err != nil || len(rules) != 1 || rules[0].ID != rule.ID {
			t.Errorf("rules: %+v %v", rules, err)
		}
		// A replacement needs both visibilities; without them it is refused.
		_, err = c.UpdateYARARule(ctx, rule.ID, YARARuleRequest{Name: "e2e " + id, Content: liveYARA, Enabled: ptr(false)})
		if apiErr := new(APIError); !errors.As(err, &apiErr) || apiErr.StatusCode != http.StatusBadRequest {
			t.Errorf("update without visibilities: %v", err)
		}
		rule, err = c.UpdateYARARule(ctx, rule.ID, YARARuleRequest{Name: "e2e " + id, Content: liveYARA, Enabled: ptr(false),
			Visibility: ptr(YARARuleRequestVisibilityPrivate), AlertVisibility: ptr(YARARuleRequestAlertVisibilityPrivate)})
		if err != nil || rule.Enabled {
			t.Errorf("disable rule: %+v %v", rule, err)
		}
		stats, err := c.YARARuleStats(ctx, rule.ID, 7)
		if err != nil {
			t.Fatal(err)
		}
		rec.complete(t, "/detection/yara/rules/"+rule.ID+"/stats", stats)
		if stats.RuleID != rule.ID || stats.Days != 7 || len(stats.Daily) != 7 {
			t.Errorf("stats: %+v", stats)
		}
		matches, err := c.YARARuleMatches(ctx, rule.ID, 7, PageOptions{})
		if err != nil {
			t.Fatal(err)
		}
		rec.complete(t, "/detection/yara/rules/"+rule.ID+"/matches", matches)
		if err := c.DeleteYARARule(ctx, rule.ID); err != nil {
			t.Fatal(err)
		}
		if _, err := c.YARARule(ctx, rule.ID); !IsNotFound(err) {
			t.Errorf("deleted rule: %v", err)
		}
	})

	t.Run("Watchlist", func(t *testing.T) {
		created, err := c.CreateWatchlist(ctx, "e2e "+id, []string{"example.com", "*/e2e-" + id + "/*", "not_an_indicator"})
		if err != nil {
			t.Fatal(err)
		}
		w := created.Watchlist
		defer func() {
			if err := c.DeleteWatchlist(context.Background(), w.ID); err != nil {
				t.Errorf("delete watchlist: %v", err)
			}
		}()
		rec.complete(t, "/monitoring/watchlists", created)
		if len(created.Added) != 2 || len(created.Skipped) != 1 || created.Skipped[0].Code != "invalid" || w.Indicators != 2 {
			t.Errorf("create: %+v", created)
		}
		batch, err := c.AddWatchlistIndicators(ctx, w.ID, []string{"example.org", "example.com"})
		if err != nil || len(batch.Added) != 1 || len(batch.Skipped) != 1 || batch.Skipped[0].Code != "exists" {
			t.Errorf("add: %+v %v", batch, err)
		}
		if err := c.RemoveWatchlistIndicator(ctx, w.ID, "domain", "example.org"); err != nil {
			t.Error(err)
		}
		indicators, err := c.WatchlistIndicators(ctx, w.ID)
		if err != nil || len(indicators) != 2 {
			t.Errorf("indicators: %+v %v", indicators, err)
		}
		rec.complete(t, "/monitoring/watchlists/"+w.ID+"/indicators", IndicatorList{Items: indicators})
		updated, err := c.UpdateWatchlist(ctx, w.ID, WatchlistUpdateRequest{Name: ptr("e2e " + id + " paused"), Enabled: ptr(false)})
		if err != nil || updated.Enabled || updated.Name != "e2e "+id+" paused" {
			t.Errorf("update: %+v %v", updated, err)
		}
		reports, err := c.WatchlistReports(ctx, w.ID, PageOptions{})
		if err != nil {
			t.Fatal(err)
		}
		rec.complete(t, "/monitoring/watchlists/"+w.ID+"/reports", reports)
		stats, err := c.WatchlistStats(ctx, w.ID, 7)
		if err != nil || stats.Days != 7 || len(stats.Daily) != 7 {
			t.Errorf("stats: %+v %v", stats, err)
		}
		rec.complete(t, "/monitoring/watchlists/"+w.ID+"/stats", stats)
	})

	t.Run("PageMonitor", func(t *testing.T) {
		m, err := c.CreatePageMonitor(ctx, PageMonitorCreateRequest{ReportID: rid, Name: ptr("e2e " + id),
			Interval: ptr(PageMonitorCreateRequestIntervalWeekly), Access: ptr(PageMonitorCreateRequestAccessRestricted)})
		if err != nil {
			t.Fatal(err)
		}
		defer func() {
			if err := c.DeletePageMonitor(context.Background(), m.ID); err != nil {
				t.Errorf("delete monitor: %v", err)
			}
		}()
		rec.complete(t, "/monitoring/pages", m)
		if m.BaselineReportID != rid || m.Interval != "weekly" || !m.Enabled {
			t.Errorf("create: %+v", m)
		}
		updated, err := c.UpdatePageMonitor(ctx, m.ID, PageMonitorUpdateRequest{Enabled: ptr(false)})
		if err != nil || updated.Enabled || updated.Interval != "weekly" {
			t.Errorf("pause: %+v %v", updated, err)
		}
		if _, err := c.PageMonitorRuns(ctx, m.ID, 5); err != nil {
			t.Error(err)
		}
		if rebased, err := c.SetPageMonitorBaseline(ctx, m.ID, rid); err != nil || rebased.BaselineReportID != rid {
			t.Errorf("baseline: %+v %v", rebased, err)
		}
	})

}
