package urlquery

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// stub serves handler and returns a client for it, with quick polling.
func stub(t *testing.T, handler http.HandlerFunc) *Client {
	t.Helper()
	server := httptest.NewServer(handler)
	t.Cleanup(server.Close)
	c := New("key-1", WithBaseURL(server.URL), WithUserAgent("test-tool/1.0"))
	c.pollInterval = 5 * time.Millisecond
	return c
}

func ok(w http.ResponseWriter, data string) {
	fmt.Fprintf(w, `{"success":true,"data":%s}`, data)
}

func fail(w http.ResponseWriter, status int, code, message string) {
	w.WriteHeader(status)
	fmt.Fprintf(w, `{"success":false,"error":{"http_code":%d,"error":%q,"message":%q}}`, status, code, message)
}

// Calls send the key and a User-Agent naming the tool and the library, and
// decode the data of the envelope.
func TestCallDecodesEnvelope(t *testing.T) {
	c := stub(t, func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("x-apikey") != "key-1" || !strings.HasPrefix(r.Header.Get("User-Agent"), "test-tool/1.0 urlquery-api-go/") ||
			r.URL.Path != "/public/v2/reports/r1/overview" {
			t.Errorf("request %s %v", r.URL.Path, r.Header)
		}
		ok(w, `{"report_id":"r1","url":{"addr":"example.com/"},"detection":{"ids":[],"analyzer":[],"urlquery":[]}}`)
	})
	r, err := c.ReportOverview(t.Context(), "r1")
	if err != nil || r.ReportID != "r1" || r.URL.Addr != "example.com/" {
		t.Fatalf("%+v %v", r, err)
	}
}

// An error answer becomes an APIError with the API's code and message.
func TestAPIError(t *testing.T) {
	c := stub(t, func(w http.ResponseWriter, r *http.Request) { fail(w, 404, "NOT_FOUND", "not found") })
	_, err := c.Report(t.Context(), "r1")
	var apiErr *APIError
	if !errors.As(err, &apiErr) || apiErr.Code != "NOT_FOUND" || !IsNotFound(err) {
		t.Fatalf("%v", err)
	}
}

// IDs and host names are escaped, and ones that would reach another endpoint
// are refused before anything is sent.
func TestPathValues(t *testing.T) {
	var paths []string
	c := stub(t, func(w http.ResponseWriter, r *http.Request) {
		paths = append(paths, r.URL.EscapedPath())
		fail(w, 404, "NOT_FOUND", "not found")
	})
	if _, err := c.Host(t.Context(), "a/b?x=1#f", 0); !IsNotFound(err) {
		t.Fatalf("%v", err)
	}
	for _, value := range []string{"", ".", ".."} {
		if _, err := c.ReportOverview(t.Context(), value); err == nil || IsNotFound(err) {
			t.Errorf("%q: %v", value, err)
		}
	}
	if len(paths) != 1 || paths[0] != "/public/v2/hosts/a%2Fb%3Fx=1%23f" {
		t.Fatalf("%q", paths)
	}
}

// A rate limit is waited out for its Retry-After, for any method; a server
// error is retried for GET only.
func TestRetries(t *testing.T) {
	var calls atomic.Int32
	c := stub(t, func(w http.ResponseWriter, r *http.Request) {
		switch n := calls.Add(1); {
		case n == 1:
			w.Header().Set("Retry-After", "1")
			fail(w, 429, "RATE_LIMIT_EXCEEDED", "slow down")
		case r.URL.Path == "/public/v2/reputation/lookup" && n == 2:
			ok(w, `{"input":"https://example.com","verdict":"unknown","applied_to":"url"}`)
		case n == 3:
			fail(w, 502, "BAD_GATEWAY", "try again")
		default:
			ok(w, `{"report_id":"r1"}`)
		}
	})
	if v, err := c.LookupReputation(t.Context(), "https://example.com"); err != nil || v.Verdict != "unknown" || calls.Load() != 2 {
		t.Fatalf("429 on POST: %+v %v, %d calls", v, err, calls.Load())
	}
	if _, err := c.ReportOverview(t.Context(), "r1"); err != nil || calls.Load() != 4 {
		t.Fatalf("502 on GET: %v, %d calls", err, calls.Load())
	}

	calls.Store(2)
	if _, err := c.Submit(t.Context(), SubmissionRequest{URL: "https://example.com"}); err == nil || calls.Load() != 3 {
		t.Fatalf("502 on POST must not be retried: %v, %d calls", err, calls.Load())
	}

	noRetry := New("k", WithBaseURL(c.baseURL), WithMaxRetryWait(0))
	calls.Store(0)
	if _, err := noRetry.ReportOverview(t.Context(), "r1"); err == nil || calls.Load() != 1 {
		t.Fatalf("retries off: %v, %d calls", err, calls.Load())
	}
}

// The iterators follow cursors until has_more is false.
func TestAllRecentReportsFollowsCursors(t *testing.T) {
	c := stub(t, func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Query().Get("cursor") {
		case "":
			ok(w, `{"items":[{"report_id":"a"},{"report_id":"b"}],"page":{"has_more":true,"next_cursor":"c2","limit":2}}`)
		case "c2":
			ok(w, `{"items":[],"page":{"has_more":true,"next_cursor":"c3","limit":2}}`)
		case "c3":
			ok(w, `{"items":[{"report_id":"c"}],"page":{"has_more":false,"limit":2}}`)
		}
	})
	var ids []string
	for r, err := range c.AllRecentReports(t.Context(), ScopeUser, PageOptions{Limit: 2}) {
		if err != nil {
			t.Fatal(err)
		}
		ids = append(ids, r.ReportID)
	}
	if strings.Join(ids, ",") != "a,b,c" {
		t.Fatalf("%v", ids)
	}
}

// Search pages by offset until total_hits is reached.
func TestAllSearchResults(t *testing.T) {
	var pages atomic.Int32
	c := stub(t, func(w http.ResponseWriter, r *http.Request) {
		pages.Add(1)
		if limit := r.URL.Query().Get("limit"); limit != "2" && limit != "100" {
			t.Errorf("limit %s", limit)
		}
		offset := r.URL.Query().Get("offset")
		ok(w, fmt.Sprintf(`{"query":"q","items":[{"report_id":"o%s"}],"page":{"limit":2,"offset":0,"total_hits":3}}`, offset))
	})
	n := 0
	for _, err := range c.AllSearchResults(t.Context(), "tags:x", SearchOptions{Limit: 2}) {
		if err != nil {
			t.Fatal(err)
		}
		n++
	}
	if n != 2 || pages.Load() != 2 {
		t.Fatalf("%d results, %d pages", n, pages.Load())
	}
	// A page larger than the API allows is sent as its largest page.
	for _, err := range c.AllSearchResults(t.Context(), "tags:x", SearchOptions{Limit: 500}) {
		if err != nil {
			t.Fatal(err)
		}
	}
}

// WaitForSubmission returns the finished submission, or the last state it saw
// with ErrWaitTimeout.
func TestWaitForSubmission(t *testing.T) {
	var polls atomic.Int32
	status := "done"
	c := stub(t, func(w http.ResponseWriter, r *http.Request) {
		s := "queued"
		if polls.Add(1) > 2 {
			s = status
		}
		ok(w, fmt.Sprintf(`{"queue_id":"q1","report_id":"r1","status":%q}`, s))
	})
	s, err := c.WaitForSubmission(t.Context(), "q1", time.Minute)
	if err != nil || s.Status != SubmissionStatusDone {
		t.Fatalf("%+v %v", s, err)
	}
	status = "queued"
	s, err = c.WaitForSubmission(t.Context(), "q1", 30*time.Millisecond)
	if !errors.Is(err, ErrWaitTimeout) || s == nil || s.ReportID != "r1" {
		t.Fatalf("timeout: %+v %v", s, err)
	}

	// The caller ending the wait is not the wait's timeout.
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Millisecond)
	defer cancel()
	s, err = c.WaitForSubmission(ctx, "q1", time.Minute)
	if !errors.Is(err, context.DeadlineExceeded) || errors.Is(err, ErrWaitTimeout) || s == nil || s.ReportID != "r1" {
		t.Fatalf("cancelled: %+v %v", s, err)
	}
}

// Indicators are sent 500 at a time and the answers combined.
func TestAddWatchlistIndicatorsBatches(t *testing.T) {
	var sizes []int
	c := stub(t, func(w http.ResponseWriter, r *http.Request) {
		var body struct{ Indicators []string }
		json.NewDecoder(r.Body).Decode(&body)
		sizes = append(sizes, len(body.Indicators))
		ok(w, fmt.Sprintf(`{"added":[{"kind":"fqdn","value":%q}],"skipped":[]}`, body.Indicators[0]))
	})
	indicators := make([]string, 1200)
	for i := range indicators {
		indicators[i] = fmt.Sprintf("h%d.example", i)
	}
	out, err := c.AddWatchlistIndicators(t.Context(), "w1", indicators)
	if err != nil || fmt.Sprint(sizes) != "[500 500 200]" || len(out.Added) != 3 {
		t.Fatalf("%v %v %+v", err, sizes, out)
	}
}

// Downloads stream the body and return its type.
func TestScreenshot(t *testing.T) {
	c := stub(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "image/png")
		w.Write([]byte("\x89PNG"))
	})
	var buf bytes.Buffer
	ctype, err := c.Screenshot(t.Context(), "r1", &buf)
	if err != nil || ctype != "image/png" || buf.String() != "\x89PNG" {
		t.Fatalf("%q %q %v", ctype, buf.String(), err)
	}
	var _ io.Writer = &buf
}
