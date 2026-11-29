package urlquery

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"time"
)

// Submit queues a URL for analysis. Choose request.Access deliberately:
// without it the report is public, visible to every account.
//
// The answer holds the QueueID to follow the submission with
// WaitForSubmission or Submission, and the ReportID its report will have. A
// submission is never retried after it may have been queued.
func (c *Client) Submit(ctx context.Context, request SubmissionRequest) (*Submission, error) {
	var out Submission
	return &out, c.call(ctx, http.MethodPost, "/submissions", nil, request, &out)
}

// Submission returns a submission's progress.
func (c *Client) Submission(ctx context.Context, queueID string) (*Submission, error) {
	var out Submission
	return &out, c.call(ctx, http.MethodGet, "/submissions/"+escape(queueID), nil, nil, &out)
}

// ErrWaitTimeout is returned by WaitForSubmission when its timeout passes
// first; the submission is still queued. When the caller's context ends
// first, WaitForSubmission returns the context's error instead.
var ErrWaitTimeout = errors.New("urlquery: the analysis did not end before the timeout")

// WaitForSubmission polls a submission until its analysis is done or has
// failed, at most timeout; zero waits until ctx ends. Check Status: a failed
// analysis is not an error. Each check is retried as the client retries any
// GET. When the wait ends early it returns the last state it saw, so you keep
// the queue and report IDs, with ErrWaitTimeout when timeout passed, ctx's
// error when ctx ended first, or the error that stopped it.
func (c *Client) WaitForSubmission(ctx context.Context, queueID string, timeout time.Duration) (*Submission, error) {
	wait := ctx
	if timeout > 0 {
		var cancel context.CancelFunc
		wait, cancel = context.WithTimeout(ctx, timeout)
		defer cancel()
	}
	// Why the wait ended: the caller's context, or the wait's own timeout.
	ended := func() error {
		if err := ctx.Err(); err != nil {
			return err
		}
		return ErrWaitTimeout
	}
	var last *Submission
	for {
		s, err := c.Submission(wait, queueID)
		switch {
		case err == nil:
			last = s
			if s.Status == SubmissionStatusDone || s.Status == SubmissionStatusFailed {
				return s, nil
			}
		case wait.Err() != nil:
			return last, ended()
		default:
			return last, err
		}
		select {
		case <-wait.Done():
			return last, ended()
		case <-time.After(c.pollInterval):
		}
	}
}

// LookupReputation returns urlquery's verdict for a URL over the last 30
// days: malicious, suspicious, benign or unknown. AppliedTo says whether it
// comes from the exact URL or its host name.
func (c *Client) LookupReputation(ctx context.Context, rawURL string) (*ReputationLookup, error) {
	var out ReputationLookup
	return &out, c.call(ctx, http.MethodPost, "/reputation/lookup", nil, LookupReputationJSONBody{URL: rawURL}, &out)
}

// ExportOptions selects what ExportReputation exports.
type ExportOptions struct {
	// Timeframe is how far back: a number followed by h or d, such as
	// "7d", or "all"; empty is the API's default.
	Timeframe string
	// AsOf is the time the export is evaluated at; zero is now.
	AsOf time.Time
	// Types are the indicator types to include; empty is all.
	Types []string
}

// ExportReputation writes urlquery's reputation indicators to w as NDJSON: a
// record with kind "meta", one with kind "indicator" per indicator, and one
// with kind "complete" last. An export without the complete record is
// incomplete; discard it. It needs the reputation_export capability.
func (c *Client) ExportReputation(ctx context.Context, opts ExportOptions, w io.Writer) error {
	query := url.Values{}
	setString(query, "timeframe", opts.Timeframe)
	if !opts.AsOf.IsZero() {
		query.Set("as_of", opts.AsOf.UTC().Format(time.RFC3339))
	}
	for _, t := range opts.Types {
		query.Add("type", t)
	}
	_, err := c.download(ctx, "/reputation/export", query, w)
	if err != nil {
		return fmt.Errorf("export reputation: %w", err)
	}
	return nil
}
