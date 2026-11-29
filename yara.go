package urlquery

import (
	"context"
	"iter"
	"net/http"
	"net/url"
)

// YARA rules scan every new analysis; see
// https://docs.urlquery.net/docs/concepts/yara. Creating, changing, deleting,
// validating and testing count against the stricter yara_write quota.

// YARASets returns the rule sets you can see.
func (c *Client) YARASets(ctx context.Context) ([]YARASet, error) {
	var out YARASetList
	return out.Items, c.call(ctx, http.MethodGet, "/detection/yara/sets", nil, nil, &out)
}

// YARASet returns one rule set.
func (c *Client) YARASet(ctx context.Context, setID string) (*YARASet, error) {
	var out YARASet
	return &out, c.call(ctx, http.MethodGet, "/detection/yara/sets/"+escape(setID), nil, nil, &out)
}

// CreateYARASet creates a rule set.
func (c *Client) CreateYARASet(ctx context.Context, request YARASetRequest) (*YARASet, error) {
	var out YARASet
	return &out, c.call(ctx, http.MethodPost, "/detection/yara/sets", nil, request, &out)
}

// UpdateYARASet replaces a rule set's name, description and visibility.
func (c *Client) UpdateYARASet(ctx context.Context, setID string, request YARASetUpdateRequest) (*YARASet, error) {
	var out YARASet
	return &out, c.call(ctx, http.MethodPut, "/detection/yara/sets/"+escape(setID), nil, request, &out)
}

// DeleteYARASet deletes a rule set and its rules.
func (c *Client) DeleteYARASet(ctx context.Context, setID string) error {
	return c.call(ctx, http.MethodDelete, "/detection/yara/sets/"+escape(setID), nil, nil, nil)
}

// YARARules returns the rules in a set.
func (c *Client) YARARules(ctx context.Context, setID string) ([]YARARule, error) {
	var out YARARuleList
	return out.Items, c.call(ctx, http.MethodGet, "/detection/yara/sets/"+escape(setID)+"/rules", nil, nil, &out)
}

// YARARule returns a rule with its source.
func (c *Client) YARARule(ctx context.Context, ruleID string) (*YARARule, error) {
	var out YARARule
	return &out, c.call(ctx, http.MethodGet, "/detection/yara/rules/"+escape(ruleID), nil, nil, &out)
}

// CreateYARARule compiles and saves a rule in a set. New rules are enabled
// and scan new analyses within a few minutes; test a source first with
// TestYARA.
func (c *Client) CreateYARARule(ctx context.Context, setID string, request YARARuleRequest) (*YARARule, error) {
	var out YARARule
	return &out, c.call(ctx, http.MethodPost, "/detection/yara/sets/"+escape(setID)+"/rules", nil, request, &out)
}

// UpdateYARARule replaces a rule. The request needs Visibility and
// AlertVisibility, as on create; to keep them, copy them from YARARule. Set
// Enabled to false to switch the rule off; nil keeps its state.
func (c *Client) UpdateYARARule(ctx context.Context, ruleID string, request YARARuleRequest) (*YARARule, error) {
	var out YARARule
	return &out, c.call(ctx, http.MethodPut, "/detection/yara/rules/"+escape(ruleID), nil, request, &out)
}

// DeleteYARARule deletes a rule.
func (c *Client) DeleteYARARule(ctx context.Context, ruleID string) error {
	return c.call(ctx, http.MethodDelete, "/detection/yara/rules/"+escape(ruleID), nil, nil, nil)
}

// YARARuleStats returns a rule's matches over the last days, 1-90; zero is
// 30.
func (c *Client) YARARuleStats(ctx context.Context, ruleID string, days int) (*YARARuleStats, error) {
	query := url.Values{}
	setInt(query, "days", days)
	var out YARARuleStats
	return &out, c.call(ctx, http.MethodGet, "/detection/yara/rules/"+escape(ruleID)+"/stats", query, nil, &out)
}

// YARARuleMatches returns a page of the reports a rule matched, newest first,
// over the last days, 1-730; zero is every stored match. Hidden counts
// matches in reports you can't see.
func (c *Client) YARARuleMatches(ctx context.Context, ruleID string, days int, opts PageOptions) (*YARARuleMatchList, error) {
	query := url.Values{}
	setInt(query, "days", days)
	setInt(query, "limit", opts.Limit)
	setString(query, "cursor", opts.Cursor)
	var out YARARuleMatchList
	return &out, c.call(ctx, http.MethodGet, "/detection/yara/rules/"+escape(ruleID)+"/matches", query, nil, &out)
}

// AllYARARuleMatches yields the reports a rule matched, across pages.
func (c *Client) AllYARARuleMatches(ctx context.Context, ruleID string, days int, opts PageOptions) iter.Seq2[YARARuleMatch, error] {
	return all(ctx, opts, func(ctx context.Context, opts PageOptions) ([]YARARuleMatch, cursorPage, error) {
		p, err := c.YARARuleMatches(ctx, ruleID, days, opts)
		if err != nil {
			return nil, cursorPage{}, err
		}
		return p.Items, cursorPage{p.Page.HasMore, p.Page.NextCursor}, nil
	})
}

// ValidateYARA compiles a source without saving it. A source that doesn't
// compile is not an error: Valid is false and Diagnostics say why.
func (c *Client) ValidateYARA(ctx context.Context, source string) (*YARAValidation, error) {
	var out YARAValidation
	return &out, c.call(ctx, http.MethodPost, "/detection/yara/validate", nil, YARAValidateRequest{Content: source}, &out)
}

// TestYARA runs a source against a report you can read, without saving it:
// its final DOM, scripts and stored response bodies.
func (c *Client) TestYARA(ctx context.Context, source, reportID string) (*YARAReportTest, error) {
	var out YARAReportTest
	return &out, c.call(ctx, http.MethodPost, "/detection/yara/test", nil, YARATestRequest{Content: source, ReportID: reportID}, &out)
}
