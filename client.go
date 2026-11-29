package urlquery

import (
	"bytes"
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"runtime/debug"
	"strconv"
	"strings"
	"time"
)

const (
	// DefaultBaseURL is the address of the urlquery API.
	DefaultBaseURL = "https://api.urlquery.net"

	apiPrefix = "/public/v2"
	module    = "github.com/urlquery/urlquery-api-go"

	// maxJSONBytes bounds JSON responses; full reports are the largest.
	maxJSONBytes int64 = 64 << 20
)

// Client calls the urlquery v2 API with one API key. It is safe for
// concurrent use.
type Client struct {
	baseURL      string
	apiKey       string
	userAgent    string
	http         *http.Client
	maxRetryWait time.Duration
	pollInterval time.Duration
}

// Option configures a Client.
type Option func(*Client)

// WithBaseURL sets the API address, without the /public/v2 prefix.
func WithBaseURL(base string) Option {
	return func(c *Client) {
		if base != "" {
			c.baseURL = strings.TrimRight(base, "/")
		}
	}
}

// WithHTTPClient replaces the HTTP client, for example to set a proxy or a
// timeout. Requests are bounded by their context either way.
func WithHTTPClient(client *http.Client) Option {
	return func(c *Client) { c.http = client }
}

// WithUserAgent puts product, such as "my-tool/1.2", in front of the
// User-Agent, which also names this library and its version.
func WithUserAgent(product string) Option {
	return func(c *Client) {
		if product != "" {
			c.userAgent = product + " " + c.userAgent
		}
	}
}

// WithMaxRetryWait sets how long a call waits, in all, for a rate limit to
// pass before it returns the 429 error; the default is two minutes. Zero
// turns retries off.
func WithMaxRetryWait(d time.Duration) Option {
	return func(c *Client) { c.maxRetryWait = d }
}

// New returns a client that sends apiKey as x-apikey. Get a key from your
// urlquery.net account.
func New(apiKey string, opts ...Option) *Client {
	c := &Client{
		baseURL:      DefaultBaseURL,
		apiKey:       apiKey,
		userAgent:    "urlquery-api-go/" + libraryVersion() + " (+https://urlquery.net)",
		maxRetryWait: 2 * time.Minute,
		pollInterval: 5 * time.Second,
		http:         &http.Client{Transport: defaultTransport()},
	}
	for _, opt := range opts {
		opt(c)
	}
	return c
}

// libraryVersion is this module's version as the program was built with it.
func libraryVersion() string {
	if info, ok := debug.ReadBuildInfo(); ok {
		for _, dep := range info.Deps {
			if dep.Path == module {
				return strings.TrimPrefix(dep.Version, "v")
			}
		}
	}
	return "dev"
}

// APIError is an error answer from the API. Code is the stable error code,
// such as NOT_FOUND or RATE_LIMIT_EXCEEDED; see
// https://docs.urlquery.net/docs/api/overview#errors. It is empty when the
// answer was not the API's error envelope, for example from a proxy.
type APIError struct {
	StatusCode int    `json:"http_code"`
	Code       string `json:"error"`
	Message    string `json:"message"`
	// RetryAfter is how long to wait before retrying, from a 429's
	// Retry-After header; zero when the answer had none.
	RetryAfter time.Duration `json:"-"`
}

func (e *APIError) Error() string {
	code := cmp.Or(e.Code, http.StatusText(e.StatusCode))
	msg := fmt.Sprintf("urlquery: %d %s", e.StatusCode, code)
	if e.Message != "" {
		msg += ": " + e.Message
	}
	return msg
}

// IsNotFound reports whether err is the API's 404: the resource doesn't
// exist, or the API key can't see it.
func IsNotFound(err error) bool {
	var apiErr *APIError
	return errors.As(err, &apiErr) && apiErr.StatusCode == http.StatusNotFound
}

// ErrInvalidResponse is an answer that is not a valid v2 response.
var ErrInvalidResponse = errors.New("urlquery: invalid API response")

type envelope struct {
	Success bool            `json:"success"`
	Data    json.RawMessage `json:"data"`
	Error   *APIError       `json:"error"`
}

// call makes a JSON request and decodes the data of the answer into out,
// unless out is nil.
func (c *Client) call(ctx context.Context, method, path string, query url.Values, body, out any) error {
	var payload []byte
	if body != nil {
		var err error
		if payload, err = json.Marshal(body); err != nil {
			return fmt.Errorf("urlquery: encode request: %w", err)
		}
	}
	resp, err := c.do(ctx, method, withQuery(path, query), payload, "application/json")
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(io.LimitReader(resp.Body, maxJSONBytes+1))
	if err != nil {
		return fmt.Errorf("urlquery: read response: %w", err)
	}
	if int64(len(data)) > maxJSONBytes {
		return fmt.Errorf("%w: larger than %d bytes", ErrInvalidResponse, maxJSONBytes)
	}
	var reply envelope
	if err := json.Unmarshal(data, &reply); err != nil || !reply.Success || len(reply.Data) == 0 {
		return fmt.Errorf("%w: no success envelope", ErrInvalidResponse)
	}
	if out == nil {
		return nil
	}
	if err := json.Unmarshal(reply.Data, out); err != nil {
		return fmt.Errorf("%w: %v", ErrInvalidResponse, err)
	}
	return nil
}

// download copies a binary or streamed answer to w and returns its
// Content-Type.
func (c *Client) download(ctx context.Context, path string, query url.Values, w io.Writer) (string, error) {
	resp, err := c.do(ctx, http.MethodGet, withQuery(path, query), nil, "*/*")
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	if _, err := io.Copy(w, resp.Body); err != nil {
		return "", fmt.Errorf("urlquery: read response: %w", err)
	}
	return resp.Header.Get("Content-Type"), nil
}

// do sends a request and returns a successful answer, retrying while it
// can: a rate-limit answer (429, or 503 RATE_LIMIT_UNAVAILABLE) is given
// before the request is processed, so any request is retried after its
// Retry-After; a GET is also retried after a server error or a network
// failure, as it changes nothing. All waiting together is bounded by
// WithMaxRetryWait.
func (c *Client) do(ctx context.Context, method, path string, body []byte, accept string) (*http.Response, error) {
	if err := checkPath(path); err != nil {
		return nil, err
	}
	var waited time.Duration
	for attempt := 1; ; attempt++ {
		resp, err := c.send(ctx, method, path, body, accept)
		if err == nil && resp.StatusCode >= 200 && resp.StatusCode <= 299 {
			return resp, nil
		}
		if err == nil {
			data, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
			resp.Body.Close()
			err = statusError(resp, data)
		}
		delay, retry := c.retryDelay(method, err, attempt)
		if !retry || ctx.Err() != nil || waited+delay > c.maxRetryWait {
			return nil, err
		}
		waited += delay
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-time.After(delay):
		}
	}
}

// retryDelay says whether a failed request can be repeated, and after how
// long.
func (c *Client) retryDelay(method string, err error, attempt int) (time.Duration, bool) {
	var apiErr *APIError
	if errors.As(err, &apiErr) {
		if apiErr.StatusCode == http.StatusTooManyRequests ||
			(apiErr.StatusCode == http.StatusServiceUnavailable && apiErr.Code == "RATE_LIMIT_UNAVAILABLE") {
			return cmp.Or(apiErr.RetryAfter, 10*time.Second), true
		}
		if method != http.MethodGet || apiErr.StatusCode < 500 || attempt >= 4 {
			return 0, false
		}
	} else if method != http.MethodGet || attempt >= 4 {
		return 0, false
	}
	// Server errors and network failures: 1, 2 and 4 seconds.
	return time.Duration(1<<(attempt-1)) * time.Second, true
}

func (c *Client) send(ctx context.Context, method, path string, body []byte, accept string) (*http.Response, error) {
	var reader io.Reader
	if body != nil {
		reader = bytes.NewReader(body)
	}
	req, err := http.NewRequestWithContext(ctx, method, c.baseURL+apiPrefix+path, reader)
	if err != nil {
		return nil, fmt.Errorf("urlquery: create request: %w", err)
	}
	req.Header.Set("x-apikey", c.apiKey)
	req.Header.Set("User-Agent", c.userAgent)
	req.Header.Set("Accept", accept)
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := c.http.Do(req)
	if err != nil {
		return nil, fmt.Errorf("urlquery: %s %s: %w", method, apiPrefix+path, err)
	}
	return resp, nil
}

// statusError turns a non-2xx answer into an APIError, with the code and
// message of the v2 error envelope when there is one.
func statusError(resp *http.Response, body []byte) error {
	apiErr := &APIError{StatusCode: resp.StatusCode}
	if seconds, err := strconv.Atoi(resp.Header.Get("Retry-After")); err == nil && seconds >= 0 {
		apiErr.RetryAfter = time.Duration(max(seconds, 1)) * time.Second
	}
	var reply envelope
	if json.Unmarshal(body, &reply) == nil && reply.Error != nil {
		apiErr.Code = reply.Error.Code
		apiErr.Message = strings.Join(strings.Fields(reply.Error.Message), " ")
	}
	return apiErr
}

func withQuery(path string, query url.Values) string {
	if len(query) == 0 {
		return path
	}
	return path + "?" + query.Encode()
}

func setString(query url.Values, key, value string) {
	if value != "" {
		query.Set(key, value)
	}
}

func setInt(query url.Values, key string, value int) {
	if value > 0 {
		query.Set(key, strconv.Itoa(value))
	}
}

// defaultTransport is Go's default transport, with its proxy settings and
// dial, TLS handshake and idle connection timeouts, plus a bound on the wait
// for response headers. Downloads and exports can be large, so the body is
// not bounded; callers bound the rest with a context.
func defaultTransport() *http.Transport {
	t := http.DefaultTransport.(*http.Transport).Clone()
	t.ResponseHeaderTimeout = 2 * time.Minute
	return t
}

// escape escapes an ID or host name for a path, so that a value, such as a
// host name taken from a report, can't reach another endpoint.
func escape(segment string) string { return url.PathEscape(segment) }

// checkPath refuses a path with an empty, "." or ".." segment: an ID or host
// name that is empty or a dot segment, which a proxy or server may resolve to
// another endpoint. Escaping leaves dots alone.
func checkPath(path string) error {
	path, _, _ = strings.Cut(path, "?")
	for _, segment := range strings.Split(strings.TrimPrefix(path, "/"), "/") {
		if segment == "" || segment == "." || segment == ".." {
			return fmt.Errorf("urlquery: %s: an ID or host name is empty, \".\" or \"..\"", path)
		}
	}
	return nil
}
