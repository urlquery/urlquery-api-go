package urlquery

import (
	"context"
	"iter"
	"net/http"
	"net/url"
	"strconv"
	"time"
)

// Host returns what urlquery has observed about a host name, or an IP address
// pages were loaded from directly: its IPs, technologies, certificates,
// cookies, headers and MIME types, and relation counts. factLimit bounds the
// entries per fact list; zero is the API's default.
func (c *Client) Host(ctx context.Context, host string, factLimit int) (*HostDetails, error) {
	query := url.Values{}
	setInt(query, "limit", factLimit)
	var out HostDetails
	return &out, c.call(ctx, http.MethodGet, "/hosts/"+escape(host), query, nil, &out)
}

// HostOrder sorts host lists: Sort is first_seen or last_seen (searches also
// take relation metrics), Order is asc or desc.
type HostOrder struct {
	Sort  string
	Order string
}

func (o HostOrder) set(query url.Values) {
	setString(query, "sort", o.Sort)
	setString(query, "order", o.Order)
}

// HostPivot selects the hosts that share one fact: set exactly one of
// Domain, IP, ASN, Country, Technology, Certificate, Cookie, Header or MIME.
type HostPivot struct {
	Domain      string // a registrable domain and its subdomains
	IP          string
	ASN         string // such as "13335"
	Country     string // a two-letter code
	Technology  string // such as "WordPress"
	Certificate string // a SHA-256, or an issuer or subject organization or common name
	Cookie      string // a cookie name
	Header      string // a response header name
	MIME        string // type/subtype

	// With Domain: false leaves out the domain itself.
	IncludeApex *bool
	// With Cookie: filter on the cookie's attributes.
	Secure, HTTPOnly, Partitioned, HostOnly, Persistent *bool
	SameSite                                            string // strict, lax, none or unspecified
	Path                                                string
}

func (p HostPivot) set(query url.Values) {
	for key, value := range map[string]string{
		"domain": p.Domain, "ip": p.IP, "asn": p.ASN, "country": p.Country, "technology": p.Technology,
		"certificate": p.Certificate, "cookie": p.Cookie, "header": p.Header, "mime": p.MIME,
		"same_site": p.SameSite, "path": p.Path,
	} {
		setString(query, key, value)
	}
	for key, value := range map[string]*bool{
		"include_apex": p.IncludeApex, "secure": p.Secure, "http_only": p.HTTPOnly,
		"partitioned": p.Partitioned, "host_only": p.HostOnly, "persistent": p.Persistent,
	} {
		if value != nil {
			query.Set(key, strconv.FormatBool(*value))
		}
	}
}

// ListHosts returns a page of the hosts that share one fact.
func (c *Client) ListHosts(ctx context.Context, pivot HostPivot, order HostOrder, opts PageOptions) (*HostPage, error) {
	query := url.Values{}
	pivot.set(query)
	order.set(query)
	setInt(query, "limit", opts.Limit)
	setString(query, "cursor", opts.Cursor)
	var out HostPage
	return &out, c.call(ctx, http.MethodGet, "/hosts", query, nil, &out)
}

// AllHosts yields the hosts that share one fact, across pages.
func (c *Client) AllHosts(ctx context.Context, pivot HostPivot, order HostOrder, opts PageOptions) iter.Seq2[HostListItem, error] {
	return all(ctx, opts, func(ctx context.Context, opts PageOptions) ([]HostListItem, cursorPage, error) {
		p, err := c.ListHosts(ctx, pivot, order, opts)
		if err != nil {
			return nil, cursorPage{}, err
		}
		return p.Items, cursorPage{p.Page.HasMore, p.Page.NextCursor}, nil
	})
}

// HostSearch finds hosts by when they were seen and by their relations.
// Relation count and ratio filters need the matching relation type:
// redirects_to, loads_from, calls or embeds. Unset numbers are nil.
type HostSearch struct {
	FirstSeenAfter, FirstSeenBefore time.Time
	LastSeenAfter, LastSeenBefore   time.Time

	IncomingRelationType                               string
	MinIncomingTotal, MaxIncomingTotal                 *int
	MinIncomingRelationCount, MaxIncomingRelationCount *int
	MinIncomingRelationRatio, MaxIncomingRelationRatio *float64
	OutgoingRelationType                               string
	MinOutgoingTotal, MaxOutgoingTotal                 *int
	MinOutgoingRelationCount, MaxOutgoingRelationCount *int
	MinOutgoingRelationRatio, MaxOutgoingRelationRatio *float64
}

func (s HostSearch) set(query url.Values) {
	for key, t := range map[string]time.Time{
		"first_seen_after": s.FirstSeenAfter, "first_seen_before": s.FirstSeenBefore,
		"last_seen_after": s.LastSeenAfter, "last_seen_before": s.LastSeenBefore,
	} {
		if !t.IsZero() {
			query.Set(key, t.UTC().Format(time.RFC3339))
		}
	}
	setString(query, "incoming_relation_type", s.IncomingRelationType)
	setString(query, "outgoing_relation_type", s.OutgoingRelationType)
	for key, n := range map[string]*int{
		"min_incoming_total": s.MinIncomingTotal, "max_incoming_total": s.MaxIncomingTotal,
		"min_incoming_relation_count": s.MinIncomingRelationCount, "max_incoming_relation_count": s.MaxIncomingRelationCount,
		"min_outgoing_total": s.MinOutgoingTotal, "max_outgoing_total": s.MaxOutgoingTotal,
		"min_outgoing_relation_count": s.MinOutgoingRelationCount, "max_outgoing_relation_count": s.MaxOutgoingRelationCount,
	} {
		if n != nil {
			query.Set(key, strconv.Itoa(*n))
		}
	}
	for key, f := range map[string]*float64{
		"min_incoming_relation_ratio": s.MinIncomingRelationRatio, "max_incoming_relation_ratio": s.MaxIncomingRelationRatio,
		"min_outgoing_relation_ratio": s.MinOutgoingRelationRatio, "max_outgoing_relation_ratio": s.MaxOutgoingRelationRatio,
	} {
		if f != nil {
			query.Set(key, strconv.FormatFloat(*f, 'f', -1, 64))
		}
	}
}

// SearchHosts returns a page of hosts matching search.
func (c *Client) SearchHosts(ctx context.Context, search HostSearch, order HostOrder, opts PageOptions) (*HostSearchPage, error) {
	query := url.Values{}
	search.set(query)
	order.set(query)
	setInt(query, "limit", opts.Limit)
	setString(query, "cursor", opts.Cursor)
	var out HostSearchPage
	return &out, c.call(ctx, http.MethodGet, "/hosts/search", query, nil, &out)
}

// AllSearchHosts yields the hosts matching search, across pages.
func (c *Client) AllSearchHosts(ctx context.Context, search HostSearch, order HostOrder, opts PageOptions) iter.Seq2[HostSearchItem, error] {
	return all(ctx, opts, func(ctx context.Context, opts PageOptions) ([]HostSearchItem, cursorPage, error) {
		p, err := c.SearchHosts(ctx, search, order, opts)
		if err != nil {
			return nil, cursorPage{}, err
		}
		return p.Items, cursorPage{p.Page.HasMore, p.Page.NextCursor}, nil
	})
}

// RelationFilter selects relations. Type is redirects_to, loads_from, calls
// or embeds; empty is all. For one host's relations, Direction is incoming,
// outgoing or both; across hosts, Source and Target narrow them.
type RelationFilter struct {
	Type      string
	Direction string
	Source    string
	Target    string
}

// HostRelations returns a page of one host's relations.
func (c *Client) HostRelations(ctx context.Context, host string, filter RelationFilter, order HostOrder, opts PageOptions) (*RelationPage, error) {
	query := url.Values{}
	setString(query, "type", filter.Type)
	setString(query, "direction", filter.Direction)
	order.set(query)
	setInt(query, "limit", opts.Limit)
	setString(query, "cursor", opts.Cursor)
	var out RelationPage
	return &out, c.call(ctx, http.MethodGet, "/hosts/"+escape(host)+"/relations", query, nil, &out)
}

// Relations returns a page of relations across hosts.
func (c *Client) Relations(ctx context.Context, filter RelationFilter, order HostOrder, opts PageOptions) (*RelationPage, error) {
	query := url.Values{}
	setString(query, "type", filter.Type)
	setString(query, "source", filter.Source)
	setString(query, "target", filter.Target)
	order.set(query)
	setInt(query, "limit", opts.Limit)
	setString(query, "cursor", opts.Cursor)
	var out RelationPage
	return &out, c.call(ctx, http.MethodGet, "/hosts/relations", query, nil, &out)
}

// AllHostRelations yields one host's relations, across pages; with an empty
// host, relations across hosts.
func (c *Client) AllHostRelations(ctx context.Context, host string, filter RelationFilter, order HostOrder, opts PageOptions) iter.Seq2[Relation, error] {
	return all(ctx, opts, func(ctx context.Context, opts PageOptions) ([]Relation, cursorPage, error) {
		var p *RelationPage
		var err error
		if host == "" {
			p, err = c.Relations(ctx, filter, order, opts)
		} else {
			p, err = c.HostRelations(ctx, host, filter, order, opts)
		}
		if err != nil {
			return nil, cursorPage{}, err
		}
		return p.Items, cursorPage{p.Page.HasMore, p.Page.NextCursor}, nil
	})
}
