package urlquery

import (
	"context"
	"iter"
)

// PageOptions pages through a cursor-paged list. A page can hold fewer items
// than Limit, or none, while more remain; follow NextCursor until HasMore is
// false, or use the matching All method, which does that for you.
type PageOptions struct {
	// Limit is the most items per page; zero is the API's default.
	Limit int
	// Cursor is the NextCursor of the previous page; empty for the first.
	Cursor string
}

// cursorPage is what the iterators need of a page.
type cursorPage struct {
	hasMore bool
	next    *string
}

// all yields every item of a cursor-paged list, fetching pages as needed.
// It stops at the first error, which it yields with a zero item.
func all[T any](ctx context.Context, opts PageOptions, fetch func(ctx context.Context, opts PageOptions) ([]T, cursorPage, error)) iter.Seq2[T, error] {
	return func(yield func(T, error) bool) {
		for {
			items, page, err := fetch(ctx, opts)
			if err != nil {
				var zero T
				yield(zero, err)
				return
			}
			for _, item := range items {
				if !yield(item, nil) {
					return
				}
			}
			if !page.hasMore || page.next == nil || *page.next == "" || *page.next == opts.Cursor {
				return
			}
			opts.Cursor = *page.next
		}
	}
}
