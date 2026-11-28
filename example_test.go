package urlquery_test

import (
	"context"
	"fmt"
	"log"
	"os"
	"time"

	urlquery "github.com/urlquery/urlquery-api-go"
)

// Analyze a URL as a restricted report, wait for it, and read its alerts.
func Example() {
	ctx := context.Background()
	c := urlquery.New(os.Getenv("URLQUERY_APIKEY"))

	access := urlquery.SubmissionRequestAccessRestricted
	s, err := c.Submit(ctx, urlquery.SubmissionRequest{URL: "https://example.com/login", Access: &access})
	if err != nil {
		log.Fatal(err)
	}
	if s, err = c.WaitForSubmission(ctx, s.QueueID, 5*time.Minute); err != nil {
		log.Fatal(err)
	}
	if s.Status != urlquery.SubmissionStatusDone {
		log.Fatalf("analysis %s", s.Status)
	}
	r, err := c.ReportOverview(ctx, s.ReportID)
	if err != nil {
		log.Fatal(err)
	}
	for _, alert := range r.Detection.URLQuery {
		fmt.Println(alert.Severity, alert.Alert)
	}
}

// Find every report that loaded the same script.
func ExampleClient_AllSearchResults() {
	ctx := context.Background()
	c := urlquery.New(os.Getenv("URLQUERY_APIKEY"))
	for r, err := range c.AllSearchResults(ctx, "javascript.script.sha256:<sha256>", urlquery.SearchOptions{}) {
		if err != nil {
			log.Fatal(err)
		}
		fmt.Println(r.ReportID, r.URL.Addr)
	}
}

// See what changed between two scans of a page.
func ExampleClient_CompareReports() {
	ctx := context.Background()
	c := urlquery.New(os.Getenv("URLQUERY_APIKEY"))
	cmp, err := c.CompareReports(ctx, "<earlier_report_id>", "<report_id>")
	if err != nil {
		log.Fatal(err)
	}
	for _, r := range cmp.Resources {
		fmt.Println(r.Kind, r.Type, r.URL)
	}
}
