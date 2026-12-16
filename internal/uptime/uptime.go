// Package uptime asks the monval validator API (operated by Huginn) how the
// network sees this validator after cutover. It is advisory: every failure
// prints the URL to check later and the run continues.
package uptime

import (
	"encoding/json"
	"maps"
	"regexp"
	"strings"
	"time"

	"github.com/s0urledd/monad-failover-go/internal/netinfo"
	"github.com/s0urledd/monad-failover-go/internal/ui"
)

// Report is the subset of the response the tool shows. Empty strings mean
// the field was missing or null.
type Report struct {
	Name          string
	Status        string
	UptimePercent string
	Finalized     string
	Timeout       string
	LastRound     string
}

// URL builds the per-validator endpoint.
func URL(base, secpPub string) string { return base + "/" + secpPub }

// Fetch returns the report and true, or false when the API is unreachable,
// returned an error, or did not report success.
func Fetch(url string) (Report, bool) {
	resp, err := netinfo.Client(30 * time.Second).Get(url)
	if err != nil {
		return Report{}, false
	}
	body, err := netinfo.ReadBody(resp, 64*1024)
	if err != nil {
		return Report{}, false
	}
	return Parse(body)
}

// Parse reads the response body. Fields are looked up inside the "uptime"
// object and at the top level; null and absent are both "".
func Parse(body []byte) (Report, bool) {
	var fields, inner map[string]json.RawMessage
	if json.Unmarshal(body, &fields) != nil || strings.TrimSpace(string(fields["success"])) != "true" {
		return Report{}, false
	}
	if json.Unmarshal(fields["uptime"], &inner) == nil {
		maps.Copy(fields, inner)
	}
	// get is a string or the digits of a number; anything else is "".
	get := func(k string) string {
		var text string
		if json.Unmarshal(fields[k], &text) == nil {
			return text
		}
		var n json.Number
		if json.Unmarshal(fields[k], &n) != nil {
			return ""
		}
		return n.String()
	}
	// Every field is shown to the operator as it is. Text is made printable
	// and short; a figure that does not look like one is dropped.
	number := func(k string, re *regexp.Regexp) string {
		if v := get(k); re.MatchString(v) {
			return v
		}
		return ""
	}
	return Report{
		Name:          ui.Printable(get("validator_name")),
		Status:        ui.PrintableN(get("status"), 32),
		UptimePercent: number("uptime_percent", percentRe),
		Finalized:     number("finalized_count", countRe),
		Timeout:       number("timeout_count", countRe),
		LastRound:     number("last_round", countRe),
	}, true
}

// What a figure in the response may look like: a count is digits, the
// percentage digits with at most one decimal point.
var (
	countRe   = regexp.MustCompile(`^[0-9]{1,20}$`)
	percentRe = regexp.MustCompile(`^[0-9]{1,3}(\.[0-9]{1,17})?$`)
)
