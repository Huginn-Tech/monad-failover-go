// Package uptime asks the monval validator API (operated by Huginn) how the
// network sees this validator after cutover. It is advisory: every failure
// prints the URL to check later and the run continues.
package uptime

import (
	"encoding/json"
	"io"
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
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		return Report{}, false
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, 65536))
	if err != nil {
		return Report{}, false
	}
	return Parse(body)
}

// Parse reads the response body. Fields are looked up at the top level and
// inside the "uptime" object; null and absent are both "".
func Parse(body []byte) (Report, bool) {
	var top map[string]json.RawMessage
	dec := json.NewDecoder(strings.NewReader(string(body)))
	dec.UseNumber()
	if err := dec.Decode(&top); err != nil {
		return Report{}, false
	}
	if strings.TrimSpace(string(top["success"])) != "true" {
		return Report{}, false
	}
	fields := map[string]json.RawMessage{}
	for k, v := range top {
		fields[k] = v
	}
	if raw, ok := top["uptime"]; ok {
		var inner map[string]json.RawMessage
		if json.Unmarshal(raw, &inner) == nil {
			for k, v := range inner {
				fields[k] = v
			}
		}
	}
	get := func(k string) string {
		r, ok := fields[k]
		if !ok {
			return ""
		}
		s := strings.TrimSpace(string(r))
		if s == "" || s == "null" {
			return ""
		}
		if strings.HasPrefix(s, `"`) {
			var v string
			if json.Unmarshal(r, &v) != nil {
				return ""
			}
			return v
		}
		if s == "true" || s == "false" || strings.HasPrefix(s, "{") || strings.HasPrefix(s, "[") {
			return ""
		}
		return s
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
