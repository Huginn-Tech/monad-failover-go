// Package netinfo validates addresses and ports and detects the host's public
// IPv4 address.
package netinfo

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
)

var ipv4Re = regexp.MustCompile(`^([0-9]{1,3})\.([0-9]{1,3})\.([0-9]{1,3})\.([0-9]{1,3})$`)

// ValidIPv4 reports whether s is a dotted-quad IPv4 address with every octet
// in range. Leading zeros are read as decimal.
func ValidIPv4(s string) bool {
	m := ipv4Re.FindStringSubmatch(s)
	if m == nil {
		return false
	}
	for _, o := range m[1:] {
		n, err := strconv.Atoi(o)
		if err != nil || n > 255 {
			return false
		}
	}
	return true
}

// GlobalIPv4 reports whether s is a valid IPv4 address that peers on the
// public internet could reach: not unspecified, loopback, link-local,
// multicast, broadcast or private (10/8, 172.16/12, 192.168/16). Other
// special ranges (shared address space 100.64/10, documentation, 240/4)
// are not told apart from public ones. It filters what a detection service
// answers and is the check for a value given by hand.
func GlobalIPv4(s string) bool {
	if !ValidIPv4(s) {
		return false
	}
	ip := net.ParseIP(s)
	return ip != nil && ip.IsGlobalUnicast() && !ip.IsPrivate()
}

var portRe = regexp.MustCompile(`^[0-9]{1,5}$`)

// ValidPort reports whether s is a decimal port in 1..65535.
func ValidPort(s string) bool {
	if !portRe.MatchString(s) {
		return false
	}
	n, err := strconv.Atoi(s)
	return err == nil && n >= 1 && n <= 65535
}

// DefaultIPURLs are the services asked for the public IPv4 address. All of
// them are asked and those that answer must agree. Plain-text endpoints
// only: the root of ifconfig.me answers a Go client with an HTML page, its
// /ip path with the address.
var DefaultIPURLs = []string{"https://ifconfig.me/ip", "https://api.ipify.org", "https://icanhazip.com"}

// Client is an HTTP client restricted to IPv4: 10 s to connect, total as
// given. A request that began over https is not followed to another scheme.
func Client(total time.Duration) *http.Client {
	d := &net.Dialer{Timeout: 10 * time.Second}
	return &http.Client{
		Timeout: total,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if len(via) >= 10 {
				return errors.New("stopped after 10 redirects")
			}
			if via[0].URL.Scheme == "https" && req.URL.Scheme != "https" {
				return errors.New("redirect leaves https")
			}
			return nil
		},
		Transport: &http.Transport{
			DialContext: func(ctx context.Context, _, addr string) (net.Conn, error) {
				return d.DialContext(ctx, "tcp4", addr)
			},
			Proxy: http.ProxyFromEnvironment,
		},
	}
}

// ReadBody returns the body of resp, cut at limit bytes, and closes it. Any
// status outside 2xx is an error.
func ReadBody(resp *http.Response, limit int64) ([]byte, error) {
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		return nil, fmt.Errorf("HTTP %d", resp.StatusCode)
	}
	return io.ReadAll(io.LimitReader(resp.Body, limit))
}

// DetectPublicIPv4 asks every url and returns the address they report. The
// address ends up in the signed name record, so no single service decides
// it: an answer that is not a global IPv4 address is left out, and when the
// remaining answers name different addresses the result is "", exactly as
// if no service had answered. Any failure yields "".
func DetectPublicIPv4(urls ...string) string {
	ip, _ := DetectPublicIPv4Note(urls...)
	return ip
}

// DetectPublicIPv4Note is DetectPublicIPv4 with a line for the operator
// when the result is empty because the services contradicted each other.
func DetectPublicIPv4Note(urls ...string) (ip, note string) {
	// All at once, so the wait is that of the slowest service, not the sum.
	client := Client(20 * time.Second)
	answers := make(chan string, len(urls))
	for _, url := range urls {
		go func() { answers <- fetchIPv4(client, url) }()
	}
	var found []string
	for range urls {
		if a := <-answers; a != "" && !slices.Contains(found, a) {
			found = append(found, a)
		}
	}
	switch len(found) {
	case 0:
		return "", ""
	case 1:
		return found[0], ""
	}
	slices.Sort(found)
	return "", "The services asked reported different addresses: " + strings.Join(found, ", ") + "."
}

// fetchIPv4 is one service's answer, "" unless it is a global IPv4 address.
func fetchIPv4(client *http.Client, url string) string {
	req, err := http.NewRequest(http.MethodGet, url, nil)
	if err != nil {
		return ""
	}
	req.Header.Set("User-Agent", "monad-failover")
	req.Header.Set("Accept", "text/plain")
	resp, err := client.Do(req)
	if err != nil {
		return ""
	}
	b, err := ReadBody(resp, 64)
	if err != nil {
		return ""
	}
	ip := strings.TrimSpace(string(b))
	if !GlobalIPv4(ip) {
		return ""
	}
	return ip
}
