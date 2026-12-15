package netinfo

import (
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestValidIPv4(t *testing.T) {
	for _, tc := range []struct {
		in string
		ok bool
	}{
		{"203.0.113.7", true}, {"0.0.0.0", true}, {"255.255.255.255", true}, {"010.1.1.1", true},
		{"256.1.1.1", false}, {"1.2.3", false}, {"1.2.3.4.5", false}, {"a.b.c.d", false},
		{"", false}, {"203.0.113.7\n", false}, {"::1", false}, {"1.2.3.-4", false},
	} {
		if got := ValidIPv4(tc.in); got != tc.ok {
			t.Errorf("ValidIPv4(%q) = %v, want %v", tc.in, got, tc.ok)
		}
	}
}

func TestValidPort(t *testing.T) {
	for _, tc := range []struct {
		in string
		ok bool
	}{
		{"1", true}, {"8000", true}, {"65535", true},
		{"0", false}, {"65536", false}, {"", false}, {"80a", false}, {"-1", false}, {"123456", false},
	} {
		if got := ValidPort(tc.in); got != tc.ok {
			t.Errorf("ValidPort(%q) = %v, want %v", tc.in, got, tc.ok)
		}
	}
}

func TestDetectPublicIPv4(t *testing.T) {
	serve := func(status int, body string) *httptest.Server {
		return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(status)
			_, _ = w.Write([]byte(body))
		}))
	}
	for _, tc := range []struct {
		status int
		body   string
		want   string
	}{
		{200, "203.0.113.7", "203.0.113.7"},
		{200, "203.0.113.7\n", "203.0.113.7"},
		{200, "<html>blocked</html>", ""},
		{200, "", ""},
		{500, "203.0.113.7", ""},
		{200, "2001:db8::1", ""},
	} {
		s := serve(tc.status, tc.body)
		got := DetectPublicIPv4(s.URL)
		s.Close()
		if got != tc.want {
			t.Errorf("status %d body %q: got %q want %q", tc.status, tc.body, got, tc.want)
		}
	}
	if got := DetectPublicIPv4("http://127.0.0.1:1/"); got != "" {
		t.Errorf("unreachable endpoint: got %q", got)
	}
}

// A service that answers a Go client with a web page is left out and the
// others decide; the root of ifconfig.me does exactly that.
func TestDetectPublicIPv4SkipsHTMLAndFallsBack(t *testing.T) {
	html := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		_, _ = w.Write([]byte("<!DOCTYPE html><html><body>203.0.113.9</body></html>"))
	}))
	defer html.Close()
	plain := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("User-Agent") != "monad-failover" {
			http.Error(w, "unexpected agent", http.StatusBadRequest)
			return
		}
		_, _ = w.Write([]byte("203.0.113.9\n"))
	}))
	defer plain.Close()
	if got := DetectPublicIPv4(html.URL, plain.URL); got != "203.0.113.9" {
		t.Fatalf("got %q", got)
	}
	if got := DetectPublicIPv4(html.URL); got != "" {
		t.Fatalf("HTML accepted: %q", got)
	}
}

func ipService(t *testing.T, body string) string {
	t.Helper()
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(body))
	}))
	t.Cleanup(s.Close)
	return s.URL
}

// The detected address is the one that gets signed, so no single service
// decides it: every service is asked, an answer that is not a global
// address is left out, and answers that contradict each other are no
// detection at all.
func TestDetectPublicIPv4NeedsAgreement(t *testing.T) {
	a, same, b := ipService(t, "203.0.113.7\n"), ipService(t, "203.0.113.7"), ipService(t, "198.51.100.9\n")
	private, loopback, down := ipService(t, "10.0.0.5\n"), ipService(t, "127.0.0.1"), "http://127.0.0.1:1/"
	for _, tc := range []struct {
		name string
		urls []string
		want string
	}{
		{"all agree", []string{a, same, a}, "203.0.113.7"},
		{"two disagree", []string{a, b}, ""},
		{"one of three disagrees", []string{a, same, b}, ""},
		{"private answer left out", []string{private, a}, "203.0.113.7"},
		{"loopback answer left out", []string{a, loopback}, "203.0.113.7"},
		{"only a private answer", []string{private}, ""},
		{"unreachable service left out", []string{down, a}, "203.0.113.7"},
		{"single service", []string{b}, "198.51.100.9"},
		{"no service", nil, ""},
	} {
		if got := DetectPublicIPv4(tc.urls...); got != tc.want {
			t.Errorf("%s: got %q want %q", tc.name, got, tc.want)
		}
	}

	ip, note := DetectPublicIPv4Note(a, b)
	if ip != "" || note != "The services asked reported different addresses: 198.51.100.9, 203.0.113.7." {
		t.Errorf("disagreement: ip=%q note=%q", ip, note)
	}
	if ip, note := DetectPublicIPv4Note(a, private, down); ip != "203.0.113.7" || note != "" {
		t.Errorf("agreement: ip=%q note=%q", ip, note)
	}
	if ip, note := DetectPublicIPv4Note(down); ip != "" || note != "" {
		t.Errorf("no answer: ip=%q note=%q", ip, note)
	}
}

// What counts as global decides which answers detection keeps. The
// documentation ranges the test suite uses are global here.
func TestGlobalIPv4(t *testing.T) {
	for _, tc := range []struct {
		in string
		ok bool
	}{
		{"203.0.113.7", true}, {"198.51.100.9", true}, {"8.8.8.8", true}, {"100.64.0.1", true},
		{"10.0.0.5", false}, {"172.16.0.1", false}, {"192.168.1.1", false}, {"127.0.0.1", false},
		{"169.254.1.1", false}, {"224.0.0.1", false}, {"0.0.0.0", false}, {"255.255.255.255", false},
		{"010.1.1.1", false}, {"256.1.1.1", false}, {"", false}, {"2001:db8::1", false},
	} {
		if got := GlobalIPv4(tc.in); got != tc.ok {
			t.Errorf("GlobalIPv4(%q) = %v, want %v", tc.in, got, tc.ok)
		}
	}
}
