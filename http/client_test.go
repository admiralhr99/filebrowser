package fbhttp

import (
	"bytes"
	"errors"
	"log"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"

	"github.com/filebrowser/filebrowser/v2/settings"
	"github.com/filebrowser/filebrowser/v2/users"
)

func TestClientIP(t *testing.T) {
	t.Parallel()

	testCases := map[string]struct {
		remote    string
		forwarded []string
		realIP    string
		want      string
	}{
		"direct":                           {"203.0.113.1:1", nil, "", "203.0.113.1"},
		"direct with forged headers":       {"203.0.113.1:1", []string{"198.51.100.7"}, "198.51.100.7", "203.0.113.1"},
		"direct IPv6":                      {"[2001:db8::1]:1", nil, "", "2001:db8::1"},
		"internal":                         {"192.168.1.5:1", nil, "", "192.168.1.5"},
		"mapped":                           {"[::ffff:192.168.1.5]:1", nil, "", "192.168.1.5"},
		"proxy":                            {"172.18.0.2:1", []string{"203.0.113.1"}, "", "203.0.113.1"},
		"proxy with a forged entry":        {"172.18.0.2:1", []string{"198.51.100.7, 203.0.113.1"}, "", "203.0.113.1"},
		"proxy with a forged header":       {"172.18.0.2:1", []string{"198.51.100.7", "203.0.113.1"}, "", "203.0.113.1"},
		"two proxies":                      {"172.18.0.2:1", []string{"198.51.100.7, 203.0.113.1, 10.0.0.3"}, "", "203.0.113.1"},
		"proxy with an internal client":    {"172.18.0.2:1", []string{"192.168.1.5"}, "", "192.168.1.5"},
		"proxy that only sends the client": {"127.0.0.1:1", nil, "203.0.113.1", "203.0.113.1"},
		"not an address":                   {"127.0.0.1:1", []string{"203.0.113.1, x"}, "1.2.3.4 x", "127.0.0.1"},
		"Unix socket":                      {"@", []string{"203.0.113.1"}, "", "203.0.113.1"},
		"Unix socket without a proxy":      {"@", nil, "", "@"},
		"no address":                       {"", nil, "", "-"},
	}
	for name, tc := range testCases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			r := httptest.NewRequest(http.MethodGet, "/", http.NoBody)
			r.RemoteAddr = tc.remote
			r.Header["X-Forwarded-For"] = tc.forwarded
			r.Header.Set("X-Real-Ip", tc.realIP)
			if got := clientIP(r); got != tc.want {
				t.Errorf("clientIP() = %q, want %q", got, tc.want)
			}
		})
	}
}

// The path was logged as it was decoded, so that anyone was able to add lines to
// the log. With the documented configuration, Fail2ban then bans any address.
func TestLogCannotBeForged(t *testing.T) {
	st := rootedUserStorage(t, users.Permissions{}, []byte("test-signing-key"))
	fail := func(_ http.ResponseWriter, _ *http.Request, _ *data) (int, error) {
		return http.StatusNotFound, errors.New("open a\n/api/login: 403 198.51.100.7 x: no such file")
	}

	var out bytes.Buffer
	log.SetOutput(&out)
	defer log.SetOutput(os.Stderr)

	r := httptest.NewRequest(http.MethodGet, "/a%0A2026/12/24%2000:00:00%20/api/login:%20403%20198.51.100.7%20x", http.NoBody)
	r.RemoteAddr = "203.0.113.1:1"
	r.Header.Set("X-Forwarded-For", "198.51.100.7")
	handle(fail, "", st, &settings.Server{}).ServeHTTP(httptest.NewRecorder(), r)

	got := out.String()
	if strings.Count(got, "\n") != 1 {
		t.Errorf("VULNERABLE: one request logged several lines:\n%s", got)
	}
	if i := strings.Index(got, "198.51.100.7"); i >= 0 && i < strings.Index(got, " 203.0.113.1 ") && strings.Contains(got[:i], "login: 403 ") {
		t.Errorf("VULNERABLE: the path looks like a failed login of someone else:\n%s", got)
	}
	if !strings.Contains(got, ": 404 203.0.113.1 open a") {
		t.Errorf("unexpected line: %s", got)
	}
}
