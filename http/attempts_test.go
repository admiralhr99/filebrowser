package fbhttp

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/filebrowser/filebrowser/v2/share"
)

func TestAttemptLimiter(t *testing.T) {
	t.Parallel()

	// count returns how many attempts are possible before there are none left.
	count := func(l *attemptLimiter, now time.Time, account, client func(i int) string) int {
		for i := 0; ; i++ {
			if _, wait := l.take(now, account(i), client(i)); wait > 0 || i == 10_000 {
				return i
			}
		}
	}
	same := func(s string) func(int) string { return func(int) string { return s } }
	each := func(format string) func(int) string {
		return func(i int) string { return fmt.Sprintf(format, i/250, i%250) }
	}

	now := time.Now()
	testCases := map[string]struct {
		account, client func(i int) string
		want            int
	}{
		"one client, one account":        {same("a"), same("203.0.113.1"), 10},
		"one client, many accounts":      {each("%d-%d"), same("203.0.113.1"), 50},
		"many clients, one account":      {same("a"), each("203.0.%d.%d"), 100},
		"one IPv6 subnet, one account":   {same("a"), each("2001:db8::%d:%d"), 10},
		"unknown client, one account":    {same("a"), same("172.18.0.1"), 100},
		"no address, one account":        {same("a"), same("@"), 100},
		"unknown client, many accounts":  {each("%d-%d"), same("172.18.0.1"), 10_000},
		"forged internal, one account":   {same("a"), each("10.0.%d.%d"), 100},
		"many clients and many accounts": {each("%d-%d"), each("203.0.%d.%d"), 10_000},
	}
	for name, tc := range testCases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			l := &attemptLimiter{}
			if got := count(l, now, tc.account, tc.client); got != tc.want {
				t.Errorf("attempts = %d, want %d", got, tc.want)
			}
		})
	}

	t.Run("others are not locked out", func(t *testing.T) {
		t.Parallel()
		l := &attemptLimiter{}
		count(l, now, same("a"), same("203.0.113.1"))
		if _, wait := l.take(now, "a", "203.0.113.2"); wait > 0 {
			t.Error("the attempts of one client lock out another one")
		}
		if _, wait := l.take(now, "b", "203.0.113.1"); wait > 0 {
			t.Error("the attempts for one account count for another one")
		}
	})

	t.Run("attempts come back", func(t *testing.T) {
		t.Parallel()
		l := &attemptLimiter{}
		count(l, now, same("a"), same("203.0.113.1"))
		_, wait := l.take(now, "a", "203.0.113.1")
		if wait <= 0 || wait > clientAccountLimit.interval {
			t.Fatalf("wait = %v, want up to %v", wait, clientAccountLimit.interval)
		}
		if got := count(l, now.Add(wait), same("a"), same("203.0.113.1")); got != 1 {
			t.Errorf("attempts after the wait = %d, want 1", got)
		}
		if got := count(l, now.Add(24*time.Hour), same("a"), same("203.0.113.1")); got != 10 {
			t.Errorf("attempts after a day = %d, want 10", got)
		}
	})

	t.Run("right passwords do not count", func(t *testing.T) {
		t.Parallel()
		l := &attemptLimiter{}
		for i := range 1000 {
			succeeded, wait := l.take(now, "a", "203.0.113.1")
			if wait > 0 {
				t.Fatalf("no attempts left after %d right passwords", i)
			}
			succeeded()
		}
	})

	t.Run("memory is limited", func(t *testing.T) {
		t.Parallel()
		l := &attemptLimiter{}
		for i := range 2 * maxAttemptBuckets {
			l.take(now, fmt.Sprint(i), "")
		}
		if len(l.buckets) > maxAttemptBuckets {
			t.Errorf("buckets = %d, want at most %d", len(l.buckets), maxAttemptBuckets)
		}
	})
}

// Regression for GHSA-cm2r-rg7r-p7gg, of which only the length of passwords was
// fixed: they could be guessed as fast as the server is able to check them.
func TestPasswordsCannotBeGuessed(t *testing.T) {
	f := newSessionFixture(t)
	token := f.login("bob")

	hash, _, err := getSharePasswordHash(share.CreateBody{Password: "right"})
	if err != nil {
		t.Fatal(err)
	}
	link := &share.Link{Hash: "guessed", Path: "/", UserID: 2, PasswordHash: string(hash)}
	if err := f.store.Share.Save(link); err != nil {
		t.Fatal(err)
	}

	testCases := map[string]struct {
		request func(password string) *http.Request
		right   string
		wrong   int
	}{
		"login": {func(password string) *http.Request {
			// What follows must not hide the name of the user from the limit.
			body := fmt.Sprintf(`{"username":"alice","password":%q} x`, password)
			return httptest.NewRequest(http.MethodPost, "/api/login", strings.NewReader(body))
		}, testUserPassword, http.StatusForbidden},
		"current password": {func(password string) *http.Request {
			body := fmt.Sprintf(`{"what":"user","which":["password"],"current_password":%q,"data":{"id":2,"password":"another-password"}}`, password)
			r := httptest.NewRequest(http.MethodPut, "/api/users/2", strings.NewReader(body))
			r.Header.Set("X-Auth", token)
			return r
		}, testUserPassword, http.StatusBadRequest},
		"share": {func(password string) *http.Request {
			r := httptest.NewRequest(http.MethodGet, "/api/public/share/guessed", http.NoBody)
			r.Header.Set("X-SHARE-PASSWORD", password)
			return r
		}, "right", http.StatusUnauthorized},
	}
	number := 0
	for name, tc := range testCases {
		number++
		t.Run(name, func(t *testing.T) {
			do := func(password string, client int) *httptest.ResponseRecorder {
				r := tc.request(password)
				r.RemoteAddr = fmt.Sprintf("198.51.%d.%d:1", number, client)
				rec := httptest.NewRecorder()
				f.handler.ServeHTTP(rec, r)
				return rec
			}

			for i := range int(clientAccountLimit.burst) {
				if rec := do("wrong", 1); rec.Code != tc.wrong {
					t.Fatalf("attempt %d = %d, want %d; body=%q", i, rec.Code, tc.wrong, rec.Body.String())
				}
			}
			rec := do(tc.right, 1)
			if rec.Code != http.StatusTooManyRequests || rec.Header().Get("Retry-After") == "" {
				t.Errorf("VULNERABLE: status after %v attempts = %d, Retry-After = %q; want %d",
					clientAccountLimit.burst, rec.Code, rec.Header().Get("Retry-After"), http.StatusTooManyRequests)
			}
			if rec := do(tc.right, 2); rec.Code != http.StatusOK {
				t.Errorf("right password from another address = %d, want 200; body=%q", rec.Code, rec.Body.String())
			}
		})
	}
}
