package fbhttp

import (
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/filebrowser/filebrowser/v2/settings"
	"github.com/filebrowser/filebrowser/v2/users"
)

// Connections remained open forever if the announced body was never sent, which
// did not take an account.
func TestAnonymousRequestsTimeOut(t *testing.T) {
	key := []byte("test-signing-key")
	perm := users.Permissions{Create: true}
	st := scopedUserStorage(t, t.TempDir(), perm, key)
	cache := newMemoryUploadCache()
	t.Cleanup(cache.Close)

	mux := http.NewServeMux()
	mux.Handle("/api/login", handle(loginHandler(time.Hour), "", st, &settings.Server{}))
	mux.Handle("/api/signup", handle(signupHandler, "", st, &settings.Server{}))
	mux.Handle("/api/tus/", handle(tusPostHandler(cache), "/api/tus", st, &settings.Server{}))
	mux.Handle("/api/upload", handle(withUser(func(_ http.ResponseWriter, r *http.Request, _ *data) (int, error) {
		body, err := io.ReadAll(r.Body)
		if string(body) != "0123456789" {
			t.Errorf("body = %q, %v", body, err)
		}
		return 0, err
	}), "", st, &settings.Server{}))
	const timeout = 300 * time.Millisecond
	ts := httptest.NewServer(limitBody(mux, timeout))
	t.Cleanup(ts.Close)

	send := func(t *testing.T, path, header, body string) net.Conn {
		t.Helper()
		conn, err := net.Dial("tcp", ts.Listener.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = conn.Close() })
		_ = conn.SetDeadline(time.Now().Add(10 * time.Second))
		if _, err := fmt.Fprintf(conn, "POST %s HTTP/1.1\r\nHost: test\r\nContent-Length: 10\r\n%s\r\n%s", path, header, body); err != nil {
			t.Fatal(err)
		}
		return conn
	}

	for _, path := range []string{"/api/login", "/api/signup", "/api/tus/file", "/missing"} {
		t.Run("anonymous"+strings.ReplaceAll(path, "/", " "), func(t *testing.T) {
			conn := send(t, path, "", "{")
			if _, err := io.ReadAll(conn); err != nil {
				t.Errorf("the connection has not been closed: %v", err)
			}
		})
	}

	t.Run("user", func(t *testing.T) {
		conn := send(t, "/api/upload", "Connection: close\r\nX-Auth: "+signToken(t, perm, key)+"\r\n", "01234")
		time.Sleep(2 * timeout)
		if _, err := io.WriteString(conn, "56789"); err != nil {
			t.Fatal(err)
		}
		if res, err := io.ReadAll(conn); err != nil || !strings.HasPrefix(string(res), "HTTP/1.1 200 ") {
			t.Errorf("response = %q, %v", res, err)
		}
	})
}
