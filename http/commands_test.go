package fbhttp

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/gorilla/websocket"

	"github.com/filebrowser/filebrowser/v2/settings"
	"github.com/filebrowser/filebrowser/v2/storage"
	"github.com/filebrowser/filebrowser/v2/users"
)

// commandsServer serves commandsHandler for the user with ID 1 of st and returns
// a function that connects to it.
func commandsServer(t *testing.T, st *storage.Storage, srv *settings.Server, key []byte) func() (*websocket.Conn, int) {
	t.Helper()

	ts := httptest.NewServer(handle(commandsHandler, "", st, srv))
	t.Cleanup(ts.Close)

	return func() (*websocket.Conn, int) {
		t.Helper()
		header := http.Header{"Cookie": {"auth=" + signToken(t, users.Permissions{}, key)}}
		conn, res, err := websocket.DefaultDialer.Dial("ws"+strings.TrimPrefix(ts.URL, "http"), header)
		if res == nil {
			t.Fatalf("failed to connect: %v", err)
		}
		_ = res.Body.Close()
		if err == nil {
			t.Cleanup(func() { _ = conn.Close() })
		}
		return conn, res.StatusCode
	}
}

// Regression for GHSA-39cx-23x9-5c8p: the command was read into memory, without
// a limit, before checking whether its sender may run commands at all.
func TestCommandsHandlerRejectsBeforeReading(t *testing.T) {
	key := []byte("test-signing-key")

	testCases := map[string]struct {
		enableExec bool
		execute    bool
		status     int
	}{
		"execution disabled": {false, true, http.StatusForbidden},
		"no permission":      {true, false, http.StatusForbidden},
		"allowed":            {true, true, http.StatusSwitchingProtocols},
	}
	for name, tc := range testCases {
		t.Run(name, func(t *testing.T) {
			root := t.TempDir()
			st := rootedUserStorage(t, users.Permissions{Execute: tc.execute}, key, "/")
			connect := commandsServer(t, st, &settings.Server{Root: root, EnableExec: tc.enableExec}, key)
			if _, status := connect(); status != tc.status {
				t.Errorf("status = %d, want %d", status, tc.status)
			}
		})
	}

	t.Run("oversized command", func(t *testing.T) {
		root := t.TempDir()
		st := rootedUserStorage(t, users.Permissions{Execute: true}, key, "/")
		conn, _ := commandsServer(t, st, &settings.Server{Root: root, EnableExec: true}, key)()

		// Padding is trimmed, so only the limit can stop this one.
		if err := conn.WriteMessage(websocket.TextMessage, []byte("nope"+strings.Repeat(" ", wsMaxCommandSize))); err != nil {
			t.Fatal(err)
		}
		if _, msg, err := conn.ReadMessage(); !websocket.IsCloseError(err, websocket.CloseMessageTooBig) {
			t.Errorf("message = %q, error = %v; want the connection to be closed", msg, err)
		}
	})
}
