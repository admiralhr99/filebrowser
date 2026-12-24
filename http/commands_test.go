package fbhttp

import (
	"bufio"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/gorilla/websocket"

	"github.com/filebrowser/filebrowser/v2/sandbox"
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

// Regression for GHSA-8c9q-7855-wfxq: with a shell in the settings, the whole
// line was handed to it after checking only its first word against the commands
// the user may run.
func TestCommandsHandlerDoesNotUseShell(t *testing.T) {
	if _, err := exec.LookPath("echo"); err != nil {
		t.Skip("no echo available")
	}

	key := []byte("test-signing-key")
	root := t.TempDir()
	st := rootedUserStorage(t, users.Permissions{Execute: true}, key, "/")
	if err := st.Settings.Save(&settings.Settings{Key: key, Shell: []string{"sh", "-c"}}); err != nil {
		t.Fatal(err)
	}
	if err := st.Users.Update(&users.User{ID: 1, Commands: []string{"echo"}}, "Commands"); err != nil {
		t.Fatal(err)
	}
	srv := &settings.Server{Root: root, EnableExec: true, DisableCommandSandbox: sandbox.Supported() != nil}
	connect := commandsServer(t, st, srv, key)

	for command, want := range map[string]string{
		`echo "a b"  c`:             "a b c",
		"echo a; touch pwned":       "a; touch pwned",
		"echo a && touch pwned":     "a && touch pwned",
		"echo a $(touch pwned)":     "a $(touch pwned)",
		"echo a > pwned":            "a > pwned",
		"touch pwned":               string(cmdNotAllowed),
		"echo;touch pwned":          string(cmdNotAllowed),
		"sh -c 'echo; touch pwned'": string(cmdNotAllowed),
	} {
		conn, _ := connect()
		if err := conn.WriteMessage(websocket.TextMessage, []byte(command)); err != nil {
			t.Fatal(err)
		}
		if _, msg, err := conn.ReadMessage(); err != nil || string(msg) != want {
			t.Errorf("%s: output = %q (%v), want %q", command, msg, err, want)
		}
		if _, err := os.Stat(filepath.Join(root, "pwned")); err == nil {
			t.Fatalf("VULNERABLE: %s ran a command that is not allowed", command)
		}
	}
}

// Regression for GHSA-hc8f-m8g5-8362 and GHSA-3q2w-42mv-cph4: a command, as well
// as any other that it starts, had access to all files of the server.
func TestCommandsHandlerConfinesCommands(t *testing.T) {
	if err := sandbox.Supported(); err != nil {
		t.Skip(err)
	}

	key := []byte("test-signing-key")
	root := t.TempDir()
	for name, content := range map[string]string{"secret": "of others", "user/own": "of the user"} {
		file := filepath.Join(root, name)
		if err := os.MkdirAll(filepath.Dir(file), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(file, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	st := rootedUserStorage(t, users.Permissions{Execute: true}, key, "/user")
	if err := st.Users.Update(&users.User{ID: 1, Commands: []string{"cat", "find", "missing"}}, "Commands"); err != nil {
		t.Fatal(err)
	}

	output := func(srv *settings.Server, command string) string {
		conn, _ := commandsServer(t, st, srv, key)()
		if err := conn.WriteMessage(websocket.TextMessage, []byte(command)); err != nil {
			t.Fatal(err)
		}
		_, msg, err := conn.ReadMessage()
		if err != nil {
			t.Fatalf("%s: %v", command, err)
		}
		return string(msg)
	}

	srv := &settings.Server{Root: root, EnableExec: true}
	for command, want := range map[string]string{
		"cat own":                        "of the user",
		"find own -exec cat {} +":        "of the user",
		"cat ../secret":                  "denied",
		"cat " + root + "/secret":        "denied",
		"find own -exec cat ../secret ;": "denied",
		"missing":                        "not found",
	} {
		if got := output(srv, command); !strings.Contains(got, want) {
			t.Errorf("%s: output = %q, want %q", command, got, want)
		}
	}

	srv = &settings.Server{Root: root, EnableExec: true, DisableCommandSandbox: true}
	if got := output(srv, "cat ../secret"); got != "of others" {
		t.Errorf("output without the sandbox = %q, want the file", got)
	}
}

// Regression for GHSA-hc8f-m8g5-8362: a command could access services that are
// only available on the server, including File Browser itself.
func TestCommandsHandlerConfinesNetwork(t *testing.T) {
	if err := sandbox.Supported(); err != nil {
		t.Skip(err)
	}
	if _, err := exec.LookPath("bash"); err != nil {
		t.Skip("no bash available")
	}

	key := []byte("test-signing-key")
	st := rootedUserStorage(t, users.Permissions{Execute: true}, key, "/")
	if err := st.Users.Update(&users.User{ID: 1, Commands: []string{"bash"}}, "Commands"); err != nil {
		t.Fatal(err)
	}
	service := httptest.NewServer(http.NotFoundHandler())
	defer service.Close()
	address := strings.Replace(service.Listener.Addr().String(), ":", "/", 1)

	for allowed, want := range map[bool]string{false: "denied", true: "connected"} {
		srv := &settings.Server{Root: t.TempDir(), EnableExec: true, AllowCommandNetwork: allowed}
		conn, _ := commandsServer(t, st, srv, key)()
		command := "bash -c 'exec 3<>/dev/tcp/" + address + " && echo connected'"
		if err := conn.WriteMessage(websocket.TextMessage, []byte(command)); err != nil {
			t.Fatal(err)
		}
		if _, msg, err := conn.ReadMessage(); err != nil || !strings.Contains(string(msg), want) {
			t.Errorf("allowed = %t: output = %q, %v; want %q", allowed, msg, err, want)
		}
	}
}

// startScript runs a shell script as a command of a user.
func startScript(t *testing.T, script string) *websocket.Conn {
	t.Helper()
	if _, err := exec.LookPath("sh"); err != nil {
		t.Skip("no sh available")
	}

	key := []byte("test-signing-key")
	root := t.TempDir()
	if err := os.WriteFile(filepath.Join(root, "script"), []byte(script), 0o600); err != nil {
		t.Fatal(err)
	}
	st := rootedUserStorage(t, users.Permissions{Execute: true}, key, "/")
	if err := st.Users.Update(&users.User{ID: 1, Commands: []string{"sh"}}, "Commands"); err != nil {
		t.Fatal(err)
	}
	srv := &settings.Server{Root: root, EnableExec: true, DisableCommandSandbox: sandbox.Supported() != nil}
	conn, _ := commandsServer(t, st, srv, key)()
	if err := conn.WriteMessage(websocket.TextMessage, []byte("sh script")); err != nil {
		t.Fatal(err)
	}
	_ = conn.SetReadDeadline(time.Now().Add(10 * time.Second))
	return conn
}

// The errors were only read once the output had ended. A command that wrote more
// of them than fit into a pipe before that blocked forever, and with it the
// connection and the process.
func TestCommandsHandlerReadsErrorsAndOutput(t *testing.T) {
	conn := startScript(t, "i=0; while [ $i -lt 2000 ]; do echo error-------------------------------------------------- >&2; i=$((i+1)); done; echo done")

	var last string
	lines := 0
	for ; last != "done"; lines++ {
		_, msg, err := conn.ReadMessage()
		if err != nil {
			t.Fatalf("after %d lines: %v", lines, err)
		}
		last = string(msg)
	}
	if lines != 2001 {
		t.Errorf("lines = %d, want 2001", lines)
	}
}

// Reading stopped at a line that was too long, which blocked the command forever.
func TestCommandsHandlerSplitsLongLines(t *testing.T) {
	// It does not matter which part of a character the limit is at.
	for _, prefix := range []string{"", "a", "ab"} {
		line := prefix + strings.Repeat("€", 100_000)
		conn := startScript(t, "echo '"+line+"'; echo done")
		var got string
		for {
			_, msg, err := conn.ReadMessage()
			if err != nil {
				t.Fatalf("after %d bytes: %v", len(got), err)
			}
			if string(msg) == "done" {
				break
			}
			if len(msg) > wsMaxLineSize || !utf8.Valid(msg) {
				t.Errorf("invalid message of %d bytes", len(msg))
			}
			got += string(msg)
		}
		if got != line {
			t.Errorf("got %d bytes that differ from the line of %d", len(got), len(line))
		}
	}

	// An end right at the limit must not lead to an additional, empty line.
	for size := wsMaxLineSize - 1; size <= wsMaxLineSize+1; size++ {
		s := bufio.NewScanner(strings.NewReader(strings.Repeat("a", size) + "\nb\n"))
		s.Split(scanOutput)
		var lines []int
		for s.Scan() {
			lines = append(lines, len(s.Bytes()))
		}
		want := []int{size, 1}
		if size > wsMaxLineSize {
			want = []int{wsMaxLineSize, size - wsMaxLineSize, 1}
		}
		if !slices.Equal(lines, want) {
			t.Errorf("size = %d: lines = %v, want %v", size, lines, want)
		}
	}
}

// Commands continued to run when the client was gone, which nobody was able to
// end anymore.
func TestCommandsHandlerEndsCommandsWithConnection(t *testing.T) {
	for name, script := range map[string]string{
		"silent": "sleep 1000 & echo $$ $!; sleep 1000",
		"output": "sleep 1000 & echo $$ $!; while :; do echo output; done",
		// These do not stay in the group of processes that the command is in.
		"other group":   "timeout 1000 sleep 1000 & sleep 0.2; echo $$ $!; sleep 1000",
		"other session": "setsid sleep 1000 & sleep 0.2; echo $$ $!; sleep 1000",
		// The command ends by itself, and leaves something in the background.
		"finished":               "sleep 1000 >/dev/null 2>&1 & echo $$ $!",
		"finished, other group":  "timeout 1000 sleep 1000 >/dev/null 2>&1 & sleep 0.2; echo $$ $!",
		"finished, with a child": "(setsid sh -c 'sleep 1000 & wait' & echo $!) >pid 2>/dev/null; sleep 0.2; echo $$ $(cat pid)",
	} {
		t.Run(name, func(t *testing.T) {
			if strings.Contains(script, "setsid") && sandbox.Supported() != nil {
				t.Skip("only the sandbox prevents this")
			}
			if name != "silent" && name != "output" && runtime.GOOS != "linux" {
				t.Skip("only Linux tells which processes belong to a session")
			}
			conn := startScript(t, script)
			_, msg, err := conn.ReadMessage()
			if err != nil {
				t.Fatal(err)
			}
			var pids [2]int
			if _, err := fmt.Sscan(string(msg), &pids[0], &pids[1]); err != nil {
				t.Fatalf("%q: %v", msg, err)
			}
			if strings.HasPrefix(name, "finished") {
				if _, msg, err := conn.ReadMessage(); err == nil {
					t.Fatalf("the command did not finish: %q", msg)
				}
			}
			_ = conn.Close()

			for _, pid := range pids {
				t.Cleanup(func() { _ = exec.Command("kill", "-9", strconv.Itoa(pid)).Run() })
				deadline := time.Now().Add(5 * time.Second)
				// Whoever adopts a process may not wait for it, so it can remain as a zombie.
				for state := "running"; state != "" && !strings.HasPrefix(state, "Z"); {
					if time.Now().After(deadline) {
						t.Fatalf("process %d is still there: %s", pid, state)
					}
					time.Sleep(10 * time.Millisecond)
					out, _ := exec.Command("ps", "-o", "stat=", "-p", strconv.Itoa(pid)).Output()
					state = strings.TrimSpace(string(out))
				}
			}
		})
	}
}
