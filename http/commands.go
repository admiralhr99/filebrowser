package fbhttp

import (
	"bufio"
	"io"
	"log"
	"net/http"
	"os/exec"
	"slices"
	"strings"
	"time"

	"github.com/gorilla/websocket"

	"github.com/filebrowser/filebrowser/v2/runner"
	"github.com/filebrowser/filebrowser/v2/sandbox"
)

const (
	WSWriteDeadline = 10 * time.Second

	// wsMaxCommandSize is the size of the largest command that is accepted. The
	// message is buffered in memory, without a limit by default.
	wsMaxCommandSize = 64 << 10 // 64 KB
)

var upgrader = websocket.Upgrader{
	ReadBufferSize:  1024,
	WriteBufferSize: 1024,
}

var (
	cmdNotAllowed = []byte("Command not allowed.")
)

func wsErr(ws *websocket.Conn, r *http.Request, status int, err error) {
	txt := http.StatusText(status)
	if err != nil || status >= 400 {
		logRequest(r, status, err)
	}
	if err := ws.WriteControl(websocket.CloseInternalServerErr, []byte(txt), time.Now().Add(WSWriteDeadline)); err != nil {
		log.Print(err)
	}
}

var commandsHandler = withUser(func(w http.ResponseWriter, r *http.Request, d *data) (int, error) {
	// Do not even accept the connection of someone who may not run commands.
	if !d.server.EnableExec || !d.user.Perm.Execute {
		return http.StatusForbidden, nil
	}

	conn, err := upgrader.Upgrade(w, r, nil)
	if err != nil {
		return http.StatusInternalServerError, err
	}
	defer conn.Close()
	conn.SetReadLimit(wsMaxCommandSize)

	var raw string

	for {
		_, msg, err := conn.ReadMessage()
		if err != nil {
			wsErr(conn, r, http.StatusInternalServerError, err)
			return 0, nil
		}

		raw = strings.TrimSpace(string(msg))
		if raw != "" {
			break
		}
	}

	// The shell in the settings is for hooks only. It would interpret the whole
	// line, of which the list of allowed commands covers the first word: with
	// "echo" allowed, "echo; id" would run any other command as well.
	name, args, err := runner.SplitCommandAndArgs(raw)
	if err != nil {
		if err := conn.WriteMessage(websocket.TextMessage, []byte(err.Error())); err != nil {
			wsErr(conn, r, http.StatusInternalServerError, err)
		}
		return 0, nil
	}

	if !slices.Contains(d.user.Commands, name) {
		if err := conn.WriteMessage(websocket.TextMessage, cmdNotAllowed); err != nil {
			wsErr(conn, r, http.StatusInternalServerError, err)
		}

		return 0, nil
	}

	cmd, cleanup, err := userCommand(d, r.URL.Path, name, args)
	if err != nil {
		logRequest(r, http.StatusInternalServerError, err)
		if err := conn.WriteMessage(websocket.TextMessage, []byte(err.Error())); err != nil {
			wsErr(conn, r, http.StatusInternalServerError, err)
		}
		return 0, nil
	}
	defer cleanup()

	stdout, err := cmd.StdoutPipe()
	if err != nil {
		wsErr(conn, r, http.StatusInternalServerError, err)
		return 0, nil
	}

	stderr, err := cmd.StderrPipe()
	if err != nil {
		wsErr(conn, r, http.StatusInternalServerError, err)
		return 0, nil
	}

	if err := cmd.Start(); err != nil {
		wsErr(conn, r, http.StatusInternalServerError, err)
		return 0, nil
	}

	s := bufio.NewScanner(io.MultiReader(stdout, stderr))
	for s.Scan() {
		if err := conn.WriteMessage(websocket.TextMessage, s.Bytes()); err != nil {
			log.Print(err)
		}
	}

	if err := cmd.Wait(); err != nil {
		wsErr(conn, r, http.StatusInternalServerError, err)
	}

	return 0, nil
})

// userCommand returns a command that a user has entered in the directory dir. It
// is confined to the scope of the user: hardly any program only accesses the
// files that it is told to, let alone only those the user has access to.
func userCommand(d *data, dir, name string, args []string) (cmd *exec.Cmd, cleanup func(), err error) {
	dir = d.user.FullPath(dir)
	if d.server.DisableCommandSandbox {
		cmd = exec.Command(name, args...)
		cmd.Dir = dir
		return cmd, func() {}, nil
	}
	return sandbox.Command(sandbox.Options{
		Scope:  d.user.FullPath("/"),
		Dir:    dir,
		Hidden: d.server.PrivateFiles,
	}, name, args...)
}
