package fbhttp

import (
	"bufio"
	"bytes"
	"log"
	"net/http"
	"os/exec"
	"slices"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/gorilla/websocket"

	"github.com/filebrowser/filebrowser/v2/runner"
	"github.com/filebrowser/filebrowser/v2/sandbox"
)

const (
	WSWriteDeadline = 10 * time.Second

	// wsMaxCommandSize is the size of the largest command that is accepted. The
	// message is buffered in memory, without a limit by default.
	wsMaxCommandSize = 64 << 10 // 64 KB

	// wsMaxLineSize is the size of the longest line of output that is sent as
	// one message. It has to be less than bufio.MaxScanTokenSize.
	wsMaxLineSize = 32 << 10 // 32 KB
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

	cmd.Stderr = cmd.Stdout
	isolateCommand(cmd)

	if err := cmd.Start(); err != nil {
		wsErr(conn, r, http.StatusInternalServerError, err)
		return 0, nil
	}

	// Nobody else can end the command once the client is gone.
	go func() {
		for {
			if _, _, err := conn.NextReader(); err != nil {
				killCommand(cmd)
				return
			}
		}
	}()

	s := bufio.NewScanner(stdout)
	s.Split(scanOutput)
	for s.Scan() {
		if err := conn.WriteMessage(websocket.TextMessage, s.Bytes()); err != nil {
			log.Print(err)
			killCommand(cmd)
			break
		}
	}

	if err := waitCommand(cmd); err != nil {
		wsErr(conn, r, http.StatusInternalServerError, err)
	}

	return 0, nil
})

// scanOutput is bufio.ScanLines, but splits lines that are too long. The scanner
// would stop at them, which blocks the command as soon as it writes any more.
func scanOutput(data []byte, atEOF bool) (advance int, token []byte, err error) {
	if len(data) <= wsMaxLineSize || bytes.IndexByte(data[:wsMaxLineSize+1], '\n') >= 0 {
		return bufio.ScanLines(data, atEOF)
	}
	// Do not split characters either, since messages have to be valid by themselves.
	for end := wsMaxLineSize; end > wsMaxLineSize-utf8.UTFMax; end-- {
		if utf8.RuneStart(data[end]) {
			return end, data[:end], nil
		}
	}
	return wsMaxLineSize, data[:wsMaxLineSize], nil
}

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
		Scope:   d.user.FullPath("/"),
		Dir:     dir,
		Hidden:  d.server.PrivateFiles,
		Network: d.server.AllowCommandNetwork,
	}, name, args...)
}
