package fbhttp

import (
	"bufio"
	"bytes"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"testing"
	"time"
)

// startPatch sends the header of a PATCH request over a connection of its own
// and leaves it to the caller to send the body.
func (f *tusTestFixture) startPatch(t *testing.T, uploadURL string, offset, length int) net.Conn {
	t.Helper()

	u, err := url.Parse(uploadURL)
	if err != nil {
		t.Fatal(err)
	}
	conn, err := net.Dial("tcp", u.Host)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = conn.Close() })

	_, err = fmt.Fprintf(conn, "PATCH %s HTTP/1.1\r\nHost: %s\r\nX-Auth: %s\r\n"+
		"Content-Type: application/offset+octet-stream\r\nUpload-Offset: %d\r\nContent-Length: %d\r\n\r\n",
		u.RequestURI(), u.Host, f.token, offset, length)
	if err != nil {
		t.Fatal(err)
	}
	return conn
}

// Regression for GHSA-4r8p-gqj2-mwgm: the offset was checked before writing, and
// everything written was appended to the file. Requests for the same offset that
// overlapped all passed the check, so each added as much as the declared length.
func TestTusOverlappingPatchesStayWithinLength(t *testing.T) {
	f := newTusTestFixture(t)
	payload := testPayload(64 << 10)
	uploadURL := f.create(t, "file.bin", len(payload))

	conns := make([]net.Conn, 8)
	for i := range conns {
		conns[i] = f.startPatch(t, uploadURL, 0, len(payload))
	}
	time.Sleep(200 * time.Millisecond) // let all of them get to wait for data

	complete := 0
	for _, conn := range conns {
		// The connection of a request that was interrupted may be closed.
		_, _ = conn.Write(payload)
		_ = conn.SetReadDeadline(time.Now().Add(10 * time.Second))
		res, err := http.ReadResponse(bufio.NewReader(conn), nil)
		if err != nil {
			continue
		}
		_ = res.Body.Close()
		if res.StatusCode == http.StatusNoContent {
			complete++
		}
	}
	if complete != 1 {
		t.Errorf("%d requests completed the upload, want 1", complete)
	}

	got, err := os.ReadFile(filepath.Join(f.scope, "file.bin"))
	if err != nil {
		t.Fatal(err)
	}
	if len(got) > len(payload) {
		t.Fatalf("VULNERABLE: wrote %d bytes for a declared length of %d", len(got), len(payload))
	}
	if !bytes.Equal(got, payload) {
		t.Error("the content of the file differs from what was uploaded")
	}
}

// A client that lost its connection resumes over a new one, while the server
// may not notice for a long time. It must not have to wait for that.
func TestTusPatchResumesStalledUpload(t *testing.T) {
	f := newTusTestFixture(t)
	payload := testPayload(64 << 10)
	half := len(payload) / 2
	uploadURL := f.create(t, "file.bin", len(payload))

	stalled := f.startPatch(t, uploadURL, 0, len(payload))
	if _, err := stalled.Write(payload[:half]); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(f.scope, "file.bin")
	for deadline := time.Now().Add(10 * time.Second); ; time.Sleep(10 * time.Millisecond) {
		if info, err := os.Stat(path); err == nil && info.Size() == int64(half) {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("the first half was not written")
		}
	}

	f.client.Timeout = 10 * time.Second
	res, _ := f.patch(t, uploadURL, half, payload[half:])
	_ = res.Body.Close()
	if res.StatusCode != http.StatusNoContent {
		t.Fatalf("status = %d, want 204", res.StatusCode)
	}

	// Whatever still arrives over the old connection must not end up in the file.
	_, _ = stalled.Write(bytes.Repeat([]byte("x"), half))
	time.Sleep(50 * time.Millisecond)
	if got, err := os.ReadFile(path); err != nil || !bytes.Equal(got, payload) {
		t.Errorf("the content of the file differs from what was uploaded (%d bytes, %v)", len(got), err)
	}
}
