package fbhttp

import (
	"fmt"
	"log"
	"net/http"
	"net/netip"
	"strings"
	"unicode"
)

// logRequest logs a request that failed. The path and the error can contain
// anything a client sends or names a file, hence they are escaped: a line break
// would allow to forge whole lines, for which tools like Fail2ban ban someone.
func logRequest(r *http.Request, status int, err error) {
	log.Printf("%s: %v %s %s", r.URL.EscapedPath(), status, clientIP(r), escapeControls(fmt.Sprint(err)))
}

func escapeControls(s string) string {
	if !strings.ContainsFunc(s, unicode.IsControl) {
		return s
	}

	var b strings.Builder
	for _, c := range s {
		if unicode.IsControl(c) {
			fmt.Fprintf(&b, "\\x%02x", c)
		} else {
			b.WriteRune(c)
		}
	}
	return b.String()
}

// clientIP returns the address of the client, for the logs and to limit the
// attempts to guess passwords. It must not be used to grant anything.
//
// Everyone can send the headers that contain an address. They are only taken
// into account if the request comes from an internal address, as that of a
// reverse proxy, and only as far as one of them must have added the entry.
func clientIP(r *http.Request) string {
	remote := r.RemoteAddr // not an IP address for Unix sockets
	if addrPort, err := netip.ParseAddrPort(r.RemoteAddr); err == nil {
		addr := addrPort.Addr().Unmap()
		remote = addr.String()
		if !isInternal(addr) {
			return remote
		}
	}

	// Each proxy appends the address it got the request from.
	nearest := ""
	forwarded := strings.Split(strings.Join(r.Header.Values("X-Forwarded-For"), ","), ",")
	for i := len(forwarded) - 1; i >= 0; i-- {
		addr, err := parseIP(forwarded[i])
		if err != nil {
			break
		}
		if !isInternal(addr) {
			return addr.String()
		}
		if nearest == "" {
			nearest = addr.String()
		}
	}
	if nearest != "" {
		return nearest
	}

	if addr, err := parseIP(r.Header.Get("X-Real-Ip")); err == nil {
		return addr.String()
	}
	if remote == "" {
		return "-"
	}
	return remote
}

func parseIP(s string) (netip.Addr, error) {
	addr, err := netip.ParseAddr(strings.TrimSpace(s))
	return addr.Unmap().WithZone(""), err
}

// isInternal reports whether addr belongs to the host or a local network.
func isInternal(addr netip.Addr) bool {
	return addr.IsLoopback() || addr.IsPrivate() || addr.IsLinkLocalUnicast()
}
