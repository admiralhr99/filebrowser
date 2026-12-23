package auth

import (
	"errors"
	"log"
	"net"
	"net/http"
	"net/netip"
	"os"
	"strings"

	fberrors "github.com/filebrowser/filebrowser/v2/errors"
	"github.com/filebrowser/filebrowser/v2/settings"
	"github.com/filebrowser/filebrowser/v2/users"
)

// MethodProxyAuth is used to identify no auth.
const MethodProxyAuth settings.AuthMethod = "proxy"

// ProxyAuth is a proxy implementation of an auther.
type ProxyAuth struct {
	Header string `json:"header"`
	// TrustedProxies are the IP addresses, or ranges of them in CIDR notation,
	// that the header is accepted from. If there are none, it is only accepted
	// from the host File Browser runs on.
	TrustedProxies []string `json:"trustedProxies"`
}

// Username returns the name of the user that the proxy asserts for the request.
// It is empty if there is none, or if the request does not come from a trusted
// proxy: anyone who can connect directly is able to send the header as well.
func (a ProxyAuth) Username(r *http.Request) string {
	username := r.Header.Get(a.Header)
	if username == "" {
		return ""
	}

	if !a.trusts(r) {
		log.Printf("WARNING: ignored the %s header from %s, which is not a trusted proxy", a.Header, r.RemoteAddr)
		log.Printf("WARNING: if it is yours, stop File Browser and run: filebrowser config set --auth.trustedProxies=<address or CIDR range>")
		return ""
	}

	return username
}

// trusts reports whether the request was sent by a trusted proxy. It has to go
// by the address of the connection, as headers like X-Forwarded-For are just as
// easy to forge as the one with the username.
func (a ProxyAuth) trusts(r *http.Request) bool {
	// Access to a Unix socket is controlled by the permissions of its file.
	if local, ok := r.Context().Value(http.LocalAddrContextKey).(net.Addr); ok && local.Network() == "unix" {
		return true
	}

	remote, err := netip.ParseAddrPort(r.RemoteAddr)
	if err != nil {
		return false
	}
	addr := remote.Addr().Unmap().WithZone("")

	if len(a.TrustedProxies) == 0 {
		return addr.IsLoopback()
	}

	for _, proxy := range a.TrustedProxies {
		if prefix, err := ParseTrustedProxy(proxy); err == nil && prefix.Contains(addr) {
			return true
		}
	}
	return false
}

// ParseTrustedProxy parses an IP address or a range of them in CIDR notation.
func ParseTrustedProxy(proxy string) (netip.Prefix, error) {
	if strings.Contains(proxy, "/") {
		return netip.ParsePrefix(proxy)
	}

	addr, err := netip.ParseAddr(proxy)
	if err != nil {
		return netip.Prefix{}, err
	}
	addr = addr.Unmap()
	return netip.PrefixFrom(addr, addr.BitLen()), nil
}

// Auth authenticates the user via an HTTP header.
func (a ProxyAuth) Auth(r *http.Request, usr users.Store, setting *settings.Settings, srv *settings.Server) (*users.User, error) {
	username := a.Username(r)
	if username == "" {
		return nil, os.ErrPermission
	}

	user, err := usr.Get(srv.Root, srv.FollowExternalSymlinks, username)
	if errors.Is(err, fberrors.ErrNotExist) {
		return a.createUser(usr, setting, srv, username)
	}
	return user, err
}

func (a ProxyAuth) createUser(usr users.Store, setting *settings.Settings, srv *settings.Server, username string) (*users.User, error) {
	const randomPasswordLength = settings.DefaultMinimumPasswordLength + 10
	pwd, err := users.RandomPwd(randomPasswordLength)
	if err != nil {
		return nil, err
	}

	var hashedRandomPassword string
	hashedRandomPassword, err = users.ValidateAndHashPwd(pwd, setting.MinimumPasswordLength)
	if err != nil {
		return nil, err
	}

	user := &users.User{
		Username:     username,
		Password:     hashedRandomPassword,
		LockPassword: true,
	}
	setting.Defaults.ApplyProvisioned(user)

	var derivedScope bool
	if derivedScope, err = setting.CreateUserHome(user, srv.Root, false); err != nil {
		return nil, err
	}

	if err = usr.SaveProvisioned(user, derivedScope); err != nil {
		return nil, err
	}

	return user, nil
}

// LoginPage tells that proxy auth doesn't require a login page.
func (a ProxyAuth) LoginPage() bool {
	return false
}
