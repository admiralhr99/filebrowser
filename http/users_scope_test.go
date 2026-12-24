package fbhttp

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/filebrowser/filebrowser/v2/share"
)

// The paths of shares are relative to the scope of their owner. A share that
// outlives a change of the scope publishes whatever has that path in the new one.
func TestChangeOfScopeDeletesShares(t *testing.T) {
	for name, tc := range map[string]struct {
		which, scope string
		want         int
	}{
		"other scope":            {`["scope"]`, "/other", 0},
		"other scope, all":       {`["all"]`, "/other", 0},
		"other scope, no fields": {`[]`, "/other", 0},
		"same scope":             {`["scope"]`, "/.", 1},
		"same scope, all":        {`["all"]`, "", 1},
		"other field":            {`["locale"]`, "/other", 1},
	} {
		t.Run(name, func(t *testing.T) {
			f := newSessionFixture(t)
			if err := f.store.Share.Save(&share.Link{Hash: "h", Path: "/", UserID: 2}); err != nil {
				t.Fatal(err)
			}

			body := fmt.Sprintf(`{"what":"user","which":%s,"current_password":%q,"data":{"id":2,"username":"bob","scope":%q,"locale":"de"}}`,
				tc.which, testUserPassword, tc.scope)
			r := httptest.NewRequest(http.MethodPut, "/api/users/2", strings.NewReader(body))
			r.Header.Set("X-Auth", f.login("alice"))
			rec := httptest.NewRecorder()
			f.handler.ServeHTTP(rec, r)
			if rec.Code != http.StatusOK {
				t.Fatalf("status = %d; body=%q", rec.Code, rec.Body.String())
			}

			if links, _ := f.store.Share.All(); len(links) != tc.want {
				t.Errorf("shares after the update = %d, want %d", len(links), tc.want)
			}
		})
	}
}
