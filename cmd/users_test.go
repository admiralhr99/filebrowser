package cmd

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/asdine/storm/v3"

	"github.com/filebrowser/filebrowser/v2/settings"
	"github.com/filebrowser/filebrowser/v2/share"
	"github.com/filebrowser/filebrowser/v2/storage"
	"github.com/filebrowser/filebrowser/v2/storage/bolt"
	"github.com/filebrowser/filebrowser/v2/users"
)

// withTestStore runs fn with the storage in the database at path.
func withTestStore(t *testing.T, path string, fn func(st *storage.Storage)) {
	t.Helper()
	db, err := storm.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	st, err := bolt.NewStorage(db)
	if err != nil {
		t.Fatal(err)
	}
	fn(st)
}

// newTestDatabase returns the path of a database with a user that has a share.
func newTestDatabase(t *testing.T) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "test.db")
	withTestStore(t, path, func(st *storage.Storage) {
		if err := st.Settings.Save(&settings.Settings{Key: []byte("key"), MinimumPasswordLength: 1}); err != nil {
			t.Fatal(err)
		}
		user := &users.User{
			Username: "bob", Password: "hash", Scope: "/bob",
			LockPassword: true, HideDotfiles: true, DateFormat: true, AceEditorTheme: "chrome",
		}
		if err := st.Users.Save(user); err != nil {
			t.Fatal(err)
		}
		if err := st.Share.Save(&share.Link{Hash: "h", Path: "/", UserID: user.ID}); err != nil {
			t.Fatal(err)
		}
	})
	return path
}

func runCommand(t *testing.T, args ...string) {
	t.Helper()
	rootCmd.SetArgs(args)
	if err := rootCmd.Execute(); err != nil {
		t.Fatal(err)
	}
}

// Every update used to reset the fields whose flags were not given, among them
// lockPassword and hideDotfiles, which restrict what the user can do.
func TestUsersUpdateKeepsOtherFields(t *testing.T) {
	path := newTestDatabase(t)

	runCommand(t, "users", "update", "bob", "--locale", "de", "-d", path)
	withTestStore(t, path, func(st *storage.Storage) {
		user, err := st.Users.Get("", false, "bob")
		if err != nil {
			t.Fatal(err)
		}
		if user.Locale != "de" {
			t.Errorf("locale = %q, want de", user.Locale)
		}
		if !user.LockPassword || !user.HideDotfiles || !user.DateFormat || user.AceEditorTheme != "chrome" {
			t.Errorf("lockPassword = %v, hideDotfiles = %v, dateFormat = %v, aceEditorTheme = %q were changed",
				user.LockPassword, user.HideDotfiles, user.DateFormat, user.AceEditorTheme)
		}
		if links, err := st.Share.FindByUserID(user.ID); err != nil || len(links) != 1 {
			t.Errorf("shares = %v, %v; want the one there was", links, err)
		}
	})

	runCommand(t, "users", "update", "bob", "--lockPassword=false", "--hideDotfiles=false", "--scope", "/other", "-d", path)
	withTestStore(t, path, func(st *storage.Storage) {
		user, err := st.Users.Get("", false, "bob")
		if err != nil {
			t.Fatal(err)
		}
		if user.LockPassword || user.HideDotfiles || user.Scope != "/other" {
			t.Errorf("flags were ignored: %+v", user)
		}
		if links, _ := st.Share.All(); len(links) != 0 {
			t.Errorf("VULNERABLE: shares of the old scope lead to files of the new one: %v", links)
		}
	})
}

// The backup used to contain the users that replace the ones in the database,
// which hence were lost.
func TestUsersImportBacksUpReplacedUsers(t *testing.T) {
	path := newTestDatabase(t)
	t.Chdir(t.TempDir())
	if err := os.WriteFile("new.json", []byte(`[{"username":"carol","password":"hash"}]`), 0o600); err != nil {
		t.Fatal(err)
	}

	runCommand(t, "users", "import", "new.json", "--replace", "-d", path)

	var backup []*users.User
	if err := unmarshal("users.backup.json", &backup); err != nil {
		t.Fatal(err)
	}
	if len(backup) != 1 || backup[0].Username != "bob" {
		t.Errorf("backup = %+v, want bob", backup)
	}
	withTestStore(t, path, func(st *storage.Storage) {
		all, err := st.Users.Gets("", false)
		if err != nil {
			t.Fatal(err)
		}
		if len(all) != 1 || all[0].Username != "carol" {
			t.Errorf("users = %+v, want carol", all)
		}
	})
}
