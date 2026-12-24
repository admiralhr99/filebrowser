package cmd

import (
	"github.com/spf13/cobra"

	"github.com/filebrowser/filebrowser/v2/settings"
	"github.com/filebrowser/filebrowser/v2/users"
)

func init() {
	usersCmd.AddCommand(usersUpdateCmd)

	usersUpdateCmd.Flags().StringP("password", "p", "", "new password")
	usersUpdateCmd.Flags().StringP("username", "u", "", "new username")
	addUserFlags(usersUpdateCmd.Flags())
}

var usersUpdateCmd = &cobra.Command{
	Use:   "update <id|username>",
	Short: "Updates an existing user",
	Long: `Updates an existing user. Set the flags for the
options you want to change.`,
	Args: cobra.ExactArgs(1),
	RunE: withStore(func(cmd *cobra.Command, args []string, st *store) error {
		flags := cmd.Flags()
		username, id := parseUsernameOrID(args[0])
		password, err := flags.GetString("password")
		if err != nil {
			return err
		}

		newUsername, err := flags.GetString("username")
		if err != nil {
			return err
		}

		s, err := st.Settings.Get()
		if err != nil {
			return err
		}

		var (
			user *users.User
		)
		if id != 0 {
			user, err = st.Users.Get("", false, id)
		} else {
			user, err = st.Users.Get("", false, username)
		}
		if err != nil {
			return err
		}

		defaults := settings.UserDefaults{
			Scope:                 user.Scope,
			Locale:                user.Locale,
			ViewMode:              user.ViewMode,
			SingleClick:           user.SingleClick,
			RedirectAfterCopyMove: user.RedirectAfterCopyMove,
			Perm:                  user.Perm,
			Sorting:               user.Sorting,
			Commands:              user.Commands,
			HideDotfiles:          user.HideDotfiles,
			DateFormat:            user.DateFormat,
			AceEditorTheme:        user.AceEditorTheme,
		}

		err = getUserDefaults(flags, &defaults, false)
		if err != nil {
			return err
		}

		oldScope := user.Scope
		user.Scope = defaults.Scope
		user.Locale = defaults.Locale
		user.ViewMode = defaults.ViewMode
		user.SingleClick = defaults.SingleClick
		user.RedirectAfterCopyMove = defaults.RedirectAfterCopyMove
		user.Perm = defaults.Perm
		user.Commands = defaults.Commands
		user.Sorting = defaults.Sorting
		user.HideDotfiles = defaults.HideDotfiles
		user.DateFormat = defaults.DateFormat
		user.AceEditorTheme = defaults.AceEditorTheme
		if flags.Changed("lockPassword") {
			user.LockPassword, err = flags.GetBool("lockPassword")
			if err != nil {
				return err
			}
		}

		if newUsername != "" {
			user.Username = newUsername
		}

		if password != "" {
			user.Password, err = users.ValidateAndHashPwd(password, s.MinimumPasswordLength)
			if err != nil {
				return err
			}
		}

		if err := deleteSharesOfOldScope(st, oldScope, user); err != nil {
			return err
		}

		err = st.Users.Update(user)
		if err != nil {
			return err
		}
		printUsers([]*users.User{user})
		return nil
	}, storeOptions{}),
}

// deleteSharesOfOldScope deletes the shares of a user whose scope is changed.
func deleteSharesOfOldScope(st *store, oldScope string, user *users.User) error {
	if users.SameScope(oldScope, user.Scope) {
		return nil
	}
	return st.Share.DeleteByUserID(user.ID)
}
