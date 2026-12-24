package cmd

import (
	"slices"
	"testing"

	"github.com/samber/lo"
	"github.com/spf13/cobra"
	"github.com/spf13/pflag"

	"github.com/filebrowser/filebrowser/v2/auth"
	"github.com/filebrowser/filebrowser/v2/settings"
)

// TestEnvCollisions ensures that there are no collisions in the produced environment
// variable names for all commands and their flags.
func TestEnvCollisions(t *testing.T) {
	testEnvCollisions(t, rootCmd)
}

func testEnvCollisions(t *testing.T, cmd *cobra.Command) {
	for _, cmd := range cmd.Commands() {
		testEnvCollisions(t, cmd)
	}

	replacements := generateEnvKeyReplacements(cmd)
	envVariables := []string{}

	for i := range replacements {
		if i%2 != 0 {
			envVariables = append(envVariables, replacements[i])
		}
	}

	duplicates := lo.FindDuplicates(envVariables)

	if len(duplicates) > 0 {
		t.Errorf("Found duplicate environment variable keys for command %q: %v", cmd.Name(), duplicates)
	}
}

// TestGetSettingsFollowExternalSymlinks ensures that the followExternalSymlinks
// flag is persisted to the server config when set via "config set".
func TestGetSettingsFollowExternalSymlinks(t *testing.T) {
	flags := pflag.NewFlagSet("test", pflag.ContinueOnError)
	addConfigFlags(flags)

	if err := flags.Parse([]string{"--followExternalSymlinks"}); err != nil {
		t.Fatal(err)
	}

	set := &settings.Settings{AuthMethod: auth.MethodJSONAuth}
	ser := &settings.Server{}

	if _, err := getSettings(flags, set, ser, &auth.JSONAuth{}, false); err != nil {
		t.Fatal(err)
	}

	if !ser.FollowExternalSymlinks {
		t.Error("expected FollowExternalSymlinks to be persisted as true")
	}
}

// TestGetSettingsTrustedProxies ensures that the auth.trustedProxies flag is
// validated, persisted, and kept by a "config set" for something else.
func TestGetSettingsTrustedProxies(t *testing.T) {
	stored := &auth.ProxyAuth{Header: "X-User", TrustedProxies: []string{"10.0.0.1"}}
	testCases := map[string]struct {
		args []string
		want []string // nil for an error
	}{
		"other setting":   {[]string{"--signup"}, []string{"10.0.0.1"}},
		"other header":    {[]string{"--auth.header=X-Other"}, []string{"10.0.0.1"}},
		"new list":        {[]string{"--auth.trustedProxies=10.0.0.2,fd00::/8"}, []string{"10.0.0.2", "fd00::/8"}},
		"cleared":         {[]string{"--auth.trustedProxies="}, []string{}},
		"new method":      {[]string{"--auth.method=proxy", "--auth.header=X-User"}, []string{}},
		"invalid address": {[]string{"--auth.trustedProxies=proxy.local"}, nil},
		"invalid range":   {[]string{"--auth.trustedProxies=10.0.0.0/33"}, nil},
	}
	for name, tc := range testCases {
		t.Run(name, func(t *testing.T) {
			flags := pflag.NewFlagSet("test", pflag.ContinueOnError)
			addConfigFlags(flags)
			if err := flags.Parse(tc.args); err != nil {
				t.Fatal(err)
			}

			set := &settings.Settings{AuthMethod: auth.MethodProxyAuth}
			auther, err := getSettings(flags, set, &settings.Server{}, stored, false)
			if tc.want == nil {
				if err == nil {
					t.Errorf("auther = %+v, want an error", auther)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if got := auther.(*auth.ProxyAuth).TrustedProxies; !slices.Equal(got, tc.want) {
				t.Errorf("trusted proxies = %q, want %q", got, tc.want)
			}
		})
	}
}

// Users must only get access to the network if the administrator asks for it.
func TestGetSettingsAllowCommandNetwork(t *testing.T) {
	flags := pflag.NewFlagSet("test", pflag.ContinueOnError)
	addConfigFlags(flags)

	for _, value := range []string{"", "true", "false"} {
		if value != "" {
			if err := flags.Set("allowCommandNetwork", value); err != nil {
				t.Fatal(err)
			}
		}
		ser := &settings.Server{}
		if _, err := getSettings(flags, &settings.Settings{AuthMethod: auth.MethodJSONAuth}, ser, &auth.JSONAuth{}, false); err != nil {
			t.Fatal(err)
		}
		if ser.AllowCommandNetwork != (value == "true") {
			t.Errorf("flag %q: AllowCommandNetwork = %t", value, ser.AllowCommandNetwork)
		}
	}
}
