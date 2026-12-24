package fbhttp

import (
	"testing"
	"time"
)

func TestParseRedisUpload(t *testing.T) {
	modified := time.Unix(1700000000, 123456789)
	for value, want := range map[string]struct {
		size     int64
		state    uploadState
		hasState bool
		fails    bool
	}{
		"1000 4 1700000000123456789": {1000, uploadState{size: 4, modTime: modified}, true, false},
		"1000":                       {1000, uploadState{}, false, false}, // of an older version
		"":                           {fails: true},
		"1000 4":                     {fails: true},
		"1000 4 x":                   {fails: true},
	} {
		size, state, hasState, err := parseRedisUpload(value)
		if (err != nil) != want.fails || size != want.size || hasState != want.hasState ||
			state.size != want.state.size || !state.modTime.Equal(want.state.modTime) {
			t.Errorf("%q: got %d, %+v, %t, %v; want %+v", value, size, state, hasState, err, want)
		}
	}
}
