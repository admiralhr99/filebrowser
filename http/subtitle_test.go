package fbhttp

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/spf13/afero"

	"github.com/filebrowser/filebrowser/v2/files"
)

func TestNormalizeSRTLineBreaks(t *testing.T) {
	input := []byte("first<br>second<BR/>third<br />fourth<br class=\"x\">fifth")
	got := string(normalizeSRTLineBreaks(input))
	want := "first\nsecond\nthird\nfourth\nfifth"
	if got != want {
		t.Fatalf("normalizeSRTLineBreaks() = %q, want %q", got, want)
	}
}

func TestSubtitleFileHandlerConvertsSRTBreakTags(t *testing.T) {
	fs := afero.NewMemMapFs()
	const path = "/sample.srt"
	const content = "1\n" +
		"00:00:01,000 --> 00:00:02,000\n" +
		"First<br>Second<BR/>Third<br />Fourth\n\n"

	if err := afero.WriteFile(fs, path, []byte(content), 0o644); err != nil {
		t.Fatalf("failed to write subtitle: %v", err)
	}
	info, err := fs.Stat(path)
	if err != nil {
		t.Fatalf("failed to stat subtitle: %v", err)
	}

	file := &files.FileInfo{
		Fs:      fs,
		Path:    path,
		Name:    "sample.srt",
		ModTime: info.ModTime(),
	}
	req := httptest.NewRequest(http.MethodGet, "/api/subtitle/sample.srt?inline=true", http.NoBody)
	rec := httptest.NewRecorder()

	status, err := subtitleFileHandler(rec, req, file)
	if err != nil {
		t.Fatalf("subtitleFileHandler returned error: %v", err)
	}
	if status != 0 {
		t.Fatalf("subtitleFileHandler status = %d, want 0", status)
	}

	body := rec.Body.String()
	if strings.Contains(body, "FirstSecond") {
		t.Fatalf("WebVTT output collapsed SRT <br> tags: %q", body)
	}
	if !strings.Contains(body, "First\nSecond\nThird\nFourth") {
		t.Fatalf("WebVTT output = %q, want converted SRT <br> tags as line breaks", body)
	}
}

// Regression for GHSA-448h-jr2h-3vhp: converting a subtitle loads and parses all
// of it in memory, whatever its size.
func TestSubtitleFileHandlerLimitsConversion(t *testing.T) {
	cue := "1\n00:00:01,000 --> 00:00:02,000\ntext\n\n"
	testCases := map[string]struct {
		size   int
		status int
	}{
		"small.srt": {len(cue), 0},
		"large.srt": {maxSubtitleSize + 1, http.StatusRequestEntityTooLarge},
		"large.ass": {maxSubtitleSize + 1, http.StatusRequestEntityTooLarge},
		"large.ssa": {maxSubtitleSize + 1, http.StatusRequestEntityTooLarge},
		// Not converted, hence streamed whatever its size.
		"large.vtt": {maxSubtitleSize + 1, 0},
	}
	for name, tc := range testCases {
		t.Run(name, func(t *testing.T) {
			fs := afero.NewMemMapFs()
			content := strings.Repeat(cue, tc.size/len(cue)+1)[:tc.size]
			if err := afero.WriteFile(fs, "/"+name, []byte(content), 0o644); err != nil {
				t.Fatal(err)
			}
			file := &files.FileInfo{Fs: fs, Path: "/" + name, Name: name}
			req := httptest.NewRequest(http.MethodGet, "/"+name, http.NoBody)

			status, _ := subtitleFileHandler(httptest.NewRecorder(), req, file)
			if status != tc.status {
				t.Errorf("status = %d, want %d", status, tc.status)
			}
		})
	}
}
