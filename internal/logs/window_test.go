package logs

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestComparableWindows(t *testing.T) {
	const end = 10 * Day
	var rows strings.Builder
	for day := 0; day <= 7; day++ {
		for _, offset := range []int{121, 120, 119, 118, 117, 1, 0} {
			status := 200
			if day == 0 {
				status = 404
			}
			fmt.Fprintf(&rows, `{"ts":%d,"host":"example.test","path":"/a","status":%d}`+"\n", end-day*Day-offset, status)
		}
	}
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "a.jsonl"), []byte(rows.String()), 0600); err != nil {
		t.Fatal(err)
	}
	for _, seconds := range []int64{60, 120, 300, 600, 0} {
		s, err := OpenWindow(dir, end, false, seconds)
		if err != nil {
			t.Fatal(err)
		}
		groups, err := s.Groups(1, nil)
		s.Close()
		want := int64(6)
		if seconds == 120 {
			want = 5
		} else if seconds == 60 {
			want = 1
		}
		if err != nil || len(groups) != 1 || groups[0].N != want || groups[0].Baseline != float64(want) {
			t.Fatal(seconds, groups, err)
		}
	}
	for _, bad := range []int64{-1, 1, 121, 610} {
		if _, err := OpenWindow(dir, end, false, bad); err == nil {
			t.Fatal("accepted", bad)
		}
	}
}
