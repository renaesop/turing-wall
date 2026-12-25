package logs

import (
	"database/sql"
	"fmt"
	"os"
	"path/filepath"
	"testing"

	"github.com/renaesop/turing-wall/internal/policy"
)

func TestMixedReplay(t *testing.T) {
	dir := t.TempDir()
	db, err := sql.Open("duckdb", "")
	if err != nil {
		t.Fatal(err)
	}
	_, err = db.Exec(`COPY (SELECT 999300 AS ts,'site' AS host, IF(i=0,'signal','regular') ja4,64512 AS "asn",200 status,'/api/' AS path FROM range(10000) t(i)) TO '` + filepath.Join(dir, "data.parquet") + `' (FORMAT PARQUET)`)
	db.Close()
	if err != nil {
		t.Fatal(err)
	}
	file, err := os.Create(filepath.Join(dir, "log.jsonl"))
	if err != nil {
		t.Fatal(err)
	}
	defer file.Close()
	add := func(ts int, path, fp string) {
		fmt.Fprintf(file, `{"ts":%d,"path":%q,"host":"site","ja4":%q,"asn":64512,"ua":"Chrome/20","status":403}`+"\n", ts, path, fp)
	}
	for i := 0; i < 10; i++ {
		path := "/"
		if i < 7 {
			path = "/api/"
		}
		add(999980, path, "signal")
	}
	r, err := policy.Parse(`ja4 == "signal" && asn in [64512,64513] && path.startsWith("/api/")`, "site", nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []bool{false, true} {
		s, err := Open(dir, 1000000, false)
		if err != nil {
			t.Fatal(err)
		}
		defer s.Close()
		groups, err := s.Groups(5, []string{"signal"})
		if err != nil || len(groups) != 1 || !groups[0].Mismatch {
			t.Fatalf("groups %+v %v", groups, err)
		}
		v, err := s.Replay(r, groups[0].Key)
		if err != nil || v.Passed != want || v.FP != 1 || (!want && (v.History != 10000 || v.TP != 7 || v.Cluster != 10)) {
			t.Fatalf("replay %+v %v", v, err)
		}
		add(999380, "/api/", "other")
		add(999990, "/api/", "signal")
	}
}
