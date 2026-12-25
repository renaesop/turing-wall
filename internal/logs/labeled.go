package logs

import (
	"database/sql"
	"errors"
	"os"
	"path/filepath"
	"strings"

	"github.com/renaesop/turing-wall/internal/policy"
)

// ClassResult keeps incomplete observations outside the denominator.
type ClassResult struct {
	Site       string   `json:"site"`
	Label      string   `json:"label"`
	Total      int64    `json:"total"`
	Comparable int64    `json:"comparable"`
	Missing    int64    `json:"missing_fields"`
	Hits       int64    `json:"hits"`
	Rate       *float64 `json:"hit_rate"`
}

func Labeled(path, expr string) (map[string]any, error) {
	r, err := policy.Parse(expr, "", nil)
	if err != nil {
		return nil, err
	}
	path, err = filepath.Abs(path)
	if err != nil {
		return nil, err
	}
	info, err := os.Stat(path)
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() || strings.ContainsAny(path, "*?[]") {
		return nil, errors.New("expected one local labeled file")
	}
	db, err := sql.Open("duckdb", "?threads=2&memory_limit=768MB&autoload_known_extensions=false&autoinstall_known_extensions=false")
	if err != nil {
		return nil, err
	}
	defer db.Close()
	db.SetMaxOpenConns(1)
	// The input contract is explicit. Only the listed fields can enter a query.
	// The JSON reader handles an array or newline-delimited objects.
	_, err = db.Exec(`CREATE TEMP TABLE dataset AS SELECT host, client_ip, ja4, ja4h, "asn", country,
 method,split_part(path,'?',1) path,split_part(path_template,'?',1) path_template,lower(trim("label")) AS "label"
 FROM read_json(?, columns={host:'VARCHAR',client_ip:'VARCHAR',ja4:'VARCHAR',ja4h:'VARCHAR','asn':'UINTEGER',
 country:'VARCHAR',method:'VARCHAR',path:'VARCHAR',path_template:'VARCHAR','label':'VARCHAR'},maximum_object_size=1048576)`, path)
	if err != nil {
		return nil, errors.New("cannot read labeled JSON metadata")
	}
	var invalid int
	err = db.QueryRow(`SELECT count(*) FROM dataset WHERE host IS NULL OR trim(host)='' OR label IS NULL OR
 label NOT IN ('benign','artex','scanner','manual')`).Scan(&invalid)
	if err != nil {
		return nil, err
	}
	if invalid != 0 {
		return nil, errors.New("every record needs a site and a supported ground-truth label")
	}
	var known []string
	for _, field := range r.RequiredFields() {
		// Field names come exclusively from the policy compiler.
		if field == "asn" {
			known = append(known, `"asn">0`)
		} else {
			known = append(known, `"`+field+`"<>''`)
		}
	}
	predicate, args := r.SQL(false)
	q := `WITH scored AS (SELECT host,label,coalesce((` + strings.Join(known, " AND ") + `),false) available,
 (` + predicate + `) AS hit FROM dataset)
 SELECT host,label,count(*),count(*) FILTER(WHERE available),
 count(*) FILTER(WHERE available AND hit)
 FROM scored GROUP BY host,label ORDER BY host,label`
	rows, err := db.Query(q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	aliases := policy.NewMapping()
	var classes []ClassResult
	for rows.Next() {
		var host string
		var v ClassResult
		if err := rows.Scan(&host, &v.Label, &v.Total, &v.Comparable, &v.Hits); err != nil {
			return nil, err
		}
		v.Site = aliases.Alias("host", host)
		v.Missing = v.Total - v.Comparable
		if v.Comparable > 0 {
			rate := float64(v.Hits) / float64(v.Comparable)
			v.Rate = &rate
		}
		classes = append(classes, v)
	}
	if err = rows.Err(); err != nil {
		return nil, err
	}
	if len(classes) == 0 {
		return nil, errors.New("empty labeled dataset")
	}
	return map[string]any{"by_site_and_label": classes, "required_fields": r.RequiredFields()}, nil
}
