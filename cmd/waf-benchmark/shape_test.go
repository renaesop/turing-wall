package main

import (
	"net/http"
	"testing"
)

func TestShapeStudy(t *testing.T) {
	normal := record{method: "GET", target: "/items?page=1", label: "Valid"}
	train := make([]record, 5001)
	for i := range train {
		train[i] = normal
	}
	test := []record{normal,
		{method: "GET", target: "/items?page=2", label: "Valid"},
		{method: "GET", target: "/items?page=3", label: "Anomaly", headers: http.Header{"Cookie": {"test=^!@#$*()[]{}"}}},
		{method: "GET", target: "/items?page=3", label: "Anomaly"},
		{method: "GET", target: "", label: "Anomaly"},
	}
	results, err := shapeStudy(train, test)
	if err != nil || len(results) != 5 {
		t.Fatal(len(results), err)
	}
	for i, r := range results {
		if r.CalibrationPart != 5-i || r.Fit+r.Calibration != len(train) || r.Calibration < 1000 {
			t.Fatal("wrong calibration partition")
		}
		c := r.Cookies.Classes["all_anomalies"]
		if c.Total != 3 || c.Alerts != 1 || c.Unsupported != 1 || c.Rate != 1.0/3 || c.Reasons["cookie_value"] != 1 {
			t.Fatal(c)
		}
		if r.Request.Classes["all_anomalies"].Alerts != 0 || r.Cookies.Novel["Valid"].Total != 1 || r.Cookies.Novel["all_anomalies"].Total != 2 {
			t.Fatal("overlap or ablation error")
		}
	}
	train[len(train)-1].label = "Anomaly"
	if _, err := shapeStudy(train, test); err == nil {
		t.Fatal("accepted a non-normal calibration record")
	}
}
