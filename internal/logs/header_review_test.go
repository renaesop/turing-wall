package logs

import (
	"os"
	"path/filepath"
	"testing"
)

func TestHeaderGroups(t *testing.T) {
	dir := t.TempDir()
	data := `{"ts":900,"host":"site","status":403,"path":"/","header_review":{"kind":"uncertain","novel_field":"user_agent","field":"cookie_name","support":"none","rule":930120,"risk":5,"cutoff":5,"unseen":0}}
{"ts":810,"host":"site","status":200,"path":"/","header_review":{"kind":"uncertain","field":"cookie_name","support":"none","rule":930120,"risk":5,"cutoff":5,"unseen":1}}
{"ts":910,"host":"site","status":200,"path":"/","header_review":{"extra_metadata":true,"kind":"uncertain","field":"cookie_name","support":"none","rule":930120,"risk":5,"cutoff":5,"unseen":1}}
{"ts":910,"host":"site","status":403,"path":"/","header_review":{"kind":"uncertain","field":"untrusted","support":"none","rule":930120,"risk":5,"cutoff":5,"unseen":0}}
{"ts":920,"host":"site","status":200,"path":"/","header_review":"not an object"}
{"ts":990,"host":"site","status":200,"path":"/"}`
	if err := os.WriteFile(filepath.Join(dir, "fixture.jsonl"), []byte(data+"\n"), 0600); err != nil {
		t.Fatal(err)
	}
	snap, err := OpenWindow(dir, 1000, false, 120)
	if err != nil {
		t.Fatal(err)
	}
	defer snap.Close()
	out, err := snap.HeaderGroups()
	if err != nil {
		t.Fatal(err)
	}
	if len(out) != 1 || out[0].N != 2 || out[0].Prior != 1 || out[0].Denied != 1 || out[0].Rule != 930120 || out[0].Risk != 5 {
		t.Fatalf("incorrect groups %+v", out)
	}
}
