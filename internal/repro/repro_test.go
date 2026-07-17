package repro

import "testing"

func TestAttachExtract(t *testing.T) {
	s := Spec{Pack: "inject.sqli", Target: "https://x/y", Param: "id", Class: "boolean"}
	text := Attach("run pack", s)
	got, ok := Extract(text)
	if !ok || got.Pack != "inject.sqli" || got.Param != "id" {
		t.Fatalf("%v %#v", ok, got)
	}
	if HumanOnly(text) != "run pack" {
		t.Fatalf("%q", HumanOnly(text))
	}
}
