package db

import (
	"strings"
	"testing"
)

func TestCircleProfileBoundary(t *testing.T) {
	p := CircleProfile{Name: strings.Repeat("я", 50), Description: strings.Repeat("a", 512), Avatar: 7, Version: 1}
	if !p.Valid() {
		t.Fatal("rejected boundary profile")
	}
	for _, v := range []CircleProfile{
		{Name: "", Version: 1}, {Name: " name", Version: 1}, {Name: "team\u202Eabc", Version: 1},
		{Name: p.Name + "!", Version: 1}, {Name: "team", Description: p.Description + "!", Version: 1},
		{Name: "team", Description: "a\x00b", Version: 1}, {Name: "team", Avatar: 8, Version: 1},
		{Name: "team", Avatar: -1, Version: 1}, {Name: "team"},
	} {
		if v.Valid() {
			t.Fatalf("accepted invalid profile %#v", v)
		}
	}
}
