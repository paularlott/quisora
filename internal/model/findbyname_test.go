package model_test

import (
	"strings"
	"testing"

	"github.com/paularlott/quisora/internal/model"
)

// What people type or paste on the home page comes down to the organization name it names, or to none.
func TestNameFromInput(t *testing.T) {
	for in, want := range map[string]string{
		"acme":                                "acme",
		"  ACME  ":                            "acme",
		"acme-west":                           "acme-west",
		"a":                                   "a",
		"acme.example.com":                    "acme",
		"Acme.Example.COM.":                   "acme",
		"acme.":                               "acme",
		"https://acme.example.com":            "acme",
		"https://acme.example.com/home?x=1#y": "acme",
		"HTTP://ACME.example.com:8443/":       "acme",
		"acme:8443":                           "acme",
		"acme/login":                          "acme",
		"https://user:pw@acme.example.com/":   "acme",
		"":                                    "",
		"   ":                                 "",
		"-acme":                               "",
		"acme-":                               "",
		"ac_me":                               "",
		"ac me":                               "",
		"äcme":                                "",
		"https://":                            "",
		".example.com":                        "",
		"admin":                               "", // reserved: never an organization's name
		"0123456789abcdefABCDEF":              "", // an id is not a name
		strings.Repeat("a", 64):               "",
		strings.Repeat("a", 63):               strings.Repeat("a", 63),
		strings.Repeat("x", 3000):             "",
	} {
		if got := model.NameFromInput(in); got != want {
			t.Errorf("NameFromInput(%q) = %q, want %q", in, got, want)
		}
	}
}
