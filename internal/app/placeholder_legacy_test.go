package app

import "testing"

func TestJSONSQLPatternFollowsStoredSetShape(t *testing.T) {
	bundled, e := bundledSignatureSet()
	if e != nil {
		t.Fatal(e)
	}
	if got := jsonSQLPatternForSet(bundled.Files); got != jsonSQL {
		t.Fatal("bundled v4.32.0 set did not select the current 942550 expression")
	}
	legacy := signatureFS{
		"@owasp_crs/REQUEST-942-APPLICATION-ATTACK-SQLI.conf": []byte(
			"SecRule ARGS \"@rx (?i)x|\\\\?(?:(?:)|&|\\\\|#>)\" \"id:942550,phase:2,block\"\n"),
	}
	if got := jsonSQLPatternForSet(legacy); got != jsonSQLLegacy {
		t.Fatal("legacy v4.30.0-shaped 942550 entered the set without selecting the legacy expression")
	}
	if jsonSQLPatternLegacy == jsonSQLPattern {
		t.Fatal("legacy and current 942550 expressions are identical")
	}
}
