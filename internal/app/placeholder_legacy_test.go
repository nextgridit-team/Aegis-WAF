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

// TestJSONSQLPatternScopesToTheRuleBlock pins the lookup's scope: the stored
// expression is read from the block of rule 942550 in a .conf file, so the
// legacy marker in another rule, or in a file that is not a rule file, does
// not flip the choice.
func TestJSONSQLPatternScopesToTheRuleBlock(t *testing.T) {
	const sqli = "@owasp_crs/REQUEST-942-APPLICATION-ATTACK-SQLI.conf"
	for _, c := range []struct {
		name  string
		files signatureFS
	}{
		{
			name: "marker in another rule of the same file",
			files: signatureFS{
				sqli: []byte("SecRule ARGS \"@rx (?i)x|(?:(?:)|&|y\" \"id:942100,phase:2,pass\"\n" +
					"SecRule ARGS \"@rx (?i)z\" \"id:942550,phase:2,block\"\n"),
			},
		},
		{
			name: "marker in a file that is not a conf",
			files: signatureFS{
				sqli:                         []byte("SecRule ARGS \"@rx (?i)z\" \"id:942550,phase:2,block\"\n"),
				"@owasp_crs/sql-errors.data": []byte("id:942550, (?:(?:)|&|\n"),
			},
		},
	} {
		t.Run(c.name, func(t *testing.T) {
			if got := jsonSQLPatternForSet(c.files); got != jsonSQL {
				t.Fatal("the legacy marker outside the 942550 block selected the legacy expression")
			}
		})
	}
	// The marker inside the 942550 block still selects the legacy expression,
	// read across the block's continuation lines.
	legacy := signatureFS{
		sqli: []byte("SecRule ARGS \"@rx (?i)x|(?:(?:)|&|y\" \\\n" +
			"    \"id:942550,phase:2,block\"\n"),
	}
	if got := jsonSQLPatternForSet(legacy); got != jsonSQLLegacy {
		t.Fatal("the legacy marker inside the 942550 block did not select the legacy expression")
	}
}
