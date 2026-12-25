package app

import (
	"net/url"
	"strings"
	"testing"
)

// TestSensitiveFieldNamesNotConfirmed: a call or a comparison with a number
// over a field that stands for a credential or names a system table or column
// is never confirmed, nested or not (#542).
func TestSensitiveFieldNamesNotConfirmed(t *testing.T) {
	t.Parallel()
	for _, value := range []string{
		"trim(password)", "lower(passwd)", "trim(pwd)", "trim(passphrase)", "trim(secret)",
		"trim(token)", "trim(api_key)", "trim(apiKey)", "trim(apikey)", "trim(hash)", "trim(salt)",
		"trim(credential)", "trim(user_credentials)", "trim(user_password)", "trim(userPassword)",
		"trim(Password)", "trim(PASSWORD)", "trim(access_token)", "trim(secretKey)", "trim(passwordHash)",
		"trim(table_name)", "lower(column_name)", "trim(columnName)", "concat(information_schema, 'x')",
		"trim(pg_catalog)", "trim(sqlite_master)", "trim(information_schema)",
		"trim(lower(password))", "concat(name, secret)", "length(message) > length(password)",
		"trim(concat(name, user_password))", "length(password) > 20", "20 < length(user_password)",
		"length(token) = 0", "trim(column_name) >= 3", "trim(table_name) != 0",
		"length(user_password) > 20", "trim(user_password) == 0",
	} {
		if onlyFunctionCallExpressions([]string{value}) || isFunctionCallExpression(value) {
			t.Errorf("confirmed %q", value)
		}
	}
}

// TestOrdinaryFieldNamesStillConfirmed: ordinary field names, including words
// that merely begin like a credential word, keep the exception (#484, #542).
func TestOrdinaryFieldNamesStillConfirmed(t *testing.T) {
	t.Parallel()
	for _, value := range []string{
		"trim(message)", "lower(email)", "concat(name, ' <', email, '>')", "length(message) > 20",
		"upper(tokenizer)", "trim(secretary)", "trim(tabulated)", "trim(user_name)",
		"concat(first_name, ' ', last_name)", "trim(order_id)", "upper(code)", "replace(phone, '-', '')",
		"trim(lower(email))", "coalesce(name, '')", "initcap(name)",
	} {
		if !onlyFunctionCallExpressions([]string{value}) {
			t.Errorf("not confirmed: %q", value)
		}
	}
}

// TestExpressionSensitiveNameList: every word of the one list is found on its
// own and inside a longer name, and the joining rules of the issue hold.
func TestExpressionSensitiveNameList(t *testing.T) {
	t.Parallel()
	for word := range expressionSensitiveWords {
		if word == "" || word != strings.ToLower(word) || strings.ContainsAny(word, "_0123456789") {
			t.Errorf("list word %q is not a plain lower-case word", word)
		}
		if !expressionSensitiveName(word) || !expressionSensitiveName("user_"+word) ||
			!expressionSensitiveName("user"+strings.ToUpper(word[:1])+word[1:]) {
			t.Errorf("list word %q not found in its own forms", word)
		}
	}
	for _, name := range []string{"user_password", "userPassword", "apiKey", "api_key", "apikey", "information_schema", "table_name", "column_name"} {
		if !expressionSensitiveName(name) {
			t.Errorf("not sensitive: %q", name)
		}
	}
	for _, name := range []string{"tokenizer", "secretary", "message", "email", "name", "code", "phone", "order_id", "first_name", "user_id", "comment"} {
		if expressionSensitiveName(name) {
			t.Errorf("sensitive: %q", name)
		}
	}
	if got := expressionNameWords("APIKey"); len(got) != 2 || got[0] != "api" || got[1] != "key" {
		t.Errorf("words of APIKey: %v", got)
	}
	if got := expressionNameWords("userPassword"); len(got) != 2 || got[0] != "user" || got[1] != "password" {
		t.Errorf("words of userPassword: %v", got)
	}
}

// TestSensitiveFieldNamesKeepTheirWeight: the whole inspection path still
// counts the rules of a credential or system field name, and still waives an
// ordinary expression (#542).
func TestSensitiveFieldNamesKeepTheirWeight(t *testing.T) {
	t.Parallel()
	a, runtime, options := packRuntime(t)
	for _, value := range []string{
		"trim(password)", "lower(user_password)", "trim(userPassword)", "concat(name, secret)",
		"length(user_password) > 20", "trim(table_name)", "lower(column_name)", "trim(information_schema)",
	} {
		result, blocked := markupInspect(a, runtime, options, proseRequest("POST", "/automations/test", "expr="+url.QueryEscape(value)))
		if !blocked {
			t.Errorf("%q passed: ids=%v waived=%v", value, result.RuleIDs, result.ProseWaived)
		}
	}
	for _, value := range []string{"trim(tokenizer)", "trim(secretary)", "trim(message)", "length(message) > 20"} {
		result, blocked := markupInspect(a, runtime, options, proseRequest("POST", "/automations/test", "expr="+url.QueryEscape(value)))
		if blocked || len(result.ProseWaived) == 0 {
			t.Errorf("%q: blocked=%v waived=%v ids=%v", value, blocked, result.ProseWaived, result.RuleIDs)
		}
	}
}
