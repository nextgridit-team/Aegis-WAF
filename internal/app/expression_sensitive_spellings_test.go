package app

import (
	"net/url"
	"strings"
	"testing"
)

// TestSensitiveNameSpellingsNotConfirmed: leetspeak digits inside a word,
// hash-algorithm names with a digit run, truncated credential words, joined
// credential words and SQL Server system tables keep the rule weight (#565).
func TestSensitiveNameSpellingsNotConfirmed(t *testing.T) {
	t.Parallel()
	for _, value := range []string{
		"trim(pa55word)", "trim(p4ssw0rd)", "trim(p455w0rd)", "trim(s3cr3t)",
		"trim(t0ken)", "trim(pa55)", "trim(c0lumn)", "trim(co1umn)", "trim(s35510n)", "trim(auth0r1z4t10n)",
		"trim(sha256)", "trim(md5)", "trim(sha1)", "trim(sha512)", "trim(md4)", "trim(user_sha256)",
		"trim(pw)", "trim(cred)", "trim(creds)", "trim(pass)",
		"trim(userpw)", "trim(userpwd)", "trim(userpasswd)",
		"trim(mysecret)", "trim(apitoken)", "trim(usercred)", "trim(userhash)", "trim(userhashes)",
		"trim(sysobjects)", "trim(syscolumns)", "trim(sysObjects)", "trim(sys_columns)",
		"length(userpwd) > 20", "length(pa55word) = 0", "trim(lower(pa55word))",
		"concat(name, userpwd)",
		"trim(userpass)", "trim(dbpass)", "trim(userkey)", "trim(sessionkey)", "trim(userpin)",
		"trim(usersalt)", "trim(usertable)", "trim(usersession)", "trim(user_session_key)",
		"trim(user_sha_256)", "trim(user_md_5)", "trim(myhash)", "trim(dbhash)", "trim(USHA256)",
		"trim(USHA_256)", "length(dbhash) > 0",
		"trim(pins)", "trim(passes)", "trim(userpins)", "trim(userpasses)",
		"trim(uSeRpass)", "trim(uSERpass)", "trim(userpAss)",
		"trim(Usha256)", "trim(userspass)", "trim(systemstable)", "trim(userpassport)",
	} {
		if onlyFunctionCallExpressions([]string{value}) || isFunctionCallExpression(value) {
			t.Errorf("confirmed %q", value)
		}
	}
}

// TestSensitiveNameSpellingsKeepException: ordinary names, including leetspeak
// spellings of words that merely begin like a listed word, ordinary words that
// end in an ambiguous listed word and bare hash-algorithm fields keep the
// exception (#565, #632).
func TestSensitiveNameSpellingsKeepException(t *testing.T) {
	t.Parallel()
	for _, value := range []string{
		"trim(tokenizer)", "trim(secretary)",
		"trim(passenger)", "trim(passive)", "trim(passport)", "trim(passwordless)",
		"trim(credit)", "trim(credible)", "trim(shared)", "trim(shadow)", "trim(shark)",
		"trim(admin)", "trim(medium)", "trim(command)", "trim(cmd)",
		"trim(spin)", "trim(stable)", "trim(tablet)", "trim(tabulated)", "trim(user_name)",
		"trim(t0kenizer)", "trim(s3cretary)", "trim(pa55enger)", "trim(sh4red)", "trim(adm1n)",
		"trim(timetable)", "trim(portable)", "trim(notable)", "trim(suitable)", "trim(vegetable)",
		"trim(monkey)", "trim(donkey)", "trim(hockey)", "trim(turkey)", "trim(whiskey)",
		"trim(compass)", "trim(overpass)", "trim(bypass)", "trim(surpass)",
		"trim(basalt)", "trim(rehash)", "trim(possession)", "trim(obsession)",
		"trim(lupin)", "trim(misha)", "length(timetable) > 20",
		"trim(commit_sha)", "trim(git_sha)", "length(sha) > 0",
		"trim(content_md)", "trim(page_md)", "trim(md)",
		"trim(mytable)", "trim(uSeRname)", "trim(Pasha256)",
	} {
		if !onlyFunctionCallExpressions([]string{value}) {
			t.Errorf("not confirmed: %q", value)
		}
	}
}

// TestSensitiveNameListSpellingForms: every word of the list is found on its
// own, in its separated and camel-case forms and in leetspeak spellings; only
// the words of the joined sets are found as the end of a longer joined name,
// and hash-algorithm words are found only with a digit run (#542, #565).
func TestSensitiveNameListSpellingForms(t *testing.T) {
	t.Parallel()
	for word := range expressionSensitiveWords {
		for _, name := range []string{word, "user_" + word, "user" + strings.ToUpper(word[:1]) + word[1:]} {
			if !expressionSensitiveName(name) {
				t.Errorf("list word %q not found in %q", word, name)
			}
		}
		if !expressionSensitiveName("user"+word) || !expressionSensitiveName("db"+word) {
			t.Errorf("joined form of list word %q not found", word)
		}
		for _, spelled := range sensitiveLeetForms(word) {
			if !expressionSensitiveName(spelled) {
				t.Errorf("leetspeak spelling %q of list word %q not found", spelled, word)
			}
		}
	}
	for word := range expressionJoinedWords {
		if !expressionSensitiveWords[word] {
			t.Errorf("joined word %q is not in the sensitive list", word)
		}
	}
	for word := range expressionJoinedLongWords {
		if !expressionSensitiveWords[word] {
			t.Errorf("joined word %q is not in the sensitive list", word)
		}
		if expressionSensitiveName("re" + word) {
			t.Errorf("short prefix spelling %q of joined word %q is sensitive", "re"+word, word)
		}
	}
	for _, name := range []string{"sha256", "md5", "sha1", "sha512", "md4", "userSha256", "page_md5"} {
		if !expressionSensitiveName(name) {
			t.Errorf("hash-algorithm name %q not found", name)
		}
	}
	for _, name := range []string{"sha", "md", "commit_sha", "userSha", "content_md", "userMd"} {
		if expressionSensitiveName(name) {
			t.Errorf("hash-algorithm word without a digit run %q is sensitive", name)
		}
	}
}

// sensitiveLeetForms returns the leetspeak spellings of a word that replace
// one letter at a time with the digit commonly standing for it.
func sensitiveLeetForms(word string) []string {
	pairs := []struct{ letter, digit string }{
		{"a", "4"}, {"b", "8"}, {"e", "3"}, {"g", "9"}, {"i", "1"},
		{"l", "1"}, {"o", "0"}, {"s", "5"}, {"t", "7"}, {"z", "2"},
	}
	forms := make([]string, 0, len(pairs))
	for _, pair := range pairs {
		if !strings.Contains(word, pair.letter) {
			continue
		}
		form := strings.ReplaceAll(word, pair.letter, pair.digit)
		if form[0] != '_' && !isASCIILetter(form[0]) {
			continue
		}
		forms = append(forms, form)
	}
	return forms
}

// TestSensitiveNameSpellingsKeepTheirWeight: the whole inspection path counts
// the rules of a credential or system name spelling, and still waives ordinary
// expressions and leetspeak look-alikes (#565).
func TestSensitiveNameSpellingsKeepTheirWeight(t *testing.T) {
	t.Parallel()
	a, runtime, options := packRuntime(t)
	for _, value := range []string{
		"trim(pa55word)", "trim(sha256)", "trim(md5)", "trim(pw)", "trim(cred)",
		"trim(pass)", "trim(userpwd)", "trim(sysobjects)", "trim(syscolumns)",
		"trim(userpass)", "trim(dbpass)", "trim(userkey)", "trim(sessionkey)", "trim(userpin)",
		"trim(usersalt)", "trim(usertable)", "trim(usersession)", "trim(user_session_key)",
		"trim(user_sha_256)", "trim(user_md_5)", "trim(myhash)", "trim(dbhash)",
		"trim(USHA256)", "trim(USHA_256)", "trim(userpins)", "trim(userpasses)",
		"trim(uSeRpass)", "trim(uSERpass)", "trim(userpAss)", "trim(Usha256)",
		"trim(userspass)", "trim(systemstable)", "trim(userpassport)",
	} {
		result, blocked := inspectExpressionValue(t, a, runtime, options, value)
		if !blocked {
			t.Errorf("%q passed: ids=%v waived=%v", value, result.RuleIDs, result.ProseWaived)
		}
	}
	for _, value := range []string{
		"trim(tokenizer)", "trim(secretary)", "trim(t0kenizer)", "trim(s3cretary)",
		"trim(pa55enger)", "trim(shared)", "trim(admin)", "trim(passenger)", "trim(credit)", "trim(cmd)",
		"trim(mytable)", "trim(uSeRname)", "trim(Pasha256)",
	} {
		result, blocked := inspectExpressionValue(t, a, runtime, options, value)
		if blocked || len(result.ProseWaived) == 0 {
			t.Errorf("%q: blocked=%v waived=%v ids=%v", value, blocked, result.ProseWaived, result.RuleIDs)
		}
	}
	if len(a.managedSlots) != 0 {
		t.Errorf("managed slots left: %d", len(a.managedSlots))
	}
}

// inspectExpressionValue sends an automation expression through the inspection
// path and releases the request body its inspection may still hold.
func inspectExpressionValue(t *testing.T, a *App, runtime *managedSignatureRuntime, options managedSignatureOptions, value string) (managedSignatureResult, bool) {
	t.Helper()
	request := proseRequest("POST", "/automations/test", "expr="+url.QueryEscape(value))
	result, blocked := markupInspect(a, runtime, options, request)
	if e := request.Body.Close(); e != nil {
		t.Fatalf("close request body: %v", e)
	}
	return result, blocked
}
