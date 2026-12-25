package app

import "github.com/corazawaf/coraza/v3/collection"

// literalArgumentValues returns the raw values stored under an argument name
// when the collection holds that name literally, and nil otherwise.
//
// Coraza v3.8.2 also files urlencoded, multipart and query arguments under
// the name a PHP application folds them to (leading spaces dropped, spaces,
// dots and an unclosed bracket turned into underscores, the name ending at
// the first NUL), so a rule that selects an argument by name matches those
// entries under the folded key. Aegis waives signatures for arguments named
// literally by the operator: a scoped exception, a declared rich-text field
// or a confirmation applies to the name as the request sent it, never to
// another spelling that happens to fold to it.
//
// Collection.Get reads only the stored names, while FindString also reads the
// folded aliases. When the two counts differ, an alias is filed under the
// key and the lookup fails closed: the values are not confirmed under that
// name.
func literalArgumentValues(col collection.Keyed, key string) []string {
	if col == nil || key == "" {
		return nil
	}
	values := col.Get(key)
	if len(values) == 0 || len(col.FindString(key)) != len(values) {
		return nil
	}
	return values
}
