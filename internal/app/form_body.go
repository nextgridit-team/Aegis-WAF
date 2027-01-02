package app

import "net/http"

// isURLEncodedForm reports whether the request declares the urlencoded form
// media type. Content-Type parameters such as charset do not change the type.
func isURLEncodedForm(r *http.Request) bool {
	return requestContentType(r) == "application/x-www-form-urlencoded"
}
