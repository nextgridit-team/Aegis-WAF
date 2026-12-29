package app

import "net/http"

// certificateRoutes registers the certificate, ACME account and issuance
// job routes of the management API.
func certificateRoutes(a *App, m *http.ServeMux) {
	m.HandleFunc("GET /api/certificates", a.wrap(true, a.listCertificates))
	m.HandleFunc("POST /api/certificates", a.wrap(true, a.upload))
	m.HandleFunc("PUT /api/certificates/{id}", a.wrap(true, a.upload))
	m.HandleFunc("DELETE /api/certificates/{id}", a.wrap(true, a.deleteCertificate))
	m.HandleFunc("GET /api/acme/directory", a.wrap(true, a.directoryTerms))
	m.HandleFunc("GET /api/acme/accounts", a.wrap(true, a.listAccounts))
	m.HandleFunc("POST /api/acme/accounts", a.wrap(true, a.registerAccount))
	m.HandleFunc("POST /api/acme/certificates", a.wrap(true, a.issue))
	m.HandleFunc("POST /api/certificates/{id}/renew", a.wrap(true, a.renewCertificate))
	m.HandleFunc("PUT /api/certificates/{id}/renewal", a.wrap(true, a.updateCertificateRenewal))
	m.HandleFunc("GET /api/acme/jobs", a.wrap(true, a.listJobs))
	m.HandleFunc("POST /api/acme/jobs/{id}/retry", a.wrap(true, a.retryJob))
}

func init() { registerRoutes(certificateRoutes) }
