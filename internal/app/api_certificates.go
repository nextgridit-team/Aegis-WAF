package app

import "net/http"

func (a *App) listCertificates(w http.ResponseWriter, r *http.Request, _ identity) error {
	return a.list(w, r, `SELECT c.id,c.name,c.origin,c.domains,c.issuer,c.not_before,c.not_after,c.account_id,c.challenge_type,c.dns_credential_id,c.renew_before_days,CASE WHEN c.origin='acme' AND c.not_after IS NOT NULL THEN `+certificateRenewalDueSQL+` END AS renewal_due_at,CASE WHEN c.origin='acme' AND c.not_after IS NOT NULL THEN `+certificateRenewalSourceSQL+` END AS renewal_source,c.updated_at,EXISTS(SELECT 1 FROM dns_challenges d JOIN jobs j ON j.id=d.job_id WHERE j.certificate_id=c.id) AS pending_dns_cleanup,CASE WHEN c.not_before IS NULL THEN 'pending' WHEN now()<c.not_before THEN 'not yet valid' WHEN now()>=c.not_after THEN 'expired' ELSE 'valid' END AS validity,coalesce((SELECT jsonb_agg(jsonb_build_object('id',s.id,'name',s.name)) FROM sites s WHERE s.certificate_id=c.id),'[]'::jsonb) AS assigned_sites FROM certificates c ORDER BY c.id`)
}
func (a *App) listAccounts(w http.ResponseWriter, r *http.Request, _ identity) error {
	return a.list(w, r, "SELECT id,directory,email,account_url,tos_accepted_at FROM acme_accounts ORDER BY id")
}
func (a *App) listJobs(w http.ResponseWriter, r *http.Request, _ identity) error {
	return a.list(w, r, `SELECT j.id,j.certificate_id,c.name,j.status,j.attempts,j.next_attempt,j.error,j.updated_at,coalesce((SELECT jsonb_agg(jsonb_build_object('url',o.url,'status',o.status,'error',o.error)) FROM acme_orders o WHERE o.job_id=j.id),'[]'::jsonb) AS orders FROM jobs j JOIN certificates c ON c.id=j.certificate_id ORDER BY j.id DESC LIMIT 100`)
}
