package app

import (
	"context"
	"fmt"
	"net/http"
	"strings"

	"crypto/subtle"
	"errors"

	"github.com/coreos/go-oidc/v3/oidc"
	"github.com/jackc/pgx/v5"
	"golang.org/x/oauth2"
)

// Administrator single sign-on (OIDC): what a verified identity becomes.
// adminSSOVerify checks the provider's ID token here; the resulting
// identity resolves to an account and a session minted exactly like a
// local sign-in's.

// adminSSOIdentity is the provider-side identity an account maps to.
type adminSSOIdentity struct {
	Issuer   string
	Subject  string
	Username string
}

// adminSSOVerify exchanges the authorization code with PKCE and
// verifies the ID token's signature, issuer, audience and nonce before
// anything else happens.
func (a *App) adminSSOVerify(r *http.Request, s storedAdminSSO, code, nonce, verifier string) (adminSSOIdentity, string, error) {
	release, e := a.identityWork(r)
	if e != nil {
		return adminSSOIdentity{}, "", e
	}
	defer release()
	provider, config, ctx, e := a.adminSSOProvider(r.Context(), s, r)
	if e != nil {
		return adminSSOIdentity{}, "", e
	}
	oauth, e := config.Exchange(ctx, code, oauth2.VerifierOption(verifier))
	if e != nil {
		return adminSSOIdentity{}, "", apiError{401, "identity provider rejected the sign-in code"}
	}
	rawID, ok := oauth.Extra("id_token").(string)
	if !ok || rawID == "" {
		return adminSSOIdentity{}, "", apiError{401, "identity provider returned no ID token"}
	}
	idToken, e := provider.Verifier(&oidc.Config{ClientID: s.ClientID}).Verify(ctx, rawID)
	if e != nil {
		return adminSSOIdentity{}, "", apiError{401, "identity provider token was rejected"}
	}
	if subtle.ConstantTimeCompare([]byte(idToken.Nonce), []byte(nonce)) != 1 {
		return adminSSOIdentity{}, "", apiError{401, "identity provider token was replayed"}
	}
	return a.adminSSOIDTokenIdentity(r, s, idToken)
}

// adminSSOIDTokenIdentity reads the verified ID token into the identity
// and role the workspace will act on. A token without a recognized role
// or a usable account name is refused and audited, never defaulted.
func (a *App) adminSSOIDTokenIdentity(r *http.Request, s storedAdminSSO, idToken *oidc.IDToken) (adminSSOIdentity, string, error) {
	var claims struct {
		Subject           string `json:"sub"`
		PreferredUsername string `json:"preferred_username"`
		Email             string `json:"email"`
	}
	if e := idToken.Claims(&claims); e != nil {
		return adminSSOIdentity{}, "", apiError{401, "identity provider token carried unusable claims"}
	}
	role := adminSSORoleClaim(idToken, s.RoleClaim)
	if claims.Subject == "" || len(claims.Subject) > 255 || !validAdministratorRole(role) {
		if e := a.auditProviderRefusal(r); e != nil {
			return adminSSOIdentity{}, "", e
		}
		return adminSSOIdentity{}, "", apiError{403, "identity provider did not grant a recognized administrator role"}
	}
	identity := adminSSOIdentity{Issuer: s.Issuer, Subject: claims.Subject, Username: adminSSOUsername(claims.PreferredUsername, claims.Email, claims.Subject)}
	if identity.Username == "" {
		if e := a.auditProviderRefusal(r); e != nil {
			return adminSSOIdentity{}, "", e
		}
		return adminSSOIdentity{}, "", apiError{403, "identity provider did not supply a usable account name"}
	}
	return identity, role, nil
}

// adminSSORoleClaim reads the configured claim, which may be a string or
// a list carrying exactly one role. Anything else is not a role.
func adminSSORoleClaim(idToken *oidc.IDToken, claim string) string {
	var raw map[string]any
	if e := idToken.Claims(&raw); e != nil {
		return ""
	}
	switch v := raw[claim].(type) {
	case string:
		return v
	case []any:
		if len(v) == 1 {
			if s, ok := v[0].(string); ok {
				return s
			}
		}
	}
	return ""
}

// adminSSOUsername picks the account name: the provider's username
// first, then email, then a subject-derived name. A name collision with
// an unrelated local account never links to it — the suffix keeps the
// provisioned account distinct.
func adminSSOUsername(preferred, email, subject string) string {
	name := strings.TrimSpace(preferred)
	if name == "" {
		name = strings.TrimSpace(email)
	}
	if name == "" {
		name = "sso-" + subject
	}
	if len(name) > 56 {
		name = name[:56]
	}
	if len(name) < 3 || strings.ContainsAny(name, "\x00\r\n") {
		return ""
	}
	return name
}

// adminSSOAccount maps the provider identity to an administrator
// account: provisioning on first sight, then applying the provider's
// role — with the last-owner invariant enforced.
func (a *App) adminSSOAccount(r *http.Request, tx pgx.Tx, s storedAdminSSO, identity adminSSOIdentity, role string) (int64, error) {
	if _, e := tx.Exec(r.Context(), "SELECT pg_advisory_xact_lock(700040)"); e != nil {
		return 0, e
	}
	var adminID int64
	var currentRole string
	e := tx.QueryRow(r.Context(), "SELECT i.admin_id,a.role FROM admin_sso_identities i JOIN administrators a ON a.id=i.admin_id WHERE i.issuer=$1 AND i.subject=$2 FOR UPDATE OF a", s.Issuer, identity.Subject).Scan(&adminID, &currentRole)
	if errors.Is(e, pgx.ErrNoRows) {
		return adminSSOProvision(r.Context(), tx, identity, role)
	}
	if e != nil {
		return 0, e
	}
	if currentRole != role {
		if e = a.adminSSOApplyRole(r, tx, adminSSORoleChange{AdminID: adminID, Username: identity.Username, Current: currentRole, Next: role}); e != nil {
			return 0, e
		}
	}
	return adminID, nil
}

// adminSSORoleChange is one provider-driven role transition for an
// existing administrator account.
type adminSSORoleChange struct {
	AdminID  int64
	Username string
	Current  string
	Next     string
}

// adminSSOApplyRole follows the provider's role claim, but never at the
// cost of the last owner: demoting the final owner is refused, and the
// local recovery owner must adjust the workspace first.
func (a *App) adminSSOApplyRole(r *http.Request, tx pgx.Tx, change adminSSORoleChange) error {
	var owners int
	if e := tx.QueryRow(r.Context(), "SELECT count(*) FROM administrators WHERE role='owner' AND id<>$1", change.AdminID).Scan(&owners); e != nil {
		return e
	}
	if change.Current == "owner" && owners == 0 {
		if e := a.auditProviderRefusal(r); e != nil {
			return e
		}
		return apiError{409, "this sign-in would remove the last owner; use a local administrator to adjust roles"}
	}
	if _, e := tx.Exec(r.Context(), "UPDATE administrators SET role=$2 WHERE id=$1", change.AdminID, change.Next); e != nil {
		return e
	}
	return audit(r.Context(), tx, change.Username, "administrator.role_changed", fmt.Sprintf("%d:%s->%s", change.AdminID, change.Current, change.Next))
}

// adminSSOProvision creates the administrator account and its identity
// mapping in one transaction. The account has no local password.
func adminSSOProvision(ctx context.Context, tx pgx.Tx, identity adminSSOIdentity, role string) (int64, error) {
	username := identity.Username
	for attempt := 0; ; attempt++ {
		if attempt > 3 {
			return 0, apiError{409, "no administrator name is available for this identity"}
		}
		var exists bool
		if e := tx.QueryRow(ctx, "SELECT EXISTS(SELECT 1 FROM administrators WHERE username=$1)", username).Scan(&exists); e != nil {
			return 0, e
		}
		if !exists {
			break
		}
		// A collision with an unrelated local account never links to it:
		// the identity's own hash suffix keeps the accounts distinct.
		suffix := fmt.Sprintf("-%s", hash(identity.Issuer + " " + identity.Subject)[:8])
		if attempt > 0 {
			suffix = fmt.Sprintf("%s-%d", suffix, attempt)
		}
		username = identity.Username + suffix
		if len(username) > 64 {
			username = identity.Username[:64-len(suffix)] + suffix
		}
	}
	var id int64
	if e := tx.QueryRow(ctx, "INSERT INTO administrators(username,password_hash,role) VALUES($1,NULL,$2) RETURNING id", username, role).Scan(&id); e != nil {
		return 0, e
	}
	if _, e := tx.Exec(ctx, "INSERT INTO admin_sso_identities(issuer,subject,admin_id) VALUES($1,$2,$3)", identity.Issuer, identity.Subject, id); e != nil {
		return 0, e
	}
	if e := audit(ctx, tx, username, "administrator.created", fmt.Sprintf("%d:role=%s,via=sso", id, role)); e != nil {
		return 0, e
	}
	return id, nil
}

// adminSSOSession mints the administrator session and its audit row,
// exactly like a local sign-in.
func (a *App) adminSSOSession(ctx context.Context, r *http.Request, tx pgx.Tx, adminID int64, username string) (adminSession, error) {
	session, e := a.createAdminSession(ctx, r, tx, adminID)
	if e != nil {
		return session, e
	}
	if e = audit(ctx, tx, username, "login.succeeded", "management"); e != nil {
		return session, e
	}
	return session, nil
}

// adminSSOConfigGet returns the provider configuration without the
