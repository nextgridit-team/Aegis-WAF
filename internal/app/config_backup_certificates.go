package app

import (
	"errors"
	"strings"

	"github.com/jackc/pgx/v5"
)

// importCertificates imports public certificate chains. A certificate the
// deployment already holds is never clobbered: its row may carry a sealed
// private key that matches the local chain, and overwriting the chain would
// break TLS — the stored row is kept and reported as a skip either way.
func (s *importScope) importCertificates() error {
	for _, item := range s.bundle.Certificates {
		if e := s.importCertificate(item); e != nil {
			return e
		}
	}
	return nil
}

// importCertificate upserts one certificate chain by name.
func (s *importScope) importCertificate(item exportCertificate) error {
	name, e := validateImportedCertificate(item)
	if e != nil {
		return e
	}
	var id int64
	var chain string
	e = s.tx.QueryRow(s.ctx, "SELECT id,chain_pem FROM certificates WHERE name=$1", name).Scan(&id, &chain)
	switch {
	case e == nil:
		s.certs[name] = id
		if chain == item.ChainPEM {
			s.report.record("certificates", "skip", name, "public material only; private keys are never exported")
		} else {
			s.report.record("certificates", "skip", name, "kept this deployment's certificate; the bundle's public chain differs")
		}
	case errors.Is(e, pgx.ErrNoRows):
		if e = s.insertImportedCertificate(item, name); e != nil {
			return e
		}
		s.report.record("certificates", "create", name, "public chain only; re-upload the private key or renew via ACME to serve TLS")
	default:
		return e
	}
	return nil
}

// insertImportedCertificate stores a new certificate row from the bundle's
// public material.
func (s *importScope) insertImportedCertificate(item exportCertificate, name string) error {
	var id int64
	e := s.tx.QueryRow(s.ctx, "INSERT INTO certificates(name,origin,domains,chain_pem,issuer,not_before,not_after,challenge_type,renew_before_days) VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9) RETURNING id", name, item.Origin, item.Domains, item.ChainPEM, item.Issuer, item.NotBefore, item.NotAfter, item.ChallengeType, item.RenewBeforeDays).Scan(&id)
	if e != nil {
		return e
	}
	s.certs[name] = id
	return nil
}

// validateImportedCertificate applies the import path's field checks and
// returns the trimmed certificate name.
func validateImportedCertificate(item exportCertificate) (string, error) {
	name, e := validateImportedCertificateFields(item)
	if e != nil {
		return "", e
	}
	if e = validateRenewalWindow(item); e != nil {
		return "", e
	}
	if _, e = domains(item.Domains); e != nil {
		return "", invalid(e.Error())
	}
	if leaf, e := pemLeaf(item.ChainPEM); e != nil || leaf == nil {
		return "", invalid("certificate '" + name + "' has no parseable public chain")
	}
	return name, nil
}

// validateImportedCertificateFields checks the name, origin and challenge
// type the import path requires.
func validateImportedCertificateFields(item exportCertificate) (string, error) {
	name := strings.TrimSpace(item.Name)
	if len(name) < 1 || len(name) > 120 {
		return "", invalid("certificate names must be 1–120 bytes")
	}
	if item.Origin != "upload" && item.Origin != "acme" {
		return "", invalid("certificate origin must be upload or acme")
	}
	if item.ChallengeType != "http-01" && item.ChallengeType != "dns-01" {
		return "", invalid("certificate challenge type must be http-01 or dns-01")
	}
	return name, nil
}

// validateRenewalWindow checks the optional renewal window against the
// range the import allows.
func validateRenewalWindow(item exportCertificate) error {
	if item.RenewBeforeDays != nil && (*item.RenewBeforeDays < 1 || *item.RenewBeforeDays > 365) {
		return invalid("certificate renewal window must be 1–365 days")
	}
	return nil
}
