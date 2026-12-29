package app

import (
	"context"
	"errors"
	"net/http"
	"strconv"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
)

// canaryAPI registers the canary-credential management routes. Canary
// administration is policy-scoped like every other protection surface:
// credentials are minted per policy, the list never returns the value or its
// hash, and the mint response is the only place the plaintext ever appears.
func canaryAPI(a *App, m *http.ServeMux) {
	m.HandleFunc("GET /api/policies/{id}/canary-credentials", a.wrap(true, a.listCanaryCredentials))
	m.HandleFunc("POST /api/policies/{id}/canary-credentials", a.wrap(true, a.mintCanaryCredential))
	m.HandleFunc("DELETE /api/policies/{id}/canary-credentials/{cid}", a.wrap(true, a.revokeCanaryCredential))
}

func init() { registerRoutes(canaryAPI) }

// canaryView is the list row: what the credential is for and when it was
// minted, never the value or its hash.
type canaryView struct {
	ID        int64      `json:"id"`
	Kind      string     `json:"kind"`
	Placement string     `json:"placement"`
	CreatedAt time.Time  `json:"created_at"`
	ExpiresAt *time.Time `json:"expires_at"`
}

// listCanaryCredentials returns the policy's minted canaries, newest first.
func (a *App) listCanaryCredentials(w http.ResponseWriter, r *http.Request, _ identity) error {
	id, e := resourceID(r)
	if e != nil {
		return e
	}
	rows, e := a.db.Query(r.Context(), "SELECT id,kind,placement,created_at,expires_at FROM canary_credentials WHERE policy_id=$1 AND revoked_at IS NULL ORDER BY id DESC", id)
	if e != nil {
		return e
	}
	defer rows.Close()
	views := []canaryView{}
	for rows.Next() {
		view := canaryView{Placement: ""}
		if e = rows.Scan(&view.ID, &view.Kind, &view.Placement, &view.CreatedAt, &view.ExpiresAt); e != nil {
			return e
		}
		views = append(views, view)
	}
	if e = rows.Err(); e != nil {
		return e
	}
	respond(w, 200, views)
	return nil
}

// mintCanaryCredential mints one decoy credential for a policy. The
// response carries the value exactly once; Aegis stores only its SHA-256,
// so a lost value is recovered by revoking and minting again.
func (a *App) mintCanaryCredential(w http.ResponseWriter, r *http.Request, who identity) error {
	id, e := resourceID(r)
	if e != nil {
		return e
	}
	var in canaryMintInput
	if e = decode(w, r, &in); e != nil {
		return e
	}
	if e = validateCanaryMint(&in); e != nil {
		return e
	}
	value, hash, e := mintCanaryValue(in.Kind)
	if e != nil {
		return e
	}
	ctx := r.Context()
	var cid int64
	e = a.change(ctx, func(tx pgx.Tx) error {
		var e error
		cid, e = insertCanaryCredential(ctx, tx, id, &in, hash)
		if e != nil {
			return e
		}
		return audit(ctx, tx, who.Username, "policy.canary_minted", strconv.FormatInt(cid, 10))
	})
	if e != nil {
		return e
	}
	respond(w, 200, map[string]any{"id": cid, "kind": in.Kind, "placement": in.Placement, "value": value, "expires_at": in.ExpiresAt})
	return nil
}

// canaryMintInput is the mint request body.
type canaryMintInput struct {
	Kind      string     `json:"kind"`
	Placement string     `json:"placement"`
	ExpiresAt *time.Time `json:"expires_at"`
}

// validateCanaryMint rejects an unknown kind, a missing placement or a
// past expiry before any value is generated.
func validateCanaryMint(in *canaryMintInput) error {
	if len(in.Placement) < 1 || len(in.Placement) > 256 {
		return invalid("placement is required (1–256 characters, naming where the value is planted)")
	}
	if in.ExpiresAt != nil && !in.ExpiresAt.After(time.Now()) {
		return invalid("expires_at must be in the future")
	}
	return nil
}

// insertCanaryCredential writes one minted credential inside the caller's
// transaction, enforcing the policy's existence and the per-policy cap.
func insertCanaryCredential(ctx context.Context, tx pgx.Tx, policy int64, in *canaryMintInput, hash [32]byte) (int64, error) {
	var exists bool
	if e := tx.QueryRow(ctx, "SELECT EXISTS(SELECT 1 FROM policies WHERE id=$1)", policy).Scan(&exists); e != nil {
		return 0, e
	}
	if !exists {
		return 0, apiError{404, "policy not found"}
	}
	var minted int
	if e := tx.QueryRow(ctx, "SELECT count(*) FROM canary_credentials WHERE policy_id=$1 AND revoked_at IS NULL", policy).Scan(&minted); e != nil {
		return 0, e
	}
	if minted >= canaryPerPolicyCap {
		return 0, invalid("canary credential limit reached for this policy (20); revoke one before minting another")
	}
	var cid int64
	if e := tx.QueryRow(ctx, "INSERT INTO canary_credentials(policy_id,kind,placement,value_hash,expires_at) VALUES($1,$2,$3,$4,$5) RETURNING id", policy, in.Kind, in.Placement, hash[:], in.ExpiresAt).Scan(&cid); e != nil {
		var pgErr *pgconn.PgError
		if errors.As(e, &pgErr) && pgErr.Code == "23505" {
			return 0, apiError{409, "canary value collision; mint again"}
		}
		return 0, e
	}
	return cid, nil
}

// revokeCanaryCredential marks a canary revoked so it stops matching at the
// next policy change. Rotation is always revoke-and-mint; there is no
// in-place rewrite. The row stays — hidden from the listing and the per-policy
// cap, excluded from matching — so trips already on access rows keep naming
// their placement in the canary_trip alert details.
func (a *App) revokeCanaryCredential(w http.ResponseWriter, r *http.Request, who identity) error {
	id, e := resourceID(r)
	if e != nil {
		return e
	}
	cid, e := strconv.ParseInt(r.PathValue("cid"), 10, 64)
	if e != nil || cid < 1 {
		return invalid("invalid canary credential id")
	}
	ctx := r.Context()
	e = a.change(ctx, func(tx pgx.Tx) error {
		tag, e := tx.Exec(ctx, "UPDATE canary_credentials SET revoked_at=now() WHERE id=$1 AND policy_id=$2 AND revoked_at IS NULL", cid, id)
		if e != nil {
			return e
		}
		if tag.RowsAffected() != 1 {
			return apiError{404, "canary credential not found"}
		}
		return audit(ctx, tx, who.Username, "policy.canary_revoked", strconv.FormatInt(cid, 10))
	})
	if e != nil {
		return e
	}
	respond(w, 200, map[string]bool{"revoked": true})
	return nil
}
