package app

import (
	"context"
	"fmt"

	"github.com/jackc/pgx/v5/pgxpool"
)

// This file is the sealed-material registry: one descriptor per column pair
// that stores sealed bytes, pairing each read site's AAD reconstruction with
// the guarded UPDATE that moves the row onto the primary key. The drain
// engine that walks it lives in key_rotation.go.

// reseedTarget is one stored secret waiting to move onto the primary key.
type reseedTarget struct {
	id     any    // primary-key value identifying the row
	kid    string // key identifier that sealed the row
	cipher []byte
	suffix string // AAD purpose suffix after the kid prefix
}

// listQuery carries the drain's selection parameters: the ring key
// identifiers to match and the batch bound.
type listQuery struct {
	kids  []string
	limit int
}

// sealedTable describes one column pair storing sealed material: how to count
// rows per key identifier, how to list rows still sealed by ring members, and
// the guarded UPDATE that moves one row onto the primary key.
type sealedTable struct {
	name      string
	count     func(context.Context, *pgxpool.Pool) (map[string]int64, error)
	list      func(context.Context, *pgxpool.Pool, listQuery) ([]reseedTarget, error)
	updateSQL string
}

// countByKid runs a GROUP BY key_id count for one table.
func countByKid(ctx context.Context, db *pgxpool.Pool, sql string) (map[string]int64, error) {
	rows, e := db.Query(ctx, sql)
	if e != nil {
		return nil, e
	}
	defer rows.Close()
	out := map[string]int64{}
	for rows.Next() {
		var kid string
		var n int64
		if e = rows.Scan(&kid, &n); e != nil {
			return nil, e
		}
		out[kid] = n
	}
	return out, rows.Err()
}

// listFixedSuffix lists rows of an integer-primary-key table whose sealed
// column reconstructs a fixed AAD suffix.
func listFixedSuffix(ctx context.Context, db *pgxpool.Pool, q listQuery, sql string, suffix string) ([]reseedTarget, error) {
	rows, e := db.Query(ctx, sql, q.kids, q.limit)
	if e != nil {
		return nil, e
	}
	defer rows.Close()
	var out []reseedTarget
	for rows.Next() {
		var id int64
		var kid string
		var cipher []byte
		if e = rows.Scan(&id, &kid, &cipher); e != nil {
			return nil, e
		}
		out = append(out, reseedTarget{id: id, kid: kid, cipher: cipher, suffix: suffix})
	}
	return out, rows.Err()
}

// listStringIDSuffix lists rows of a string-primary-key table whose AAD
// suffix is built from the primary key and a scope column.
func listStringIDSuffix(ctx context.Context, db *pgxpool.Pool, q listQuery, sql string) ([]reseedTarget, error) {
	rows, e := db.Query(ctx, sql, q.kids, q.limit)
	if e != nil {
		return nil, e
	}
	defer rows.Close()
	var out []reseedTarget
	for rows.Next() {
		var id, kid, scope string
		var cipher []byte
		if e = rows.Scan(&id, &scope, &kid, &cipher); e != nil {
			return nil, e
		}
		out = append(out, reseedTarget{id: id, kid: kid, cipher: cipher, suffix: ":bot-answer:" + id + ":" + scope})
	}
	return out, rows.Err()
}

// listSingleRow lists the one row of a single-row table whose AAD suffix is
// fixed.
func listSingleRow(ctx context.Context, db *pgxpool.Pool, q listQuery, sql string, suffix string) ([]reseedTarget, error) {
	rows, e := db.Query(ctx, sql, q.kids)
	if e != nil {
		return nil, e
	}
	defer rows.Close()
	var out []reseedTarget
	for rows.Next() {
		var kid string
		var cipher []byte
		if e = rows.Scan(&kid, &cipher); e != nil {
			return nil, e
		}
		out = append(out, reseedTarget{id: true, kid: kid, cipher: cipher, suffix: suffix})
	}
	return out, rows.Err()
}

// listProviderSuffix lists the one AI-provider row, whose AAD embeds its
// configured base URL.
func listProviderSuffix(ctx context.Context, db *pgxpool.Pool, q listQuery, sql string) ([]reseedTarget, error) {
	rows, e := db.Query(ctx, sql, q.kids)
	if e != nil {
		return nil, e
	}
	defer rows.Close()
	var out []reseedTarget
	for rows.Next() {
		var base, kid string
		var cipher []byte
		if e = rows.Scan(&base, &kid, &cipher); e != nil {
			return nil, e
		}
		out = append(out, reseedTarget{id: true, kid: kid, cipher: cipher, suffix: ":ai-provider:" + base})
	}
	return out, rows.Err()
}

// listIdentityProviderSuffix lists identity-provider rows, whose AAD embeds
// the row identifier.
func listIdentityProviderSuffix(ctx context.Context, db *pgxpool.Pool, q listQuery, sql string) ([]reseedTarget, error) {
	rows, e := db.Query(ctx, sql, q.kids, q.limit)
	if e != nil {
		return nil, e
	}
	defer rows.Close()
	var out []reseedTarget
	for rows.Next() {
		var id int64
		var kid string
		var cipher []byte
		if e = rows.Scan(&id, &kid, &cipher); e != nil {
			return nil, e
		}
		out = append(out, reseedTarget{id: id, kid: kid, cipher: cipher, suffix: ":identity-provider:" + fmt.Sprint(id)})
	}
	return out, rows.Err()
}

// listTOTPSuffix lists administrator TOTP secrets, whose AAD is derived from
// the row identifier and whether the secret is the confirmed or pending one.
func listTOTPSuffix(ctx context.Context, db *pgxpool.Pool, q listQuery, sql string, pending bool) ([]reseedTarget, error) {
	rows, e := db.Query(ctx, sql, q.kids, q.limit)
	if e != nil {
		return nil, e
	}
	defer rows.Close()
	var out []reseedTarget
	for rows.Next() {
		var id int64
		var kid string
		var cipher []byte
		if e = rows.Scan(&id, &kid, &cipher); e != nil {
			return nil, e
		}
		out = append(out, reseedTarget{id: id, kid: kid, cipher: cipher, suffix: ":" + totpAAD(id, pending)})
	}
	return out, rows.Err()
}

// listApplicationSigningKeySuffix lists application identity token signing
// keys, whose AAD embeds the key identifier.
func listApplicationSigningKeySuffix(ctx context.Context, db *pgxpool.Pool, q listQuery, sql string) ([]reseedTarget, error) {
	rows, e := db.Query(ctx, sql, q.kids, q.limit)
	if e != nil {
		return nil, e
	}
	defer rows.Close()
	var out []reseedTarget
	for rows.Next() {
		var kid, sealing string
		var cipher []byte
		if e = rows.Scan(&kid, &sealing, &cipher); e != nil {
			return nil, e
		}
		out = append(out, reseedTarget{id: kid, kid: sealing, cipher: cipher, suffix: ":application-identity-signing-key:" + kid})
	}
	return out, rows.Err()
}

// resealedTables enumerates every stored secret, in stable table order. Each
// descriptor's suffix mirrors exactly what the read path reconstructs.
var resealedTables = []sealedTable{
	{
		name: "acme_accounts",
		count: func(ctx context.Context, db *pgxpool.Pool) (map[string]int64, error) {
			return countByKid(ctx, db, "SELECT key_id,count(*) FROM acme_accounts GROUP BY key_id")
		},
		list: func(ctx context.Context, db *pgxpool.Pool, q listQuery) ([]reseedTarget, error) {
			return listFixedSuffix(ctx, db, q, "SELECT id,key_id,key_cipher FROM acme_accounts WHERE key_id=ANY($1) ORDER BY id LIMIT $2", ":account")
		},
		updateSQL: "UPDATE acme_accounts SET key_cipher=$1,key_id=$2 WHERE id=$3 AND key_id=$4",
	},
	{
		name: "certificates",
		count: func(ctx context.Context, db *pgxpool.Pool) (map[string]int64, error) {
			return countByKid(ctx, db, "SELECT key_id,count(*) FROM certificates WHERE key_cipher IS NOT NULL GROUP BY key_id")
		},
		list: func(ctx context.Context, db *pgxpool.Pool, q listQuery) ([]reseedTarget, error) {
			return listFixedSuffix(ctx, db, q, "SELECT id,key_id,key_cipher FROM certificates WHERE key_cipher IS NOT NULL AND key_id=ANY($1) ORDER BY id LIMIT $2", ":certificate")
		},
		updateSQL: "UPDATE certificates SET key_cipher=$1,key_id=$2 WHERE id=$3 AND key_id=$4",
	},
	{
		name: "management_auto_certificate",
		count: func(ctx context.Context, db *pgxpool.Pool) (map[string]int64, error) {
			return countByKid(ctx, db, "SELECT key_id,count(*) FROM management_auto_certificate GROUP BY key_id")
		},
		list: func(ctx context.Context, db *pgxpool.Pool, q listQuery) ([]reseedTarget, error) {
			return listSingleRow(ctx, db, q, "SELECT key_id,key_cipher FROM management_auto_certificate WHERE key_id=ANY($1)", managementAutoCertAAD)
		},
		updateSQL: "UPDATE management_auto_certificate SET key_cipher=$1,key_id=$2 WHERE id=$3 AND key_id=$4",
	},
	{
		name: "dns_credentials",
		count: func(ctx context.Context, db *pgxpool.Pool) (map[string]int64, error) {
			return countByKid(ctx, db, "SELECT key_id,count(*) FROM dns_credentials GROUP BY key_id")
		},
		list: func(ctx context.Context, db *pgxpool.Pool, q listQuery) ([]reseedTarget, error) {
			return listFixedSuffix(ctx, db, q, "SELECT id,key_id,token_cipher FROM dns_credentials WHERE key_id=ANY($1) ORDER BY id LIMIT $2", ":dns-credential")
		},
		updateSQL: "UPDATE dns_credentials SET token_cipher=$1,key_id=$2 WHERE id=$3 AND key_id=$4",
	},
	{
		name: "cloudflare_connections",
		count: func(ctx context.Context, db *pgxpool.Pool) (map[string]int64, error) {
			return countByKid(ctx, db, "SELECT key_id,count(*) FROM cloudflare_connections GROUP BY key_id")
		},
		list: func(ctx context.Context, db *pgxpool.Pool, q listQuery) ([]reseedTarget, error) {
			return listSingleRow(ctx, db, q, "SELECT key_id,token_cipher FROM cloudflare_connections WHERE key_id=ANY($1)", cloudflareSealContext)
		},
		updateSQL: "UPDATE cloudflare_connections SET token_cipher=$1,key_id=$2 WHERE id=$3 AND key_id=$4",
	},
	{
		name: "ai_provider",
		count: func(ctx context.Context, db *pgxpool.Pool) (map[string]int64, error) {
			return countByKid(ctx, db, "SELECT key_id,count(*) FROM ai_provider WHERE key_cipher IS NOT NULL GROUP BY key_id")
		},
		list: func(ctx context.Context, db *pgxpool.Pool, q listQuery) ([]reseedTarget, error) {
			return listProviderSuffix(ctx, db, q, "SELECT base_url,key_id,key_cipher FROM ai_provider WHERE key_cipher IS NOT NULL AND key_id=ANY($1)")
		},
		updateSQL: "UPDATE ai_provider SET key_cipher=$1,key_id=$2 WHERE id=$3 AND key_id=$4",
	},
	{
		name: "bot_challenges",
		count: func(ctx context.Context, db *pgxpool.Pool) (map[string]int64, error) {
			return countByKid(ctx, db, "SELECT key_id,count(*) FROM bot_challenges GROUP BY key_id")
		},
		list: func(ctx context.Context, db *pgxpool.Pool, q listQuery) ([]reseedTarget, error) {
			return listStringIDSuffix(ctx, db, q, "SELECT id,scope,key_id,answer_cipher FROM bot_challenges WHERE key_id=ANY($1) ORDER BY id LIMIT $2")
		},
		updateSQL: "UPDATE bot_challenges SET answer_cipher=$1,key_id=$2 WHERE id=$3 AND key_id=$4",
	},
	{
		name: "rate_state",
		count: func(ctx context.Context, db *pgxpool.Pool) (map[string]int64, error) {
			return countByKid(ctx, db, "SELECT key_id,count(*) FROM rate_state WHERE password_cipher IS NOT NULL GROUP BY key_id")
		},
		list: func(ctx context.Context, db *pgxpool.Pool, q listQuery) ([]reseedTarget, error) {
			return listSingleRow(ctx, db, q, "SELECT key_id,password_cipher FROM rate_state WHERE password_cipher IS NOT NULL AND key_id=ANY($1)", ":rate-state-password")
		},
		updateSQL: "UPDATE rate_state SET password_cipher=$1,key_id=$2 WHERE id=$3 AND key_id=$4",
	},
	{
		name: "notification_channels",
		count: func(ctx context.Context, db *pgxpool.Pool) (map[string]int64, error) {
			return countByKid(ctx, db, "SELECT key_id,count(*) FROM notification_channels GROUP BY key_id")
		},
		list: func(ctx context.Context, db *pgxpool.Pool, q listQuery) ([]reseedTarget, error) {
			return listFixedSuffix(ctx, db, q, "SELECT id,key_id,config_cipher FROM notification_channels WHERE key_id=ANY($1) ORDER BY id LIMIT $2", ":notification-channel-v1")
		},
		updateSQL: "UPDATE notification_channels SET config_cipher=$1,key_id=$2 WHERE id=$3 AND key_id=$4",
	},
	{
		name: "identity_providers",
		count: func(ctx context.Context, db *pgxpool.Pool) (map[string]int64, error) {
			return countByKid(ctx, db, "SELECT key_id,count(*) FROM identity_providers WHERE secret_cipher IS NOT NULL GROUP BY key_id")
		},
		list: func(ctx context.Context, db *pgxpool.Pool, q listQuery) ([]reseedTarget, error) {
			return listIdentityProviderSuffix(ctx, db, q, "SELECT id,key_id,secret_cipher FROM identity_providers WHERE secret_cipher IS NOT NULL AND key_id=ANY($1) ORDER BY id LIMIT $2")
		},
		updateSQL: "UPDATE identity_providers SET secret_cipher=$1,key_id=$2 WHERE id=$3 AND key_id=$4",
	},
	{
		name: "administrators.totp_secret",
		count: func(ctx context.Context, db *pgxpool.Pool) (map[string]int64, error) {
			return countByKid(ctx, db, "SELECT totp_key_id,count(*) FROM administrators WHERE totp_secret_cipher IS NOT NULL GROUP BY totp_key_id")
		},
		list: func(ctx context.Context, db *pgxpool.Pool, q listQuery) ([]reseedTarget, error) {
			return listTOTPSuffix(ctx, db, q, "SELECT id,totp_key_id,totp_secret_cipher FROM administrators WHERE totp_secret_cipher IS NOT NULL AND totp_key_id=ANY($1) ORDER BY id LIMIT $2", false)
		},
		updateSQL: "UPDATE administrators SET totp_secret_cipher=$1,totp_key_id=$2 WHERE id=$3 AND totp_key_id=$4",
	},
	{
		name: "administrators.totp_pending",
		count: func(ctx context.Context, db *pgxpool.Pool) (map[string]int64, error) {
			return countByKid(ctx, db, "SELECT totp_pending_key_id,count(*) FROM administrators WHERE totp_pending_cipher IS NOT NULL GROUP BY totp_pending_key_id")
		},
		list: func(ctx context.Context, db *pgxpool.Pool, q listQuery) ([]reseedTarget, error) {
			return listTOTPSuffix(ctx, db, q, "SELECT id,totp_pending_key_id,totp_pending_cipher FROM administrators WHERE totp_pending_cipher IS NOT NULL AND totp_pending_key_id=ANY($1) ORDER BY id LIMIT $2", true)
		},
		updateSQL: "UPDATE administrators SET totp_pending_cipher=$1,totp_pending_key_id=$2 WHERE id=$3 AND totp_pending_key_id=$4",
	},
	{
		name: "application_identity_signing_keys",
		count: func(ctx context.Context, db *pgxpool.Pool) (map[string]int64, error) {
			return countByKid(ctx, db, "SELECT key_id,count(*) FROM application_identity_signing_keys GROUP BY key_id")
		},
		list: func(ctx context.Context, db *pgxpool.Pool, q listQuery) ([]reseedTarget, error) {
			return listApplicationSigningKeySuffix(ctx, db, q, "SELECT kid,key_id,private_key_cipher FROM application_identity_signing_keys WHERE key_id=ANY($1) ORDER BY kid LIMIT $2")
		},
		updateSQL: "UPDATE application_identity_signing_keys SET private_key_cipher=$1,key_id=$2 WHERE kid=$3 AND key_id=$4",
	},
}
