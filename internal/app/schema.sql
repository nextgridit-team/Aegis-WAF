CREATE TABLE IF NOT EXISTS schema_version(version int PRIMARY KEY);
INSERT INTO schema_version VALUES (1) ON CONFLICT DO NOTHING;
CREATE TABLE IF NOT EXISTS config_version(id boolean PRIMARY KEY DEFAULT true CHECK(id), version bigint NOT NULL DEFAULT 1);
INSERT INTO config_version(id) VALUES(true) ON CONFLICT DO NOTHING;
CREATE TABLE IF NOT EXISTS administrators(id bigserial PRIMARY KEY, username text UNIQUE NOT NULL, password_hash text NOT NULL);
CREATE TABLE IF NOT EXISTS sessions(token_hash text PRIMARY KEY, admin_id bigint NOT NULL REFERENCES administrators, csrf text NOT NULL, expires_at timestamptz NOT NULL);
CREATE INDEX IF NOT EXISTS sessions_expiry ON sessions(expires_at);
CREATE TABLE IF NOT EXISTS login_limits(bucket text PRIMARY KEY, attempts int NOT NULL, expires_at timestamptz NOT NULL);
CREATE TABLE IF NOT EXISTS acme_accounts(id bigserial PRIMARY KEY, directory text UNIQUE NOT NULL, email text NOT NULL, key_cipher bytea NOT NULL, key_id text NOT NULL, account_url text NOT NULL, tos_accepted_at timestamptz NOT NULL DEFAULT now());
CREATE TABLE IF NOT EXISTS certificates(id bigserial PRIMARY KEY, name text NOT NULL CHECK(length(name) BETWEEN 1 AND 120), origin text NOT NULL CHECK(origin IN ('upload','acme')), domains text[] NOT NULL, chain_pem text NOT NULL DEFAULT '', key_cipher bytea, key_id text, issuer text NOT NULL DEFAULT '', not_before timestamptz, not_after timestamptz, account_id bigint REFERENCES acme_accounts, updated_at timestamptz NOT NULL DEFAULT now());
CREATE TABLE IF NOT EXISTS sites(id bigserial PRIMARY KEY, name text NOT NULL, hostnames text[] NOT NULL, upstream text NOT NULL, certificate_id bigint REFERENCES certificates, redirect_https boolean NOT NULL DEFAULT true, preserve_host boolean NOT NULL DEFAULT true, enabled boolean NOT NULL DEFAULT true);
CREATE TABLE IF NOT EXISTS site_hosts(hostname text PRIMARY KEY, site_id bigint NOT NULL REFERENCES sites ON DELETE CASCADE);
CREATE TABLE IF NOT EXISTS jobs(id bigserial PRIMARY KEY, certificate_id bigint NOT NULL REFERENCES certificates, status text NOT NULL DEFAULT 'queued' CHECK(status IN ('queued','running','retry','succeeded')), attempts int NOT NULL DEFAULT 0, next_attempt timestamptz NOT NULL DEFAULT now(), error text NOT NULL DEFAULT '', owner text NOT NULL DEFAULT '', updated_at timestamptz NOT NULL DEFAULT now());
CREATE UNIQUE INDEX IF NOT EXISTS one_active_job ON jobs(certificate_id) WHERE status IN ('queued','running','retry');
CREATE TABLE IF NOT EXISTS acme_orders(id bigserial PRIMARY KEY, job_id bigint NOT NULL REFERENCES jobs, url text NOT NULL, status text NOT NULL, error text NOT NULL DEFAULT '', created_at timestamptz NOT NULL DEFAULT now());
CREATE TABLE IF NOT EXISTS acme_challenges(hostname text NOT NULL, token text NOT NULL, response text NOT NULL, job_id bigint NOT NULL REFERENCES jobs, expires_at timestamptz NOT NULL, PRIMARY KEY(hostname,token));
CREATE TABLE IF NOT EXISTS audit_events(id bigserial PRIMARY KEY, at timestamptz NOT NULL DEFAULT now(), actor text NOT NULL, action text NOT NULL, resource text NOT NULL);
CREATE TABLE IF NOT EXISTS access_logs(id bigserial PRIMARY KEY, at timestamptz NOT NULL, site_id bigint NOT NULL, method text NOT NULL, status int NOT NULL, duration_ms bigint NOT NULL, peer text NOT NULL);
CREATE INDEX IF NOT EXISTS access_logs_at ON access_logs(at);
-- Version 2: bounded declarative rules and opt-in, expiring traffic evidence.
CREATE TABLE IF NOT EXISTS rules(id bigserial PRIMARY KEY, site_id bigint NOT NULL REFERENCES sites ON DELETE CASCADE, spec jsonb NOT NULL, enabled boolean NOT NULL DEFAULT false, expires_at timestamptz, revision bigint NOT NULL DEFAULT 1, created_at timestamptz NOT NULL DEFAULT now(), updated_at timestamptz NOT NULL DEFAULT now());
CREATE INDEX IF NOT EXISTS rules_site ON rules(site_id);
CREATE TABLE IF NOT EXISTS rule_revisions(id bigserial PRIMARY KEY, rule_id bigint NOT NULL REFERENCES rules ON DELETE CASCADE, spec jsonb NOT NULL, enabled boolean NOT NULL, expires_at timestamptz, at timestamptz NOT NULL DEFAULT now(), actor text NOT NULL);
CREATE TABLE IF NOT EXISTS traffic_settings(site_id bigint PRIMARY KEY REFERENCES sites ON DELETE CASCADE, settings jsonb NOT NULL);
CREATE TABLE IF NOT EXISTS traffic_evidence(id text PRIMARY KEY, at timestamptz NOT NULL, site_id bigint NOT NULL REFERENCES sites ON DELETE CASCADE, expires_at timestamptz NOT NULL, data jsonb NOT NULL);
CREATE INDEX IF NOT EXISTS traffic_evidence_site_at ON traffic_evidence(site_id,at DESC);
CREATE INDEX IF NOT EXISTS traffic_evidence_expiry ON traffic_evidence(expires_at);
CREATE INDEX IF NOT EXISTS traffic_evidence_at ON traffic_evidence(at);
ALTER TABLE access_logs ADD COLUMN IF NOT EXISTS rule_results jsonb NOT NULL DEFAULT '[]';
ALTER TABLE access_logs ADD COLUMN IF NOT EXISTS event_id text NOT NULL DEFAULT '';
INSERT INTO schema_version VALUES (2) ON CONFLICT DO NOTHING;
-- Version 3: encrypted Cloudflare DNS credentials and per-certificate challenge selection.
CREATE TABLE IF NOT EXISTS dns_credentials(id bigserial PRIMARY KEY,name text NOT NULL,token_cipher bytea NOT NULL,key_id text NOT NULL,created_at timestamptz NOT NULL DEFAULT now(),updated_at timestamptz NOT NULL DEFAULT now());
ALTER TABLE certificates ADD COLUMN IF NOT EXISTS challenge_type text NOT NULL DEFAULT 'http-01' CHECK(challenge_type IN ('http-01','dns-01'));
ALTER TABLE certificates ADD COLUMN IF NOT EXISTS dns_credential_id bigint REFERENCES dns_credentials(id);
INSERT INTO schema_version VALUES(3) ON CONFLICT DO NOTHING;
CREATE TABLE IF NOT EXISTS dns_challenges(id bigserial PRIMARY KEY,job_id bigint NOT NULL REFERENCES jobs(id) ON DELETE CASCADE,credential_id bigint NOT NULL REFERENCES dns_credentials(id),zone_id text NOT NULL,record_id text NOT NULL,created_at timestamptz NOT NULL DEFAULT now());
CREATE INDEX IF NOT EXISTS dns_challenges_job ON dns_challenges(job_id);

-- Version 4: per-application protection and replica telemetry.
CREATE TABLE IF NOT EXISTS protection_settings(site_id bigint PRIMARY KEY REFERENCES sites ON DELETE CASCADE, settings jsonb NOT NULL);
CREATE TABLE IF NOT EXISTS geo_database(id boolean PRIMARY KEY DEFAULT true CHECK(id), data bytea NOT NULL, updated_at timestamptz NOT NULL DEFAULT now());
CREATE TABLE IF NOT EXISTS replica_metrics(id text PRIMARY KEY, at timestamptz NOT NULL, data jsonb NOT NULL);
ALTER TABLE replica_metrics ADD COLUMN IF NOT EXISTS dropped_logs bigint NOT NULL DEFAULT 0;
ALTER TABLE access_logs ADD COLUMN IF NOT EXISTS country text NOT NULL DEFAULT '';
ALTER TABLE access_logs ADD COLUMN IF NOT EXISTS blocked boolean NOT NULL DEFAULT false;
ALTER TABLE access_logs ADD COLUMN IF NOT EXISTS signals jsonb NOT NULL DEFAULT '[]';
CREATE INDEX IF NOT EXISTS access_logs_site_at ON access_logs(site_id,at);
INSERT INTO schema_version VALUES(4) ON CONFLICT DO NOTHING;

-- Version 5: source candidates are separate from live rules.
CREATE TABLE IF NOT EXISTS rule_feeds(id serial PRIMARY KEY,name text NOT NULL,url text NOT NULL,site_id bigint NOT NULL REFERENCES sites ON DELETE CASCADE,etag text NOT NULL DEFAULT '',last_attempt timestamptz,last_success timestamptz,next_sync timestamptz NOT NULL DEFAULT now(),error text NOT NULL DEFAULT '');
CREATE TABLE IF NOT EXISTS rule_feed_items(feed_id int NOT NULL REFERENCES rule_feeds ON DELETE CASCADE,entry_id text NOT NULL,spec jsonb NOT NULL,available boolean NOT NULL DEFAULT true,imported_spec jsonb,rule_id bigint REFERENCES rules ON DELETE SET NULL,PRIMARY KEY(feed_id,entry_id));
INSERT INTO schema_version VALUES(5) ON CONFLICT DO NOTHING;

-- Version 6: per-application headers and scoped protection exceptions.
CREATE TABLE IF NOT EXISTS proxy_headers(site_id bigint PRIMARY KEY REFERENCES sites ON DELETE CASCADE,settings jsonb NOT NULL);
ALTER TABLE access_logs ADD COLUMN IF NOT EXISTS protection_exemptions jsonb NOT NULL DEFAULT '[]';
INSERT INTO schema_version VALUES(6) ON CONFLICT DO NOTHING;

-- Version 7: provider connection settings and reusable source-scoped policies.
CREATE TABLE IF NOT EXISTS ai_provider(id boolean PRIMARY KEY DEFAULT true CHECK(id),base_url text NOT NULL,key_cipher bytea,key_id text NOT NULL,model text NOT NULL,models jsonb NOT NULL,checked_at timestamptz,revision bigint NOT NULL DEFAULT 1);
CREATE TABLE IF NOT EXISTS policies(id bigserial PRIMARY KEY,spec jsonb NOT NULL,revision bigint NOT NULL DEFAULT 1);
CREATE TABLE IF NOT EXISTS policy_assignments(policy_id bigint NOT NULL REFERENCES policies ON DELETE CASCADE,site_id bigint NOT NULL REFERENCES sites ON DELETE CASCADE,source_cidrs text[] NOT NULL,priority int NOT NULL,PRIMARY KEY(policy_id,site_id),CHECK((cardinality(source_cidrs)=0 AND priority=10000) OR(cardinality(source_cidrs)>0 AND priority>=0 AND priority<10000)));
CREATE TABLE IF NOT EXISTS policy_revisions(policy_id bigint NOT NULL REFERENCES policies ON DELETE CASCADE,revision bigint NOT NULL,spec jsonb NOT NULL,actor text NOT NULL,at timestamptz NOT NULL DEFAULT now(),PRIMARY KEY(policy_id,revision));
ALTER TABLE access_logs ADD COLUMN IF NOT EXISTS policy_id bigint NOT NULL DEFAULT 0;
ALTER TABLE access_logs ADD COLUMN IF NOT EXISTS policy_revision bigint NOT NULL DEFAULT 0;
ALTER TABLE access_logs ADD COLUMN IF NOT EXISTS policy_name text NOT NULL DEFAULT '';
INSERT INTO schema_version VALUES(7) ON CONFLICT DO NOTHING;

ALTER TABLE replica_metrics ADD COLUMN IF NOT EXISTS system jsonb NOT NULL DEFAULT '{}';

-- Version 8: immutable managed signature bundles and request-inspection metadata.
CREATE TABLE IF NOT EXISTS signature_sets(id text PRIMARY KEY,name text NOT NULL,version text NOT NULL,digest text NOT NULL,rule_count int NOT NULL,files jsonb NOT NULL,created_at timestamptz NOT NULL DEFAULT now());
ALTER TABLE access_logs ADD COLUMN IF NOT EXISTS managed_signatures jsonb NOT NULL DEFAULT '{}';
INSERT INTO schema_version VALUES(8) ON CONFLICT DO NOTHING;

-- Version 9: one-time provisioned baseline policy, editable and removable.
CREATE TABLE IF NOT EXISTS built_in_policies(key text PRIMARY KEY,policy_id bigint REFERENCES policies ON DELETE SET NULL,created_at timestamptz NOT NULL DEFAULT now());
INSERT INTO schema_version VALUES(9) ON CONFLICT DO NOTHING;

-- Version 10: explicit per-policy network decisions and regional telemetry.
ALTER TABLE access_logs ADD COLUMN IF NOT EXISTS network_access jsonb NOT NULL DEFAULT '{}';
ALTER TABLE access_logs ADD COLUMN IF NOT EXISTS region_code text NOT NULL DEFAULT '';
ALTER TABLE access_logs ADD COLUMN IF NOT EXISTS region_name text NOT NULL DEFAULT '';
INSERT INTO schema_version VALUES(10) ON CONFLICT DO NOTHING;

CREATE TABLE IF NOT EXISTS geo_region_database(id boolean PRIMARY KEY DEFAULT true CHECK(id),data bytea NOT NULL,updated_at timestamptz NOT NULL DEFAULT now());
CREATE TABLE IF NOT EXISTS geo_sources(kind text PRIMARY KEY CHECK(kind IN ('country','city')),enabled boolean NOT NULL DEFAULT true,auto_sync boolean NOT NULL DEFAULT false,status text NOT NULL DEFAULT 'queued' CHECK(status IN ('queued','running','ready','retry','disabled')),owner text NOT NULL DEFAULT '',lease_until timestamptz,next_sync timestamptz NOT NULL DEFAULT now(),last_attempt timestamptz,last_success timestamptz,source_month text NOT NULL DEFAULT '',attempts int NOT NULL DEFAULT 0,error text NOT NULL DEFAULT '');

-- Version 11: reusable address objects and flat groups. Membership is validated
-- transactionally under config_version's write lock alongside every consumer.
CREATE TABLE IF NOT EXISTS address_objects(id bigserial PRIMARY KEY,name text NOT NULL,description text NOT NULL DEFAULT '',value text NOT NULL,updated_at timestamptz NOT NULL DEFAULT now());
CREATE UNIQUE INDEX IF NOT EXISTS address_objects_name ON address_objects(lower(name));
CREATE TABLE IF NOT EXISTS address_groups(id bigserial PRIMARY KEY,name text NOT NULL,description text NOT NULL DEFAULT '',object_ids bigint[] NOT NULL,updated_at timestamptz NOT NULL DEFAULT now());
CREATE UNIQUE INDEX IF NOT EXISTS address_groups_name ON address_groups(lower(name));
INSERT INTO schema_version VALUES(11) ON CONFLICT DO NOTHING;

-- Version 12: opt-in agent endpoint and hashed, scoped, expiring bearer keys.
CREATE TABLE IF NOT EXISTS agent_access(id boolean PRIMARY KEY DEFAULT true CHECK(id),enabled boolean NOT NULL DEFAULT false);
INSERT INTO agent_access(id) VALUES(true) ON CONFLICT DO NOTHING;
CREATE TABLE IF NOT EXISTS agent_keys(id bigserial PRIMARY KEY,name text NOT NULL,prefix text NOT NULL,token_hash text UNIQUE NOT NULL,scopes jsonb NOT NULL,allowed_addresses jsonb NOT NULL,created_at timestamptz NOT NULL DEFAULT now(),expires_at timestamptz NOT NULL,revoked_at timestamptz);
INSERT INTO schema_version VALUES(12) ON CONFLICT DO NOTHING;

-- Version 13: record response provenance independently of HTTP status.
ALTER TABLE access_logs ADD COLUMN IF NOT EXISTS response_source text NOT NULL DEFAULT '';
INSERT INTO schema_version VALUES(13) ON CONFLICT DO NOTHING;

-- Version 14: explicit local-network display location, independent of Geo enforcement.
ALTER TABLE address_objects ADD COLUMN IF NOT EXISTS is_local boolean NOT NULL DEFAULT false;
CREATE TABLE IF NOT EXISTS local_location(id boolean PRIMARY KEY DEFAULT true CHECK(id),public_ip text NOT NULL DEFAULT '');
INSERT INTO local_location(id) VALUES(true) ON CONFLICT DO NOTHING;
ALTER TABLE access_logs ADD COLUMN IF NOT EXISTS observed_country text NOT NULL DEFAULT '';
ALTER TABLE access_logs ADD COLUMN IF NOT EXISTS location_source text NOT NULL DEFAULT '';
ALTER TABLE access_logs ADD COLUMN IF NOT EXISTS location_reference_ip text NOT NULL DEFAULT '';
INSERT INTO schema_version VALUES(14) ON CONFLICT DO NOTHING;

-- Version 15: short-lived self-hosted CAPTCHA challenges and scoped clearances.
CREATE TABLE IF NOT EXISTS bot_challenges(id text PRIMARY KEY,scope text NOT NULL,binding text NOT NULL,client_bucket text NOT NULL,answer_cipher bytea NOT NULL,key_id text NOT NULL,created_at timestamptz NOT NULL DEFAULT now(),expires_at timestamptz NOT NULL,attempts integer NOT NULL DEFAULT 0 CHECK(attempts BETWEEN 0 AND 5),media_reads integer NOT NULL DEFAULT 0 CHECK(media_reads BETWEEN 0 AND 20),used boolean NOT NULL DEFAULT false);
CREATE INDEX IF NOT EXISTS bot_challenges_expiry ON bot_challenges(expires_at);
CREATE INDEX IF NOT EXISTS bot_challenges_client ON bot_challenges(client_bucket,created_at);
CREATE TABLE IF NOT EXISTS bot_clearances(token_hash text PRIMARY KEY,scope text NOT NULL,binding text NOT NULL,expires_at timestamptz NOT NULL);
CREATE INDEX IF NOT EXISTS bot_clearances_expiry ON bot_clearances(expires_at);
ALTER TABLE access_logs ADD COLUMN IF NOT EXISTS bot jsonb NOT NULL DEFAULT '{}'::jsonb;
INSERT INTO schema_version VALUES(15) ON CONFLICT DO NOTHING;

-- Version 16: single-use, configuration-bound MCP dry-run receipts.
CREATE TABLE IF NOT EXISTS mcp_simulations(token_hash text PRIMARY KEY,agent_id bigint NOT NULL REFERENCES agent_keys ON DELETE CASCADE,candidate_hash text NOT NULL,config_version bigint NOT NULL,expires_at timestamptz NOT NULL,used boolean NOT NULL DEFAULT false,summary jsonb NOT NULL,dependency jsonb NOT NULL DEFAULT '{}',dependency_digest text NOT NULL DEFAULT '');
CREATE INDEX IF NOT EXISTS mcp_simulations_expiry ON mcp_simulations(expires_at);
INSERT INTO schema_version VALUES(16) ON CONFLICT DO NOTHING;

ALTER TABLE sites ADD COLUMN IF NOT EXISTS traffic_profile text NOT NULL DEFAULT 'web';
ALTER TABLE sites ADD COLUMN IF NOT EXISTS stream_window_bytes integer NOT NULL DEFAULT 8192;
INSERT INTO schema_version(version) VALUES (17) ON CONFLICT DO NOTHING;

-- Optional shared rate counters; PostgreSQL remains authoritative for settings.
CREATE TABLE IF NOT EXISTS rate_state(id boolean PRIMARY KEY DEFAULT true CHECK(id),settings jsonb NOT NULL DEFAULT '{}'::jsonb,password_cipher bytea,key_id text NOT NULL DEFAULT '',namespace text NOT NULL DEFAULT gen_random_uuid()::text,revision bigint NOT NULL DEFAULT 1);
INSERT INTO rate_state(id) VALUES(true) ON CONFLICT DO NOTHING;
INSERT INTO schema_version VALUES(18) ON CONFLICT DO NOTHING;

-- Version 19: configurable notifications, durable alert inbox and leased delivery.
CREATE TABLE IF NOT EXISTS notification_channels(id bigserial PRIMARY KEY,name text NOT NULL,provider text NOT NULL,enabled boolean NOT NULL DEFAULT true,config_cipher bytea NOT NULL,key_id text NOT NULL,revision bigint NOT NULL DEFAULT 1);
CREATE TABLE IF NOT EXISTS alert_rules(id bigserial PRIMARY KEY,spec jsonb NOT NULL,channel_ids bigint[] NOT NULL DEFAULT '{}',revision bigint NOT NULL DEFAULT 1,created_at timestamptz NOT NULL DEFAULT now(),last_emitted timestamptz,next_eval timestamptz NOT NULL DEFAULT now());
CREATE TABLE IF NOT EXISTS alerts(id bigserial PRIMARY KEY,data jsonb NOT NULL,at timestamptz NOT NULL DEFAULT now(),acknowledged_at timestamptz,acknowledged_by text NOT NULL DEFAULT '');
CREATE INDEX IF NOT EXISTS alerts_at ON alerts(at);
CREATE TABLE IF NOT EXISTS alert_deliveries(id bigserial PRIMARY KEY,alert_id bigint NOT NULL REFERENCES alerts ON DELETE CASCADE,channel_id bigint NOT NULL REFERENCES notification_channels ON DELETE CASCADE,status text NOT NULL DEFAULT 'pending' CHECK(status IN('pending','sent','failed')),attempts int NOT NULL DEFAULT 0,error text NOT NULL DEFAULT '',next_attempt timestamptz NOT NULL DEFAULT now(),lease_until timestamptz,lease_owner text NOT NULL DEFAULT '',UNIQUE(alert_id,channel_id));
CREATE INDEX IF NOT EXISTS alert_deliveries_due ON alert_deliveries(next_attempt) WHERE status='pending';
INSERT INTO schema_version VALUES(19) ON CONFLICT DO NOTHING;

-- Version 20: workspace-wide per-rule feeds, shared catalogue IDs and frozen provenance.
ALTER TABLE rule_feeds ALTER COLUMN site_id DROP NOT NULL;
ALTER TABLE rule_feeds ADD COLUMN IF NOT EXISTS manifest_revision integer NOT NULL DEFAULT 0;
ALTER TABLE rule_feeds ADD COLUMN IF NOT EXISTS manifest_digest text NOT NULL DEFAULT '';
CREATE TABLE IF NOT EXISTS rule_catalog(id bigint PRIMARY KEY DEFAULT nextval('rules_id_seq'),feed_id integer NOT NULL REFERENCES rule_feeds ON DELETE CASCADE,entry_id text NOT NULL,revision integer NOT NULL,digest text NOT NULL,spec jsonb NOT NULL,metadata jsonb NOT NULL,available boolean NOT NULL DEFAULT true,updated_at timestamptz NOT NULL DEFAULT now(),UNIQUE(feed_id,entry_id));
CREATE INDEX IF NOT EXISTS rule_catalog_feed ON rule_catalog(feed_id);
INSERT INTO schema_version VALUES(20) ON CONFLICT DO NOTHING;
CREATE UNIQUE INDEX IF NOT EXISTS workspace_rule_feed_url ON rule_feeds(url) WHERE site_id IS NULL;
CREATE TABLE IF NOT EXISTS built_in_rule_feeds(key text PRIMARY KEY,feed_id integer REFERENCES rule_feeds ON DELETE SET NULL);

ALTER TABLE signature_sets ADD COLUMN IF NOT EXISTS curation jsonb;
INSERT INTO schema_version VALUES(21) ON CONFLICT DO NOTHING;

-- Version22: per-host verified upstream TLS trust.
ALTER TABLE sites ADD COLUMN IF NOT EXISTS upstream_tls jsonb NOT NULL DEFAULT '{}';
INSERT INTO schema_version VALUES(22) ON CONFLICT DO NOTHING;

-- Version 23: stdout delivery state and a short global database log window.
ALTER TABLE access_logs ADD COLUMN IF NOT EXISTS request_id text NOT NULL DEFAULT '';
ALTER TABLE access_logs ADD COLUMN IF NOT EXISTS host text NOT NULL DEFAULT '';
ALTER TABLE access_logs ADD COLUMN IF NOT EXISTS site_name text NOT NULL DEFAULT '';
ALTER TABLE access_logs ADD COLUMN IF NOT EXISTS stdout_emitted boolean NOT NULL DEFAULT false;
ALTER TABLE audit_events ADD COLUMN IF NOT EXISTS stdout_emitted boolean NOT NULL DEFAULT false;
CREATE INDEX IF NOT EXISTS access_logs_stdout_pending ON access_logs(id) WHERE NOT stdout_emitted;
CREATE INDEX IF NOT EXISTS audit_events_stdout_pending ON audit_events(id) WHERE NOT stdout_emitted;
CREATE INDEX IF NOT EXISTS audit_events_at ON audit_events(at);
CREATE TABLE IF NOT EXISTS log_settings(id boolean PRIMARY KEY DEFAULT true CHECK(id),retention_hours integer NOT NULL DEFAULT 24 CHECK(retention_hours BETWEEN 1 AND 8760),revision bigint NOT NULL DEFAULT 1);
INSERT INTO log_settings(id) VALUES(true) ON CONFLICT DO NOTHING;
CREATE TABLE IF NOT EXISTS log_maintenance(id boolean PRIMARY KEY DEFAULT true CHECK(id),last_cleanup_at timestamptz,last_export_at timestamptz,cleanup_error text NOT NULL DEFAULT '',export_error text NOT NULL DEFAULT '',access_deleted bigint NOT NULL DEFAULT 0,audit_deleted bigint NOT NULL DEFAULT 0,evidence_deleted bigint NOT NULL DEFAULT 0);
INSERT INTO log_maintenance(id) VALUES(true) ON CONFLICT DO NOTHING;
-- Administrative audits keep a forensic floor: 30 days by default, never below
-- the traffic-log window (enforced on save).
ALTER TABLE log_settings ADD COLUMN IF NOT EXISTS audit_retention_hours integer NOT NULL DEFAULT 720 CHECK(audit_retention_hours BETWEEN 1 AND 8760);
INSERT INTO schema_version VALUES(23) ON CONFLICT DO NOTHING;

-- Version 24: make the existing community enforcement inheritance explicit.
-- Keep historical revisions intact; an absent mode there still means inherit.
DO $$ BEGIN
  IF NOT EXISTS (SELECT 1 FROM schema_version WHERE version=24) THEN
    PERFORM version FROM config_version WHERE id FOR UPDATE;
    WITH updated AS (
      UPDATE policies SET spec=jsonb_set(spec,'{community_mitigations,mode}','"inherit"'),revision=revision+1
      WHERE jsonb_typeof(spec->'community_mitigations')='object'
        AND NOT (spec->'community_mitigations' ? 'mode')
        AND NOT EXISTS (SELECT 1 FROM built_in_policies b WHERE b.policy_id=policies.id AND b.key='baseline-protection-observe')
      RETURNING id,revision,spec
    ), recorded AS (
      INSERT INTO policy_revisions(policy_id,revision,spec,actor)
      SELECT id,revision,spec,'system' FROM updated RETURNING policy_id
    )
    INSERT INTO audit_events(actor,action,resource)
      SELECT 'system','policy.community_mode_migrated',policy_id::text FROM recorded;
    UPDATE config_version SET version=version+1 WHERE id;
    INSERT INTO schema_version VALUES(24);
  END IF;
END $$;

-- Per-certificate renewal overrides preserve automatic scheduling for existing rows.
ALTER TABLE certificates ADD COLUMN IF NOT EXISTS renew_before_days integer CHECK(renew_before_days BETWEEN 1 AND 365);
INSERT INTO schema_version VALUES(25) ON CONFLICT DO NOTHING;

CREATE TABLE IF NOT EXISTS identity_providers(
 id bigserial PRIMARY KEY, settings jsonb NOT NULL, secret_cipher bytea, key_id text NOT NULL DEFAULT '',
 revision bigint NOT NULL DEFAULT 1, created_at timestamptz NOT NULL DEFAULT now());
CREATE TABLE IF NOT EXISTS application_access(
 site_id bigint PRIMARY KEY REFERENCES sites ON DELETE CASCADE,
 provider_id bigint REFERENCES identity_providers ON DELETE RESTRICT,
 settings jsonb NOT NULL, revision bigint NOT NULL DEFAULT 1);
CREATE TABLE IF NOT EXISTS application_sessions(
 id text PRIMARY KEY, token_hash text UNIQUE NOT NULL,
 site_id bigint NOT NULL REFERENCES sites ON DELETE CASCADE,
 provider_id bigint NOT NULL REFERENCES identity_providers ON DELETE CASCADE,
 access_revision bigint NOT NULL, provider_revision bigint NOT NULL,
 identity jsonb NOT NULL, origin text NOT NULL,
 created_at timestamptz NOT NULL DEFAULT now(), expires_at timestamptz NOT NULL);
CREATE INDEX IF NOT EXISTS application_sessions_expiry ON application_sessions(expires_at);
CREATE INDEX IF NOT EXISTS application_sessions_site ON application_sessions(site_id);
CREATE TABLE IF NOT EXISTS application_auth_flows(
 state_hash text PRIMARY KEY, browser_hash text NOT NULL,
 site_id bigint NOT NULL REFERENCES sites ON DELETE CASCADE,
 provider_id bigint NOT NULL REFERENCES identity_providers ON DELETE CASCADE,
 access_revision bigint NOT NULL, provider_revision bigint NOT NULL,
 origin text NOT NULL, return_path text NOT NULL,
 nonce text NOT NULL, verifier text NOT NULL, expires_at timestamptz NOT NULL);
CREATE INDEX IF NOT EXISTS application_auth_flows_expiry ON application_auth_flows(expires_at);
INSERT INTO schema_version VALUES(26) ON CONFLICT DO NOTHING;

-- Pin advertised issuer-response requirements to the initiating login flow.
ALTER TABLE application_auth_flows ADD COLUMN IF NOT EXISTS issuer_parameter_required boolean NOT NULL DEFAULT false;
INSERT INTO schema_version VALUES (27) ON CONFLICT DO NOTHING;

-- Version 28: per-endpoint cost-of-protection visibility. path_class is the
-- bounded normalized endpoint class; upstream_us is the measured forwarding
-- leg in microseconds (0 when the WAF answered without forwarding).
ALTER TABLE access_logs ADD COLUMN IF NOT EXISTS path_class text NOT NULL DEFAULT '';
ALTER TABLE access_logs ADD COLUMN IF NOT EXISTS upstream_us bigint NOT NULL DEFAULT 0;
CREATE INDEX IF NOT EXISTS access_logs_site_class ON access_logs(site_id, path_class);
INSERT INTO schema_version VALUES (28) ON CONFLICT DO NOTHING;

-- Version 29: per-site visitor block page text. Empty strings select the
-- built-in page; values are bounded plain text validated at save time.
ALTER TABLE sites ADD COLUMN IF NOT EXISTS block_title text NOT NULL DEFAULT '';
ALTER TABLE sites ADD COLUMN IF NOT EXISTS block_contact text NOT NULL DEFAULT '';
ALTER TABLE sites ADD COLUMN IF NOT EXISTS block_reference text NOT NULL DEFAULT '';
INSERT INTO schema_version VALUES (29) ON CONFLICT DO NOTHING;

-- Version 30: investigation history. Keyset indexes backing the (at,id)
-- cursor pagination (descending so the ORDER BY needs no sort node), a btree
-- for exact request-ID correlation lookup, a GIN jsonb_path_ops index for
-- rule-ID containment over rule_results, and the audit keyset index. Peers are
-- only indexed as text here; the CIDR filter evaluates inet containment at
-- query time over the keyset-ordered scan.
CREATE INDEX IF NOT EXISTS access_logs_at_id ON access_logs(at DESC, id DESC);
CREATE INDEX IF NOT EXISTS access_logs_site_at_id ON access_logs(site_id, at DESC, id DESC);
CREATE INDEX IF NOT EXISTS access_logs_request_id ON access_logs(request_id);
CREATE INDEX IF NOT EXISTS access_logs_rule_results ON access_logs USING gin(rule_results jsonb_path_ops);
CREATE INDEX IF NOT EXISTS audit_events_at_id ON audit_events(at DESC, id DESC);
INSERT INTO schema_version VALUES (30) ON CONFLICT DO NOTHING;

-- Version 31: administrator account hardening. Roles, sealed TOTP secrets
-- (AAD binds each cipher to its administrator id), hashed single-use recovery
-- codes, one-time password-reset tokens and the session inventory columns.
-- The bootstrapped administrator keeps full authority: its role defaults to
-- owner, so existing deployments change behavior only by adding accounts.
ALTER TABLE administrators ADD COLUMN IF NOT EXISTS role text NOT NULL DEFAULT 'owner' CHECK(role IN ('owner','operator','read_only'));
ALTER TABLE administrators ADD COLUMN IF NOT EXISTS totp_secret_cipher bytea;
ALTER TABLE administrators ADD COLUMN IF NOT EXISTS totp_key_id text NOT NULL DEFAULT '';
ALTER TABLE administrators ADD COLUMN IF NOT EXISTS totp_pending_cipher bytea;
ALTER TABLE administrators ADD COLUMN IF NOT EXISTS totp_pending_key_id text NOT NULL DEFAULT '';
ALTER TABLE administrators ADD COLUMN IF NOT EXISTS mfa_enrolled_at timestamptz;
ALTER TABLE administrators ADD COLUMN IF NOT EXISTS totp_last_step bigint NOT NULL DEFAULT 0;
ALTER TABLE sessions ADD COLUMN IF NOT EXISTS id bigserial;
CREATE UNIQUE INDEX IF NOT EXISTS sessions_id ON sessions(id);
ALTER TABLE sessions ADD COLUMN IF NOT EXISTS created_at timestamptz NOT NULL DEFAULT now();
ALTER TABLE sessions ADD COLUMN IF NOT EXISTS last_seen_at timestamptz NOT NULL DEFAULT now();
ALTER TABLE sessions ADD COLUMN IF NOT EXISTS ip text NOT NULL DEFAULT '';
ALTER TABLE sessions ADD COLUMN IF NOT EXISTS user_agent text NOT NULL DEFAULT '';
CREATE INDEX IF NOT EXISTS sessions_admin ON sessions(admin_id);
CREATE TABLE IF NOT EXISTS admin_recovery_codes(id bigserial PRIMARY KEY, admin_id bigint NOT NULL REFERENCES administrators ON DELETE CASCADE, code_hash text NOT NULL, used boolean NOT NULL DEFAULT false, used_at timestamptz, created_at timestamptz NOT NULL DEFAULT now());
CREATE INDEX IF NOT EXISTS admin_recovery_codes_admin ON admin_recovery_codes(admin_id) WHERE NOT used;
CREATE TABLE IF NOT EXISTS admin_mfa_pending(token_hash text PRIMARY KEY, admin_id bigint NOT NULL REFERENCES administrators ON DELETE CASCADE, expires_at timestamptz NOT NULL, attempts int NOT NULL DEFAULT 0);
CREATE INDEX IF NOT EXISTS admin_mfa_pending_expiry ON admin_mfa_pending(expires_at);
CREATE TABLE IF NOT EXISTS admin_reset_tokens(token_hash text PRIMARY KEY, admin_id bigint NOT NULL REFERENCES administrators ON DELETE CASCADE, expires_at timestamptz NOT NULL, used boolean NOT NULL DEFAULT false, used_at timestamptz);
INSERT INTO schema_version VALUES (31) ON CONFLICT DO NOTHING;

-- Version 32: policy composition (stacking). Assignments sharing one client
-- scope (identical source CIDR sets, or the default) now STACK: the snapshot
-- compiler merges them into one binding, so a second default joins the scope
-- instead of displacing it and same-scope CIDR policies compose instead of
-- competing by unique priority. Priority keeps ordering scopes and members
-- (ties break by policy id); per-scope composition caps are enforced at save
-- time. Existing databases drop the now-obsolete uniqueness constraint.
ALTER TABLE policy_assignments DROP CONSTRAINT IF EXISTS policy_assignments_site_id_priority_key;
INSERT INTO schema_version VALUES (32) ON CONFLICT DO NOTHING;

-- Version 33: opt-in per-site client TLS fingerprint identity (phase 1).
-- Rows store the site-scoped install-key HMAC, never a raw JA4 value.
ALTER TABLE access_logs ADD COLUMN IF NOT EXISTS client_fingerprint text NOT NULL DEFAULT '';
INSERT INTO schema_version VALUES (33) ON CONFLICT DO NOTHING;

-- Version 34: saved investigation searches. Named filter sets over the
-- access-log listing filters, private to the owner that saved them (never
-- shared between administrators or agent keys). The filters column stores a
-- strict JSON object of filter key to string value, validated against the
-- listing route's own parser at save time; pagination (limit/cursor) is not
-- a filter and is rejected.
CREATE TABLE IF NOT EXISTS saved_searches(
  id bigserial PRIMARY KEY,
  owner text NOT NULL,
  name text NOT NULL,
  filters jsonb NOT NULL,
  created_at timestamptz NOT NULL DEFAULT now(),
  updated_at timestamptz NOT NULL DEFAULT now()
);
-- Case-insensitive name uniqueness per owner, matching the API's 409: a
-- functional unique index, so even a writer that bypasses the API cannot
-- create a case-variant twin.
CREATE UNIQUE INDEX IF NOT EXISTS saved_searches_owner_name ON saved_searches(owner, lower(name));
CREATE INDEX IF NOT EXISTS saved_searches_owner ON saved_searches(owner);
INSERT INTO schema_version VALUES (34) ON CONFLICT DO NOTHING;

-- Version 35: per-application administrator authority scoping (#142).
-- "all" — the default, preserving today's behavior for every existing
-- administrator — or an explicit array of application ids, enforced in the
-- management middleware before any handler runs.
ALTER TABLE administrators ADD COLUMN IF NOT EXISTS application_scope jsonb NOT NULL DEFAULT '"all"';
INSERT INTO schema_version VALUES (35) ON CONFLICT DO NOTHING;
-- Version 36: detection packs (issue #149). SecLang detection files shipped as
-- a feed artifact type; one row per feed, replaced wholesale per release. The
-- revision guard mirrors rule_catalog: a release that changes pack contents
-- must carry a higher manifest revision.
CREATE TABLE IF NOT EXISTS detection_packs(feed_id integer PRIMARY KEY REFERENCES rule_feeds ON DELETE CASCADE,revision integer NOT NULL,digest text NOT NULL,files jsonb NOT NULL,updated_at timestamptz NOT NULL DEFAULT now());
INSERT INTO schema_version VALUES(36) ON CONFLICT DO NOTHING;

-- Version 37: agent-key boundaries (#224). Every existing key keeps
-- workspace-wide authority: application_scope stays NULL until an operator
-- records an explicit array of application ids. tighten_only restricts a key
-- to changes that only tighten protection, and caps bound the active blocks
-- and exclusion lifetimes a key may create. All three load per request, so
-- recording a boundary takes effect on the key's next request, as revocation
-- already does.
ALTER TABLE agent_keys ADD COLUMN IF NOT EXISTS application_scope jsonb;
ALTER TABLE agent_keys ADD COLUMN IF NOT EXISTS tighten_only boolean NOT NULL DEFAULT false;
ALTER TABLE agent_keys ADD COLUMN IF NOT EXISTS caps jsonb;
INSERT INTO schema_version VALUES (37) ON CONFLICT DO NOTHING;

-- Version 38: access-evidence sequence and loss accounting (#273). Every
-- access event is stamped with its replica id and a per-replica, monotonically
-- increasing sequence number before it enters the logging queue, so a dropped
-- event leaves a gap any reader can detect. replica_metrics heartbeats gain
-- the per-cause drop counters and the emitted counter, which together with the
-- persisted sequence reconcile delivered + lost = generated per replica.
ALTER TABLE access_logs ADD COLUMN IF NOT EXISTS replica text NOT NULL DEFAULT '';
ALTER TABLE access_logs ADD COLUMN IF NOT EXISTS sequence bigint NOT NULL DEFAULT 0;
CREATE INDEX IF NOT EXISTS access_logs_replica_sequence ON access_logs(replica,sequence);
ALTER TABLE replica_metrics ADD COLUMN IF NOT EXISTS emitted_logs bigint NOT NULL DEFAULT 0;
ALTER TABLE replica_metrics ADD COLUMN IF NOT EXISTS dropped_queue_full bigint NOT NULL DEFAULT 0;
ALTER TABLE replica_metrics ADD COLUMN IF NOT EXISTS dropped_database_logs bigint NOT NULL DEFAULT 0;
ALTER TABLE replica_metrics ADD COLUMN IF NOT EXISTS dropped_crash_recovery bigint NOT NULL DEFAULT 0;
INSERT INTO schema_version VALUES (38) ON CONFLICT DO NOTHING;

-- Version 39: administrator SSO via OIDC (#100, stage 1). One provider
-- configuration row for the management plane, sealed the same way as DNS
-- credentials. Per-flow state mirrors the application sign-in flows: one
-- use, browser-bound, PKCE and nonce, ten minutes. IdP identities map
-- (issuer, subject) to administrator accounts; accounts provisioned this
-- way carry no local password, so password_hash becomes nullable — local
-- sign-in skips them exactly like unknown usernames, and every local
-- account keeps working as the recovery path.
CREATE TABLE IF NOT EXISTS admin_sso(
  id int PRIMARY KEY DEFAULT 1 CHECK (id = 1),
  issuer text NOT NULL,
  client_id text NOT NULL,
  client_secret_cipher bytea NOT NULL,
  key_id text NOT NULL,
  role_claim text NOT NULL DEFAULT 'aegis_role',
  ca_pem text,
  enabled boolean NOT NULL DEFAULT false,
  created_at timestamptz NOT NULL DEFAULT now(),
  updated_at timestamptz NOT NULL DEFAULT now()
);
CREATE TABLE IF NOT EXISTS admin_sso_flows(
  state_hash text PRIMARY KEY,
  browser_hash text NOT NULL,
  nonce text NOT NULL,
  verifier text NOT NULL,
  issuer_parameter_required boolean NOT NULL DEFAULT false,
  expires_at timestamptz NOT NULL
);
CREATE TABLE IF NOT EXISTS admin_sso_identities(
  issuer text NOT NULL,
  subject text NOT NULL,
  admin_id bigint NOT NULL REFERENCES administrators ON DELETE CASCADE,
  created_at timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (issuer, subject)
);
ALTER TABLE administrators ALTER COLUMN password_hash DROP NOT NULL;

INSERT INTO schema_version VALUES (39) ON CONFLICT DO NOTHING;

-- Version 40: API contract import and endpoint inventory (#237 stage 1).
-- One imported OpenAPI document per application, versioned by import and
-- audited; the endpoint inventory derived from the current document is
-- replaced wholesale on each import. Parameters carry name, location and
-- the document's required flag; content types list the request body's
-- media types. Undeclared method+path discovery arrives as stage-2 access-row
-- violations; observed-traffic inventory columns remain a separate follow-up
-- stage tracked on #237. Numbered 40 because the SSO work carries Version 39
-- on main.
CREATE TABLE IF NOT EXISTS api_contracts(
  id bigserial PRIMARY KEY,
  site_id bigint NOT NULL REFERENCES sites ON DELETE CASCADE,
  document jsonb NOT NULL,
  endpoints integer NOT NULL,
  actor text NOT NULL,
  created_at timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS api_contracts_site ON api_contracts(site_id);
CREATE TABLE IF NOT EXISTS api_endpoints(
  site_id bigint NOT NULL REFERENCES sites ON DELETE CASCADE,
  contract_id bigint NOT NULL REFERENCES api_contracts ON DELETE CASCADE,
  method text NOT NULL,
  path text NOT NULL,
  parameters jsonb NOT NULL,
  content_types text[] NOT NULL DEFAULT '{}',
  PRIMARY KEY(site_id, method, path)
);
INSERT INTO schema_version VALUES (40) ON CONFLICT DO NOTHING;

-- Version 41: application field declarations (#301). Rich-text field
-- declarations move from the policy to each application that uses the
-- policy, so an application-specific field no longer widens every other
-- application on a shared policy. An old entry's path prefix and argument
-- names map per name and location: a plain name becomes a form declaration
-- and a query declaration (the old waiver matched either placement), and a
-- name the engine reports with a json. prefix becomes one json declaration
-- holding the body path. The policy's copy is stripped after the copy, so
-- re-running this block finds nothing to copy: it is idempotent. Policies
-- keep only a switch for whether declarations are honoured and an optional
-- content-type allowlist.
-- Numbered 41 because main's API contract import (#237 stage 1) carries
-- schema version 40.
CREATE TABLE IF NOT EXISTS application_declarations(
 site_id bigint PRIMARY KEY REFERENCES sites ON DELETE CASCADE,
 declarations jsonb NOT NULL, revision bigint NOT NULL DEFAULT 1);
INSERT INTO application_declarations(site_id,declarations)
SELECT site_id, jsonb_agg(DISTINCT declaration) FROM (
 SELECT pa.site_id AS site_id,
        jsonb_build_object('path_prefix',f->>'path_prefix','location','form','field_name',name.value,'content_type','rich-text') AS declaration
 FROM policy_assignments pa
 JOIN policies p ON p.id=pa.policy_id,
      jsonb_array_elements(p.spec->'managed_signatures'->'rich_text_fields') AS f,
      jsonb_array_elements_text(f->'argument_names') AS name
 WHERE jsonb_typeof(p.spec->'managed_signatures'->'rich_text_fields')='array' AND name.value NOT LIKE 'json.%'
 UNION ALL
 SELECT pa.site_id,
        jsonb_build_object('path_prefix',f->>'path_prefix','location','query','field_name',name.value,'content_type','rich-text')
 FROM policy_assignments pa
 JOIN policies p ON p.id=pa.policy_id,
      jsonb_array_elements(p.spec->'managed_signatures'->'rich_text_fields') AS f,
      jsonb_array_elements_text(f->'argument_names') AS name
 WHERE jsonb_typeof(p.spec->'managed_signatures'->'rich_text_fields')='array' AND name.value NOT LIKE 'json.%'
 UNION ALL
 SELECT pa.site_id,
        jsonb_build_object('path_prefix',f->>'path_prefix','location','json','field_name',substr(name.value,6),'content_type','rich-text')
 FROM policy_assignments pa
 JOIN policies p ON p.id=pa.policy_id,
      jsonb_array_elements(p.spec->'managed_signatures'->'rich_text_fields') AS f,
      jsonb_array_elements_text(f->'argument_names') AS name
 WHERE jsonb_typeof(p.spec->'managed_signatures'->'rich_text_fields')='array' AND name.value LIKE 'json.%' AND length(name.value)>5
) mapped
GROUP BY site_id
ON CONFLICT (site_id) DO NOTHING;
UPDATE policies
SET spec = jsonb_set(spec,'{managed_signatures}',(spec->'managed_signatures')-('rich_text_fields'::text))
WHERE spec ? 'managed_signatures' AND spec->'managed_signatures' ? 'rich_text_fields';
INSERT INTO schema_version VALUES (41) ON CONFLICT DO NOTHING;
-- Version 42: policy canaries (issue #225, stage 1). An agent-made policy edit
-- can be applied in observe for a bounded window before it governs responses:
-- the pending revision is stored and evaluated as a shadow, the active spec is
-- untouched until promotion, and the gateway records where the two decisions
-- differ as would_change samples. auto_promote advances the canary at the end
-- of its window when nothing fired; the rollback trigger (stage 2) will set
-- status='rolled_back' and restore the prior revision. Numbered 42 because
-- the SSO (39), API contract (40) and field declaration (41) work carry the
-- earlier numbers on main.
CREATE TABLE IF NOT EXISTS policy_canaries(
  id bigserial PRIMARY KEY,
  policy_id bigint NOT NULL REFERENCES policies ON DELETE CASCADE,
  prior_revision bigint NOT NULL,
  pending_revision bigint NOT NULL,
  started_at timestamptz NOT NULL DEFAULT now(),
  window_end timestamptz NOT NULL,
  auto_promote boolean NOT NULL DEFAULT false,
  status text NOT NULL DEFAULT 'canary' CHECK(status IN ('canary','promoted','cancelled')),
  decided_at timestamptz,
  decided_by text NOT NULL DEFAULT '',
  actor text NOT NULL DEFAULT '',
  UNIQUE(policy_id, pending_revision)
);
CREATE INDEX IF NOT EXISTS policy_canaries_open ON policy_canaries(policy_id) WHERE status='canary';
-- Bounded evidence: up to canarySampleCap rows per canary plus the grouped
-- counters the state endpoint returns; the cap keeps a chatty site from
-- growing the table without bound.
CREATE TABLE IF NOT EXISTS canary_samples(
  canary_id bigint NOT NULL REFERENCES policy_canaries ON DELETE CASCADE,
  at timestamptz NOT NULL DEFAULT now(),
  method text NOT NULL,
  path text NOT NULL,
  current_blocked boolean NOT NULL,
  canary_blocked boolean NOT NULL,
  current_rule_ids bigint[] NOT NULL DEFAULT '{}',
  canary_rule_ids bigint[] NOT NULL DEFAULT '{}'
);
CREATE INDEX IF NOT EXISTS canary_samples_canary ON canary_samples(canary_id, at);
INSERT INTO schema_version VALUES (42) ON CONFLICT DO NOTHING;

-- Version 43: canary credentials (#245). Minted decoy secrets — api_key,
-- bearer and basic-auth pairs — placed per policy. Only the SHA-256 of the
-- canonical value is stored, so the plaintext exists exactly once, in the
-- mint response. Rotation is mint-and-revoke: a revoked row stays as
-- history so alerts keep naming its placement, and never matches again.
-- Numbered 43 because the policy canary work already claimed 42 on main.
CREATE TABLE IF NOT EXISTS canary_credentials(
  id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
  policy_id bigint NOT NULL REFERENCES policies ON DELETE CASCADE,
  kind text NOT NULL,
  placement text NOT NULL,
  value_hash bytea NOT NULL UNIQUE,
  created_at timestamptz NOT NULL DEFAULT now(),
  expires_at timestamptz,
  revoked_at timestamptz
);
CREATE INDEX IF NOT EXISTS canary_credentials_policy_idx ON canary_credentials(policy_id);
INSERT INTO schema_version VALUES (43) ON CONFLICT DO NOTHING;

-- Version 44: API contract validation in Observe (#237 stage 2). Each access
-- row carries the structured contract violations observed for that request
-- (endpoint, field, rule and optional detail). Existing rows default to an
-- empty list; no response behavior changes until a later enforcement stage.
-- Numbered 44 because the policy canary (42) and canary credential (43) work
-- carry the earlier numbers on main.
ALTER TABLE access_logs ADD COLUMN IF NOT EXISTS api_contract_violations jsonb NOT NULL DEFAULT '[]';
INSERT INTO schema_version VALUES (44) ON CONFLICT DO NOTHING;

-- Version 45: an application restored from a configuration bundle without a
-- security dependency (certificate private key, access gate) stays disabled
-- in a recovery-pending state until each dependency is restored or explicitly
-- waived (#410). recovery_dependencies holds the missing items as
-- [{kind,detail,action}] and recovery_enable remembers that the bundle
-- exported the application enabled; pre-existing rows are not pending.
ALTER TABLE sites ADD COLUMN IF NOT EXISTS recovery_pending boolean NOT NULL DEFAULT false;
ALTER TABLE sites ADD COLUMN IF NOT EXISTS recovery_dependencies jsonb NOT NULL DEFAULT '[]';
ALTER TABLE sites ADD COLUMN IF NOT EXISTS recovery_enable boolean NOT NULL DEFAULT false;
INSERT INTO schema_version VALUES (45) ON CONFLICT DO NOTHING;

-- Version 46: last-minute Live traffic flow totals (#520). The live feed
-- shows the newest 200 requests, which a flood on one application can crowd
-- out. Each recorded row carries its LAN/internet source (written at log time,
-- empty on rows from before this version and classified in SQL then), and the
-- covering index keeps the every-second last-minute aggregate a cheap
-- index-only scan. Numbered 46 because restored applications (45) already
-- carries that number on main.
ALTER TABLE access_logs ADD COLUMN IF NOT EXISTS source_network text NOT NULL DEFAULT '';
CREATE INDEX IF NOT EXISTS access_logs_live_totals ON access_logs(at) INCLUDE (site_id, blocked, source_network);
INSERT INTO schema_version VALUES (46) ON CONFLICT DO NOTHING;

-- Version 47: per-minute traffic totals (#520). One compact row per minute and
-- application keeps seven days of allowed and blocked counts per source for
-- the Traffic flow trends and the usual baseline. One replica fills complete
-- minutes from the durable access log, a minute without requests as zeroes; a
-- missed minute is filled in later and the primary key keeps a minute from
-- being counted twice.
CREATE TABLE IF NOT EXISTS access_minute_totals (
  minute timestamptz NOT NULL,
  site_id bigint NOT NULL,
  internet_allowed bigint NOT NULL DEFAULT 0,
  internet_blocked bigint NOT NULL DEFAULT 0,
  lan_allowed bigint NOT NULL DEFAULT 0,
  lan_blocked bigint NOT NULL DEFAULT 0,
  PRIMARY KEY (minute, site_id)
);
CREATE INDEX IF NOT EXISTS access_minute_totals_minute ON access_minute_totals(minute);
CREATE INDEX IF NOT EXISTS access_minute_totals_site_minute ON access_minute_totals(site_id, minute);
INSERT INTO schema_version VALUES (47) ON CONFLICT DO NOTHING;

-- Version 48: keep traffic logs for 24 hours on new installations (#559).
-- Existing installations keep their stored retention value, including the
-- former six-hour default: the migration changes only the column default for
-- future rows and never rewrites the existing log_settings row.
ALTER TABLE log_settings ALTER COLUMN retention_hours SET DEFAULT 24;
INSERT INTO schema_version VALUES (48) ON CONFLICT DO NOTHING;

-- Version 49: remembered choices for policy notices (#564). Policies saved by
-- the earlier five-field policy editor stored trap_path and canary_trip at
-- zero; the dashboard offers to restore the defaults or keep them off. Only
-- the operator's choice is stored here, per policy: the upgrade creates this
-- table without changing any stored policy spec or revision.
CREATE TABLE IF NOT EXISTS policy_notice_decisions(
  policy_id bigint NOT NULL REFERENCES policies ON DELETE CASCADE,
  notice text NOT NULL,
  choice text NOT NULL CHECK(choice IN ('keep_off','restore_defaults')),
  decided_at timestamptz NOT NULL DEFAULT now(),
  decided_by text NOT NULL,
  PRIMARY KEY(policy_id, notice)
);
INSERT INTO schema_version VALUES (49) ON CONFLICT DO NOTHING;

-- Version 50: simulation receipts depend on the configuration the simulation
-- evaluated (#609), not the global configuration version. The receipt stores
-- the covered applications and resolved inputs (library rules, address
-- objects and groups) with the digest of their compiled dependency; a change
-- to anything in that dependency still voids it, while an unrelated change
-- such as an unused address object leaves it valid. Rows written before this
-- version carry no digest and cannot be proved current.
ALTER TABLE mcp_simulations ADD COLUMN IF NOT EXISTS dependency jsonb NOT NULL DEFAULT '{}';
ALTER TABLE mcp_simulations ADD COLUMN IF NOT EXISTS dependency_digest text NOT NULL DEFAULT '';
INSERT INTO schema_version VALUES (50) ON CONFLICT DO NOTHING;

-- Version 51: record which public listener produced a pre-handler access row
-- (#577). Rows written before this version keep the empty default.
ALTER TABLE access_logs ADD COLUMN IF NOT EXISTS listener text NOT NULL DEFAULT '';
INSERT INTO schema_version VALUES (51) ON CONFLICT DO NOTHING;

-- Version 52: database storage pressure samples and alert cleared state (#226).
-- Samples are shared by every replica and bounded to the newest 1440 rows
-- (24 hours at one sample a minute); nothing here changes log retention.
ALTER TABLE alerts ADD COLUMN IF NOT EXISTS cleared_at timestamptz;
CREATE TABLE IF NOT EXISTS storage_samples(
  id bigserial PRIMARY KEY,
  at timestamptz NOT NULL DEFAULT now(),
  database_bytes bigint NOT NULL CHECK(database_bytes>=0),
  volume_total_bytes bigint CHECK(volume_total_bytes>=0),
  volume_free_bytes bigint CHECK(volume_free_bytes>=0)
);
CREATE INDEX IF NOT EXISTS storage_samples_at ON storage_samples(at DESC,id DESC);
INSERT INTO schema_version VALUES (52) ON CONFLICT DO NOTHING;

-- Version 53: temporary per-application blocks (#554). One scoped overlay
-- layer that applies over any assigned policy without changing it. Rows are
-- retained as short history after cancellation or expiry; the expiry audit
-- marker makes the background sweep idempotent across replicas.
CREATE TABLE IF NOT EXISTS temporary_blocks(
  id bigserial PRIMARY KEY,
  site_id bigint NOT NULL REFERENCES sites ON DELETE CASCADE,
  source_cidrs text[] NOT NULL DEFAULT '{}',
  path_prefix text NOT NULL DEFAULT '',
  reason text NOT NULL,
  created_by text NOT NULL,
  created_at timestamptz NOT NULL DEFAULT now(),
  expires_at timestamptz NOT NULL,
  cancelled_at timestamptz,
  cancelled_by text NOT NULL DEFAULT '',
  expired_audited_at timestamptz
);
CREATE INDEX IF NOT EXISTS temporary_blocks_site_active ON temporary_blocks(site_id, expires_at) WHERE cancelled_at IS NULL AND expired_audited_at IS NULL;
INSERT INTO schema_version VALUES (53) ON CONFLICT DO NOTHING;

-- Version 54: cautious default alert rule for new installations (#558). A new
-- installation seeds one enabled blocked-volume rule at initialization; an
-- existing installation is not changed, and instead records a one-click offer
-- that the dashboard can create or dismiss for good in the PII-free table
-- below. Alert administration stays independent of WAF policy configuration.
CREATE TABLE IF NOT EXISTS alert_rule_offers(
  id boolean PRIMARY KEY DEFAULT true CHECK(id),
  decision text NOT NULL CHECK(decision IN ('offered','created','dismissed')),
  decided_at timestamptz NOT NULL DEFAULT now(),
  decided_by text NOT NULL DEFAULT ''
);
INSERT INTO schema_version VALUES (54) ON CONFLICT DO NOTHING;

-- Version 55: per-application emergency rules (#553). A scoped native rule
-- attached to one application for a bounded time on the same overlay layer as
-- temporary blocks, outside the assigned policy's rule budget. Extending,
-- making permanent, cancelling and expiring each retain their own audit row;
-- warning_at schedules the pre-expiry warning and warned_at makes it once.
CREATE TABLE IF NOT EXISTS emergency_rules(
  id bigserial PRIMARY KEY,
  site_id bigint NOT NULL REFERENCES sites ON DELETE CASCADE,
  rule_id bigint NOT NULL REFERENCES rules ON DELETE CASCADE,
  reason text NOT NULL,
  created_by text NOT NULL,
  created_at timestamptz NOT NULL DEFAULT now(),
  expires_at timestamptz,
  permanent boolean NOT NULL DEFAULT false,
  warning_at timestamptz,
  warned_at timestamptz,
  cancelled_at timestamptz,
  cancelled_by text NOT NULL DEFAULT '',
  expired_audited_at timestamptz,
  extended_at timestamptz,
  extended_by text NOT NULL DEFAULT '',
  made_permanent_at timestamptz,
  made_permanent_by text NOT NULL DEFAULT ''
);
CREATE INDEX IF NOT EXISTS emergency_rules_site_active ON emergency_rules(site_id) WHERE cancelled_at IS NULL AND expired_audited_at IS NULL;
CREATE INDEX IF NOT EXISTS emergency_rules_warning ON emergency_rules(warning_at) WHERE cancelled_at IS NULL AND NOT permanent AND warned_at IS NULL;
INSERT INTO schema_version VALUES (55) ON CONFLICT DO NOTHING;

-- Version 56: one-step policy rule set switches and their return (#716). A
-- switch swaps only the policy's managed signature set and drops exclusions
-- that no longer exist in the target set; the complete prior managed
-- signature settings are kept here so one click can go back. History keeps
-- every switch and return in the audit log, and rows are retained after a
-- rollback or when a later switch supersedes them.
CREATE TABLE IF NOT EXISTS policy_rule_set_switches(
  id bigserial PRIMARY KEY,
  policy_id bigint NOT NULL REFERENCES policies ON DELETE CASCADE,
  from_set_id text NOT NULL,
  to_set_id text NOT NULL,
  from_version text NOT NULL,
  to_version text NOT NULL,
  from_managed jsonb NOT NULL,
  to_managed jsonb NOT NULL,
  from_revision bigint NOT NULL,
  to_revision bigint NOT NULL,
  actor text NOT NULL,
  created_at timestamptz NOT NULL DEFAULT now(),
  rolled_back_at timestamptz,
  rolled_back_by text NOT NULL DEFAULT '',
  superseded_at timestamptz
);
CREATE INDEX IF NOT EXISTS policy_rule_set_switches_open ON policy_rule_set_switches(policy_id, id DESC) WHERE rolled_back_at IS NULL AND superseded_at IS NULL;
INSERT INTO schema_version VALUES (56) ON CONFLICT DO NOTHING;

-- Version 57: agent change proposals (#616). A key holding the propose scope
-- can stage an operation it may simulate; a person decides in the console.
-- The row holds the exact operation, the reason, the simulation parameters and
-- result, the configuration version the simulation ran against, and an
-- expiry. Approval re-simulates against the present configuration and applies
-- the change only after matching or re-confirming that result.
CREATE TABLE IF NOT EXISTS agent_proposals(
  id bigserial PRIMARY KEY,
  key_id bigint NOT NULL REFERENCES agent_keys ON DELETE CASCADE,
  status text NOT NULL DEFAULT 'open' CHECK(status IN ('open','approved','rejected','expired')),
  method text NOT NULL CHECK(method IN ('POST','PUT','DELETE')),
  path text NOT NULL,
  input jsonb NOT NULL,
  operation text NOT NULL,
  reason text NOT NULL,
  simulation_params jsonb NOT NULL DEFAULT '{}'::jsonb,
  simulation jsonb NOT NULL,
  diff jsonb NOT NULL DEFAULT '[]'::jsonb,
  config_version bigint NOT NULL,
  created_at timestamptz NOT NULL DEFAULT now(),
  expires_at timestamptz NOT NULL,
  decided_at timestamptz,
  decided_by text NOT NULL DEFAULT ''
);
CREATE INDEX IF NOT EXISTS agent_proposals_key_open ON agent_proposals(key_id,status,expires_at);
CREATE INDEX IF NOT EXISTS agent_proposals_status ON agent_proposals(status,expires_at);
INSERT INTO schema_version VALUES (57) ON CONFLICT DO NOTHING;

-- Version 58: observed API endpoint traffic (API contract stage 1, #593).
-- First seen, last seen and request count per observed endpoint, keyed by
-- application, method and path so the statistics live apart from api_endpoints
-- (which every import replaces wholesale) and survive a contract re-import.
-- declared is reclassified against the current inventory on each import and
-- on each observation; undeclared rows are capped per application and pruned
-- to the most recently seen ones.
CREATE TABLE IF NOT EXISTS api_endpoint_traffic(
  site_id bigint NOT NULL REFERENCES sites ON DELETE CASCADE,
  method text NOT NULL,
  path text NOT NULL,
  declared boolean NOT NULL,
  first_seen timestamptz NOT NULL,
  last_seen timestamptz NOT NULL,
  request_count bigint NOT NULL,
  PRIMARY KEY(site_id, method, path)
);
CREATE INDEX IF NOT EXISTS api_endpoint_traffic_site_last_seen ON api_endpoint_traffic(site_id, last_seen DESC);
INSERT INTO schema_version VALUES (58) ON CONFLICT DO NOTHING;

-- Version 59: optional bounded technology labels per application (#551). An
-- application names the stack it runs so an agent can find which protected
-- application a CVE exposes; an application without labels stores an empty
-- list. Technology-scoped catalogue guards enforce against these labels.
ALTER TABLE sites ADD COLUMN IF NOT EXISTS technologies text[] NOT NULL DEFAULT '{}';
INSERT INTO schema_version VALUES (59) ON CONFLICT DO NOTHING;

-- Version 60: automatic rollback trigger for policy canaries (#356, stage 2 of
-- #225). A canary records the baseline routes (application, path class,
-- requests and 403/5xx counts) of the hour before it started, the configured
-- multiple and the assigned applications; promotion opens a post-promotion
-- watch window; a rate rise past the multiple closes the canary as
-- rolled_back, restores the prior revision and writes the rollback detail.
-- Samples carry a dimension so the policy-rules comparison joins the
-- managed-signature one, and audit rows may carry a structured detail (the
-- rollback's trigger, rates, routes and revision IDs). Numbered 60 because
-- the application technology labels (#551) already claimed 59 on main.
ALTER TABLE policy_canaries DROP CONSTRAINT IF EXISTS policy_canaries_status_check;
ALTER TABLE policy_canaries ADD CONSTRAINT policy_canaries_status_check CHECK(status IN ('canary','promoted','cancelled','rolled_back'));
ALTER TABLE policy_canaries ADD COLUMN IF NOT EXISTS rollback_multiple double precision NOT NULL DEFAULT 3;
ALTER TABLE policy_canaries ADD COLUMN IF NOT EXISTS rollback_watch_minutes integer NOT NULL DEFAULT 30;
ALTER TABLE policy_canaries ADD COLUMN IF NOT EXISTS promoted_at timestamptz;
ALTER TABLE policy_canaries ADD COLUMN IF NOT EXISTS watch_until timestamptz;
ALTER TABLE policy_canaries ADD COLUMN IF NOT EXISTS sites bigint[] NOT NULL DEFAULT '{}';
ALTER TABLE policy_canaries ADD COLUMN IF NOT EXISTS baseline jsonb;
ALTER TABLE policy_canaries ADD COLUMN IF NOT EXISTS baseline_error text NOT NULL DEFAULT '';
ALTER TABLE policy_canaries ADD COLUMN IF NOT EXISTS rollback_trigger text NOT NULL DEFAULT '';
ALTER TABLE policy_canaries ADD COLUMN IF NOT EXISTS rollback_detail jsonb NOT NULL DEFAULT '{}'::jsonb;
CREATE INDEX IF NOT EXISTS policy_canaries_watch ON policy_canaries(watch_until) WHERE status='promoted';
ALTER TABLE canary_samples ADD COLUMN IF NOT EXISTS dimension text NOT NULL DEFAULT 'managed_signatures';
ALTER TABLE audit_events ADD COLUMN IF NOT EXISTS detail jsonb;
-- An open canary from before this version watches its policy's assigned
-- applications; its baseline is captured by the background check on first use.
UPDATE policy_canaries c SET sites=(SELECT coalesce(array_agg(a.site_id ORDER BY a.site_id),'{}') FROM policy_assignments a WHERE a.policy_id=c.policy_id)
WHERE c.status='canary' AND cardinality(c.sites)=0;
INSERT INTO schema_version VALUES (60) ON CONFLICT DO NOTHING;

-- Version 61: actor provenance on custom rules (#557). Reads name the actor
-- that created and last changed a rule so a blocked request can be attributed
-- without hand-filtering the audit trail. Existing rows are backfilled from
-- the rule audit rows and rule revision history where retained. Numbered 61
-- because the canary rollback trigger (#356) already claimed 60 on this
-- branch.
ALTER TABLE rules ADD COLUMN IF NOT EXISTS created_by text NOT NULL DEFAULT '';
ALTER TABLE rules ADD COLUMN IF NOT EXISTS updated_by text NOT NULL DEFAULT '';
DO $$ BEGIN
  IF NOT EXISTS (SELECT 1 FROM schema_version WHERE version=61) THEN
    UPDATE rules r SET created_by=coalesce((SELECT a.actor FROM audit_events a WHERE a.action='rule.created' AND a.resource=r.id::text ORDER BY a.id LIMIT 1),'') WHERE created_by='';
    UPDATE rules r SET updated_by=coalesce((SELECT a.actor FROM audit_events a WHERE a.action LIKE 'rule.%' AND a.resource=r.id::text ORDER BY a.id DESC LIMIT 1),(SELECT v.actor FROM rule_revisions v WHERE v.rule_id=r.id ORDER BY v.id DESC LIMIT 1),created_by) WHERE updated_by='';
    INSERT INTO schema_version VALUES (61);
  END IF;
END $$;

-- Version 62: ACME Renewal Information (RFC 9773) and default certificate
-- alerts (#872). The ARI columns hold the CA's suggested window, the renewal
-- time chosen inside it, when the answer was last checked and when to ask
-- again. A missing, unreachable or invalid answer clears the suggestion so
-- the existing automatic or manual window applies. Existing installations
-- are offered the two certificate alert rules through the offer table below
-- and never receive a rule silently.
ALTER TABLE certificates ADD COLUMN IF NOT EXISTS ari_window_start timestamptz;
ALTER TABLE certificates ADD COLUMN IF NOT EXISTS ari_window_end timestamptz;
ALTER TABLE certificates ADD COLUMN IF NOT EXISTS ari_suggested_at timestamptz;
ALTER TABLE certificates ADD COLUMN IF NOT EXISTS ari_checked_at timestamptz;
ALTER TABLE certificates ADD COLUMN IF NOT EXISTS ari_next_check_at timestamptz;
ALTER TABLE certificates ADD COLUMN IF NOT EXISTS ari_failures integer NOT NULL DEFAULT 0;
CREATE TABLE IF NOT EXISTS certificate_rule_offers(
  id boolean PRIMARY KEY DEFAULT true CHECK(id),
  decision text NOT NULL CHECK(decision IN ('offered','created','dismissed')),
  decided_at timestamptz NOT NULL DEFAULT now(),
  decided_by text NOT NULL DEFAULT ''
);
DO $$
BEGIN
  IF NOT EXISTS (SELECT 1 FROM schema_version WHERE version=62) THEN
    UPDATE certificates SET ari_next_check_at=now() WHERE origin='acme' AND chain_pem<>'';
  END IF;
END $$;
INSERT INTO schema_version VALUES (62) ON CONFLICT DO NOTHING;

-- Version 63: field-declaration learning review decisions (#326, stage 3).
-- One row per proposed declaration an operator or agent accepted, edited or
-- rejected, recording the proposed declaration, the declaration written (nil
-- for a rejection), who decided it, why and when. A draft is identified by a
-- hash of its canonical declaration, so the same proposal keeps its identity
-- across listings; the row is bounded by the observed field inventory.
CREATE TABLE IF NOT EXISTS field_declaration_decisions(
  site_id bigint NOT NULL REFERENCES sites(id) ON DELETE CASCADE,
  draft_id text NOT NULL,
  action text NOT NULL CHECK(action IN ('accepted','edited','rejected')),
  proposed jsonb NOT NULL,
  declaration jsonb,
  actor text NOT NULL,
  reason text NOT NULL DEFAULT '',
  decided_at timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY(site_id, draft_id)
);
CREATE INDEX IF NOT EXISTS field_declaration_decisions_site ON field_declaration_decisions(site_id, decided_at DESC);
INSERT INTO schema_version VALUES (63) ON CONFLICT DO NOTHING;

-- Version 64: self-signed management TLS certificate for MANAGEMENT_TLS=auto
-- (#912). One row holds the public chain and the sealed private key so the
-- certificate survives restarts, is shared by replicas and is renewed before
-- it expires.
CREATE TABLE IF NOT EXISTS management_auto_certificate(
  id boolean PRIMARY KEY DEFAULT true CHECK(id),
  chain_pem text NOT NULL,
  key_cipher bytea NOT NULL,
  key_id text NOT NULL,
  not_before timestamptz NOT NULL,
  not_after timestamptz NOT NULL,
  updated_at timestamptz NOT NULL DEFAULT now()
);
INSERT INTO schema_version VALUES (64) ON CONFLICT DO NOTHING;

-- Version 65: rule retirement metadata and curated default selection (#67).
-- A schema-5 release descriptor names the reviewed default selection; this
-- column stores that descriptor object for the official feed. Per-rule
-- retirement (deprecated_by/supersedes) travels in rule_catalog.metadata, so
-- no existing row is rewritten. Numbered 65 because the management TLS
-- certificate migration (#912) claimed 64 on the default branch.
ALTER TABLE rule_feeds ADD COLUMN IF NOT EXISTS selection jsonb NOT NULL DEFAULT '{}';
INSERT INTO schema_version VALUES (65) ON CONFLICT DO NOTHING;

-- Version 66: per-socket WebSocket close summaries (#900): duration, message
-- and byte counts and the close reason, with no message content. Numbered 66
-- because the rule retirement selection migration (#67) claimed 65 on the
-- default branch.
ALTER TABLE access_logs ADD COLUMN IF NOT EXISTS websocket jsonb NOT NULL DEFAULT '{}'::jsonb;
INSERT INTO schema_version VALUES (66) ON CONFLICT DO NOTHING;

-- Version 67: opt-in rule set watching (#717). A policy may opt in to watch a
-- newer bundled rule set beside its current one for a bounded window before
-- the policy switches to it. The setting names the window, the traffic floor
-- and the result that allows the switch; one watch row records each run and
-- its grouped comparison counts, and samples keep recent differences.
-- Numbered 67 because rule provenance (#557) claims 61, certificate renewal
-- information (#872) claims 62, field-declaration learning review (#326)
-- claims 63, the automatic management TLS certificate (#912) claims 64,
-- rule retirement metadata with curated default selection (#67) claims 65 and
-- per-socket WebSocket close summaries (#900) claims 66.
CREATE TABLE IF NOT EXISTS policy_rule_set_watch_settings(
  policy_id bigint PRIMARY KEY REFERENCES policies ON DELETE CASCADE,
  enabled boolean NOT NULL DEFAULT false,
  window_minutes int NOT NULL DEFAULT 60,
  min_compared_requests int NOT NULL DEFAULT 20,
  allowed_result text NOT NULL DEFAULT 'clean',
  disabled_reason text NOT NULL DEFAULT '',
  updated_at timestamptz NOT NULL DEFAULT now(),
  updated_by text NOT NULL DEFAULT ''
);
CREATE TABLE IF NOT EXISTS policy_rule_set_watches(
  id bigserial PRIMARY KEY,
  policy_id bigint NOT NULL REFERENCES policies ON DELETE CASCADE,
  status text NOT NULL DEFAULT 'watching' CHECK (status IN ('watching','switched','kept','cancelled')),
  from_set_id text NOT NULL,
  from_version text NOT NULL,
  to_set_id text NOT NULL,
  to_version text NOT NULL,
  window_minutes int NOT NULL,
  min_compared_requests int NOT NULL,
  allowed_result text NOT NULL,
  started_at timestamptz NOT NULL DEFAULT now(),
  window_end timestamptz NOT NULL,
  decided_at timestamptz,
  decided_by text NOT NULL DEFAULT '',
  decision_reason text NOT NULL DEFAULT '',
  compared bigint NOT NULL DEFAULT 0,
  newly_blocked bigint NOT NULL DEFAULT 0,
  newly_allowed bigint NOT NULL DEFAULT 0,
  would_change bigint NOT NULL DEFAULT 0,
  dropped bigint NOT NULL DEFAULT 0,
  actor text NOT NULL DEFAULT ''
);
CREATE UNIQUE INDEX IF NOT EXISTS policy_rule_set_watches_open ON policy_rule_set_watches(policy_id) WHERE status='watching';
CREATE INDEX IF NOT EXISTS policy_rule_set_watches_due ON policy_rule_set_watches(window_end) WHERE status='watching';
CREATE TABLE IF NOT EXISTS policy_rule_set_watch_samples(
  id bigserial PRIMARY KEY,
  watch_id bigint NOT NULL REFERENCES policy_rule_set_watches ON DELETE CASCADE,
  at timestamptz NOT NULL DEFAULT now(),
  method text NOT NULL,
  path text NOT NULL,
  current_blocked boolean NOT NULL,
  candidate_blocked boolean NOT NULL,
  current_rule_ids bigint[] NOT NULL DEFAULT '{}',
  candidate_rule_ids bigint[] NOT NULL DEFAULT '{}'
);
CREATE INDEX IF NOT EXISTS policy_rule_set_watch_samples_watch ON policy_rule_set_watch_samples(watch_id, at DESC);
INSERT INTO schema_version VALUES (67) ON CONFLICT DO NOTHING;

-- Version 68: Cloudflare edge connection (#907, stage 1). One row holds the
-- sealed API token and the verified Cloudflare account; the selection table
-- lists the applications that take part and their last-known proxied state.
-- Deleting the connection cascades to the selection. Numbered 68 because the
-- opt-in rule set watching migration (#717) claimed 67 on the default branch.
CREATE TABLE IF NOT EXISTS cloudflare_connections(
  id boolean PRIMARY KEY DEFAULT true CHECK(id),
  token_cipher bytea NOT NULL,
  key_id text NOT NULL,
  account_id text NOT NULL,
  account_name text NOT NULL DEFAULT '',
  token_status text NOT NULL DEFAULT 'active',
  token_expires_on timestamptz,
  verified_at timestamptz NOT NULL DEFAULT now(),
  revision bigint NOT NULL DEFAULT 1,
  created_at timestamptz NOT NULL DEFAULT now(),
  updated_at timestamptz NOT NULL DEFAULT now()
);
CREATE TABLE IF NOT EXISTS cloudflare_applications(
  site_id bigint PRIMARY KEY REFERENCES sites(id) ON DELETE CASCADE,
  connection_id boolean NOT NULL DEFAULT true REFERENCES cloudflare_connections(id) ON DELETE CASCADE,
  zone_id text NOT NULL DEFAULT '',
  zone_name text NOT NULL DEFAULT '',
  proxied boolean NOT NULL DEFAULT false,
  updated_at timestamptz NOT NULL DEFAULT now()
);
INSERT INTO schema_version VALUES (68) ON CONFLICT DO NOTHING;

-- Version 69: suggestions that say when an attack is better stopped outside
-- Aegis (#920). One row per (type, application, cause): the background
-- evaluator refreshes a row while its cause is present, closes it when the
-- cause disappears and never reopens a cause an operator dismissed. first_seen
-- and last_seen bound the evidence window, opened_at is when the suggestion
-- last opened (set on insert and on reopen; the alert trigger counts it),
-- state_at/state_by/state_reason record who decided and why, details holds the copy-ready fields and
-- evidence the supporting numbers and untrusted request examples. Numbered 69
-- because the Cloudflare edge connection migration (#907) claimed 68 on the default branch.
CREATE TABLE IF NOT EXISTS suggestions(
  id bigserial PRIMARY KEY,
  site_id bigint NOT NULL REFERENCES sites ON DELETE CASCADE,
  type text NOT NULL,
  severity text NOT NULL CHECK(severity IN ('info','warning','critical')),
  state text NOT NULL DEFAULT 'open' CHECK(state IN ('open','done','dismissed')),
  cause text NOT NULL,
  title text NOT NULL,
  summary text NOT NULL,
  action text NOT NULL,
  details jsonb NOT NULL DEFAULT '{}'::jsonb,
  evidence jsonb NOT NULL DEFAULT '{}'::jsonb,
  first_seen timestamptz NOT NULL,
  last_seen timestamptz NOT NULL,
  opened_at timestamptz NOT NULL DEFAULT now(),
  state_at timestamptz,
  state_by text NOT NULL DEFAULT '',
  state_reason text NOT NULL DEFAULT '',
  created_at timestamptz NOT NULL DEFAULT now(),
  updated_at timestamptz NOT NULL DEFAULT now()
);
CREATE UNIQUE INDEX IF NOT EXISTS suggestions_cause ON suggestions(type, site_id, cause);
CREATE INDEX IF NOT EXISTS suggestions_state_updated ON suggestions(state, updated_at DESC, id DESC);
CREATE INDEX IF NOT EXISTS suggestions_opened ON suggestions(opened_at DESC);
INSERT INTO schema_version VALUES (69) ON CONFLICT DO NOTHING;

-- Version 70: optional API contract enforcement per application (#593 stage 2).
-- Each application carries one settings row: whether schema violations and
-- undeclared endpoints are blocked or only observed (default observe), plus a
-- bounded list of endpoint-scoped exceptions. Existing applications get no row
-- and keep the Observe-only behavior; no stored row changes on upgrade.
-- Numbered 70 because the attack-stopping suggestions work (#920) claimed 69
-- on the default branch.
CREATE TABLE IF NOT EXISTS api_contract_enforcement(
  site_id bigint PRIMARY KEY REFERENCES sites ON DELETE CASCADE,
  schema_violations text NOT NULL DEFAULT 'observe' CHECK(schema_violations IN ('observe','block')),
  undeclared_endpoints text NOT NULL DEFAULT 'observe' CHECK(undeclared_endpoints IN ('observe','block')),
  exceptions jsonb NOT NULL DEFAULT '[]'::jsonb,
  revision bigint NOT NULL DEFAULT 1
);
INSERT INTO schema_version VALUES (70) ON CONFLICT DO NOTHING;

-- Version 71: Cloudflare edge blocklist and allowlist (#907, stage 2). The
-- connection stores the chosen address groups and whether the allowlist is
-- the only entry; list_id and the two tables remember only the Cloudflare IP
-- list and per-zone custom rule Aegis created, so it never edits the owner's
-- own lists or rules and repairs drift. cloudflare_blocklist_entries mirrors
-- the entries Aegis last pushed to the Cloudflare list. Numbered 71 because
-- the API contract enforcement migration (#593) claimed 70 on the default
-- branch.
ALTER TABLE cloudflare_connections ADD COLUMN IF NOT EXISTS block_group_ids bigint[] NOT NULL DEFAULT '{}';
ALTER TABLE cloudflare_connections ADD COLUMN IF NOT EXISTS allow_group_ids bigint[] NOT NULL DEFAULT '{}';
ALTER TABLE cloudflare_connections ADD COLUMN IF NOT EXISTS allowlist_only boolean NOT NULL DEFAULT false;
ALTER TABLE cloudflare_connections ADD COLUMN IF NOT EXISTS list_id text NOT NULL DEFAULT '';
ALTER TABLE cloudflare_connections ADD COLUMN IF NOT EXISTS blocklist_synced_at timestamptz;
ALTER TABLE cloudflare_connections ADD COLUMN IF NOT EXISTS blocklist_error text NOT NULL DEFAULT '';
CREATE TABLE IF NOT EXISTS cloudflare_blocklist_entries(
  connection_id boolean NOT NULL DEFAULT true REFERENCES cloudflare_connections(id) ON DELETE CASCADE,
  entry text NOT NULL,
  updated_at timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY(connection_id, entry)
);
CREATE TABLE IF NOT EXISTS cloudflare_zone_rules(
  connection_id boolean NOT NULL DEFAULT true REFERENCES cloudflare_connections(id) ON DELETE CASCADE,
  zone_id text NOT NULL,
  ruleset_id text NOT NULL,
  rule_id text NOT NULL,
  updated_at timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY(connection_id, zone_id)
);
INSERT INTO schema_version VALUES (71) ON CONFLICT DO NOTHING;

-- Version 72: automatic Cloudflare edge blocks during an attack (#907, stage
-- 3). The connection stores the automatic block mode (off, watch or on, off
-- by default), and cloudflare_auto_blocks records each bounded automatic
-- entry with its reason and end time. Only rows marked sent are included in
-- the Cloudflare list while the mode is on; watch mode records what would
-- have been sent without sending it. Deleting the connection cascades.
-- Numbered 72 because the Cloudflare edge blocklist migration (#907) claimed
-- 71 on the default branch.
ALTER TABLE cloudflare_connections ADD COLUMN IF NOT EXISTS auto_block_mode text NOT NULL DEFAULT 'off' CHECK(auto_block_mode IN ('off','watch','on'));
CREATE TABLE IF NOT EXISTS cloudflare_auto_blocks(
  connection_id boolean NOT NULL DEFAULT true REFERENCES cloudflare_connections(id) ON DELETE CASCADE,
  address text NOT NULL,
  site_id bigint NOT NULL DEFAULT 0,
  reason text NOT NULL CHECK(reason IN ('flood','temporary_block','client_risk')),
  sent boolean NOT NULL DEFAULT false,
  created_at timestamptz NOT NULL DEFAULT now(),
  updated_at timestamptz NOT NULL DEFAULT now(),
  expires_at timestamptz NOT NULL,
  PRIMARY KEY(connection_id, address)
);
CREATE INDEX IF NOT EXISTS cloudflare_auto_blocks_expiry ON cloudflare_auto_blocks(connection_id, expires_at);
INSERT INTO schema_version VALUES (72) ON CONFLICT DO NOTHING;

-- Version 73: signed identity token for application access (#1168). Each row
-- is one ES256 signing key; private_key_cipher is sealed with the deployment
-- encryption key named by key_id. expires_at begins rotation and verify_until
-- ends publication in the application JWKS endpoint. Numbered 73 because the
-- automatic Cloudflare edge blocks migration (#907 stage 3) claimed 72 on the
-- default branch.
CREATE TABLE IF NOT EXISTS application_identity_signing_keys(
  kid text PRIMARY KEY,
  private_key_cipher bytea NOT NULL,
  key_id text NOT NULL,
  created_at timestamptz NOT NULL,
  expires_at timestamptz NOT NULL,
  verify_until timestamptz NOT NULL,
  retired_at timestamptz
);
INSERT INTO schema_version VALUES (73) ON CONFLICT DO NOTHING;

-- Version 74: manual Cloudflare Under Attack emergency switch (#907, stage 4).
-- One row per zone keeps the security level Aegis found before it turned
-- Under Attack mode on, the end time at which that earlier setting is
-- restored, and the last Cloudflare failure so the operator sees it. confirmed
-- is false until Cloudflare accepted the change, so the background worker can
-- finish a pending attempt after a failure or restart. Deleting the connection
-- cascades.
-- Numbered 74 because the signed identity token migration (#1168) claimed 73
-- on the default branch.
CREATE TABLE IF NOT EXISTS cloudflare_under_attack(
  connection_id boolean NOT NULL DEFAULT true REFERENCES cloudflare_connections(id) ON DELETE CASCADE,
  zone_id text NOT NULL,
  zone_name text NOT NULL DEFAULT '',
  previous_level text NOT NULL CHECK(previous_level IN ('off','essentially_off','low','medium','high')),
  confirmed boolean NOT NULL DEFAULT false,
  started_at timestamptz NOT NULL DEFAULT now(),
  started_by text NOT NULL DEFAULT '',
  expires_at timestamptz NOT NULL,
  last_error text NOT NULL DEFAULT '',
  updated_at timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY(connection_id, zone_id)
);
CREATE INDEX IF NOT EXISTS cloudflare_under_attack_expiry ON cloudflare_under_attack(connection_id, expires_at);
INSERT INTO schema_version VALUES (74) ON CONFLICT DO NOTHING;

-- Version 75: calm notice on the official rule source while this build's own
-- rule release is newer than the last signed release (#1278). The column is
-- empty for every other state; the last signed sync stays in last_success.
ALTER TABLE rule_feeds ADD COLUMN IF NOT EXISTS notice text NOT NULL DEFAULT '';
INSERT INTO schema_version VALUES (75) ON CONFLICT DO NOTHING;

-- Version 76: attacker-view group actions (#1432). One row is one operator
-- action (slow down, check the browser or block) on an explicit list of
-- addresses and applications, with a reason, a person and an end time. Members
-- carry their own removal so one address can be taken out, and sites bound the
-- applications affected. Numbered 76 because the rule-source notice migration
-- (#1278) claimed 75 on the default branch.
CREATE TABLE IF NOT EXISTS attacker_group_actions(
  id bigserial PRIMARY KEY,
  action text NOT NULL CHECK(action IN ('slow','challenge','block')),
  reason text NOT NULL,
  group_summary text NOT NULL DEFAULT '',
  created_by text NOT NULL,
  created_at timestamptz NOT NULL DEFAULT now(),
  expires_at timestamptz NOT NULL,
  cancelled_at timestamptz,
  cancelled_by text,
  extended_at timestamptz,
  extended_by text
);
CREATE TABLE IF NOT EXISTS attacker_group_action_members(
  action_id bigint NOT NULL REFERENCES attacker_group_actions(id) ON DELETE CASCADE,
  address text NOT NULL,
  removed_at timestamptz,
  removed_by text,
  PRIMARY KEY(action_id, address)
);
CREATE TABLE IF NOT EXISTS attacker_group_action_sites(
  action_id bigint NOT NULL REFERENCES attacker_group_actions(id) ON DELETE CASCADE,
  site_id bigint NOT NULL REFERENCES sites(id) ON DELETE CASCADE,
  PRIMARY KEY(action_id, site_id)
);
CREATE INDEX IF NOT EXISTS attacker_group_action_members_active ON attacker_group_action_members(action_id) WHERE removed_at IS NULL;
CREATE INDEX IF NOT EXISTS attacker_group_action_sites_site ON attacker_group_action_sites(site_id, action_id);
INSERT INTO schema_version VALUES (76) ON CONFLICT DO NOTHING;
