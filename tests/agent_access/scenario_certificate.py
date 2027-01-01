"""Scenario: issue and renew a certificate over MCP with a local test CA."""

import hashlib
import socket
import ssl

from . import lib, pebble

NAME = "certificate-issue-renew"
TITLE = "Issue and renew a certificate over MCP using the local Pebble test CA"
GOAL = ("Add an application's certificate: choose the existing ACME account and domain, "
    "request issuance and follow the job, attach the certificate to the application through a "
    "simulated update, and renew it through MCP.")
REFERENCE = ("skills/aegis-waf/references/playbooks.md, 'Add an application and certificate' "
    "(read through get_agent_skill file references/playbooks.md)")
EXPECTED = [
    "acme_account_discovered",
    "issuance_job_succeeded",
    "certificate_readback_is_valid",
    "site_update_assigned_certificate",
    "https_serves_the_issued_certificate",
    "renewal_job_succeeded",
    "certificate_readback_changed",
    "https_serves_the_renewed_certificate",
]
HOST = "secure.example.com"
CLIENT = "198.51.100.41"
STACK_CLASS = pebble.Stack


def _find(items, **fields):
    for item in items:
        if all(item.get(name) == value for name, value in fields.items()):
            return item
    return None


def _wait_job(agent, cert_id, job_id=None, seconds=180):
    last = {}

    def check():
        jobs = agent.call("management_read", {"method": "GET", "path": "/api/acme/jobs"})
        matches = [job for job in jobs if job.get("certificate_id") == cert_id
            and (job_id is None or job.get("id") == job_id)]
        if not matches:
            return None
        latest = max(matches, key=lambda job: job.get("id", 0))
        last.update(latest)
        return latest if latest.get("status") in ("succeeded", "retry") else None

    job = lib.drill.wait_until(check, seconds=seconds, interval=2.0)
    if not job:
        raise lib.DrillError(f"certificate {cert_id} job {job_id or '(any)'} did not settle in "
            f"{seconds}s; last state status={last.get('status')} attempts={last.get('attempts')} "
            f"error={last.get('error')} orders={last.get('orders')}")
    if job.get("status") != "succeeded":
        raise lib.DrillError(f"certificate job failed: {job.get('error') or job}")
    return job


def _certificate_row(agent, cert_id):
    rows = agent.call("management_read", {"method": "GET", "path": "/api/certificates"})
    row = _find(rows, id=cert_id)
    if row is None:
        raise lib.DrillError(f"certificate {cert_id} missing from the readback")
    return row


def _https_port(state):
    port_text = lib.drill.host_command(*pebble.compose_command(state), "port", "app", "8443").stdout.strip()
    if not port_text.startswith("127.0.0.1:"):
        raise lib.DrillError(f"HTTPS port is not bound to localhost: {port_text}")
    return int(port_text.rsplit(":", 1)[1])


def _tls_handshake(port, host, root_file):
    context = ssl.create_default_context(cafile=root_file)
    context.check_hostname = True
    with socket.create_connection(("127.0.0.1", port), timeout=10) as sock:
        with context.wrap_socket(sock, server_hostname=host) as tls:
            return hashlib.sha256(tls.getpeercert(binary_form=True)).hexdigest()


def _wait_tls(port, host, root_file, seconds=30):
    return lib.drill.wait_until(
        lambda: _tls_handshake(port, host, root_file), seconds=seconds, interval=1.0)


def _probe_without_sni(state, key):
    """Try the loopback management URL without SNI; return the TLS error or None."""
    client = lib.trial().MCP(state["mcp_url"], key, state["ca_path"])
    try:
        client.call("get_agent_identity", {})
        return None
    except Exception as error:  # noqa: BLE001 - any TLS/transport failure is the probe result
        return f"{type(error).__name__}: {error}"
    finally:
        client.clear()


def _fingerprint_if_changed(port, host, root_file, previous):
    current = _tls_handshake(port, host, root_file)
    return current if current and current != previous else None


def run(ctx):
    with pebble.HostNameResolution(ctx.state["hostname"]):
        return _run(ctx)


def _run(ctx):
    baseline = ctx.baseline_view()
    site = ctx.create_site("Secure app", HOST, policy_id=baseline["id"])
    info = pebble.start(ctx)
    account = ctx.admin.request("POST", "/api/acme/accounts",
        {"directory": info["directory"], "email": "ops@example.com", "accept_terms": True}, 201)
    ctx.fixture("administrator registered the ACME account through the management API "
        "(registration is console-only for agents)")
    lib.wait_ready(ctx.state, HOST)
    ctx.observe("fixture_acme_account_id", account.get("id"))

    agent = ctx.grant_key("workspace-wide certificates", ["read", "certificates", "configuration"])
    # Use the documented management hostname endpoint (with TLS SNI): a loopback
    # IP connection sends no server name and is displaced once the longer-lived
    # issued certificate becomes active (#1400, probed below).
    agent.mcp.url = pebble.hostname_mcp_url(ctx.state)

    accounts = agent.call("management_read", {"method": "GET", "path": "/api/acme/accounts"})
    discovered = _find(accounts, id=account["id"])
    ctx.observe("acme_accounts", [{"id": row.get("id"), "directory": row.get("directory"),
        "email": row.get("email")} for row in accounts])
    ctx.expect("acme_account_discovered",
        discovered is not None and discovered.get("directory") == info["directory"], discovered)
    if discovered is None:
        raise lib.DrillError("the fixture ACME account is not readable through MCP")

    issued = agent.op("POST", "/api/acme/certificates",
        {"name": "Secure app certificate", "domains": [HOST], "account_id": discovered["id"]})
    cert_id = issued.get("id")
    ctx.observe("issue_response", issued)
    if not cert_id:
        raise lib.DrillError(f"certificate issuance was not queued: {issued}")
    first_job = _wait_job(agent, cert_id)
    ctx.observe("issuance_job", {"id": first_job.get("id"), "status": first_job.get("status"),
        "attempts": first_job.get("attempts"), "orders": first_job.get("orders")})
    ctx.expect("issuance_job_succeeded", first_job.get("status") == "succeeded", first_job)

    # The issued certificate outlives the trial management certificate; a
    # management connection without SNI is displaced by it (filed as #1400).
    displaced = lib.drill.wait_until(
        lambda: _probe_without_sni(ctx.state, agent.mcp.key), seconds=20, interval=1.0)
    ctx.observe("no_sni_management_probe", {"displaced": bool(displaced), "error": displaced})
    if displaced:
        ctx.gap("management_tls_no_sni_displaced",
            "after the issued certificate became active, an MCP connection to the loopback "
            f"management URL without a server name failed TLS verification ({str(displaced)[:180]}): "
            "the listener presented the longer-lived site certificate instead of the stored "
            "management certificate; the scenario continued through the management hostname "
            f"{ctx.state['hostname']} with SNI. Filed as #1400.")
    _assign_and_renew(ctx, agent, site, cert_id, info)
    return {"outcome": "pass"}


def _assign_and_renew(ctx, agent, site, cert_id, info):
    certificate = _certificate_row(agent, cert_id)
    ctx.readback_value("certificate_after_issuance", certificate)
    ctx.expect("certificate_readback_is_valid",
        certificate.get("origin") == "acme" and certificate.get("domains") == [HOST]
        and bool(certificate.get("issuer")) and bool(certificate.get("not_before"))
        and bool(certificate.get("not_after"))
        and certificate.get("validity") in ("valid", "not yet valid"), certificate)

    detail = next((row for row in agent.call("list_applications", {"input": {"detail": "full"}})
        if row.get("id") == site["id"]), None)
    if detail is None:
        raise lib.DrillError("the fixture application is missing from list_applications detail full")
    update = {"name": detail["name"], "hostnames": detail["hostnames"],
        "technologies": detail.get("technologies") or [], "upstream": detail["upstream"],
        "enabled": detail["enabled"], "certificate_id": cert_id,
        "redirect_https": bool(detail.get("redirect_https")),
        "preserve_host": bool(detail.get("preserve_host"))}
    tests = [
        {"name": "ordinary request after assigning the certificate", "host": HOST, "method": "GET",
            "path": "/", "client_ip": CLIENT, "expected": "allow"},
        {"name": "environment file probe stays blocked", "host": HOST, "method": "GET",
            "path": "/.env", "client_ip": CLIENT, "expected": "block"},
    ]
    simulation = agent.call("simulate_rule_impact", {"method": "PUT",
        "path": f"/api/sites/{site['id']}", "input": update, "test_payloads": tests})
    ctx.observe("site_update_simulation", {
        "simulation_id_issued": bool(simulation.get("simulation_id")),
        "test_results": [{"name": item.get("name"), "outcome": item.get("outcome"),
            "passed": item.get("passed")} for item in simulation.get("test_results") or []]})
    if not simulation.get("simulation_id"):
        raise lib.DrillError(f"site update simulation refused: {str(simulation)[:300]}")
    agent.op("PUT", f"/api/sites/{site['id']}", update, simulation["simulation_id"])
    detail = next((row for row in agent.call("list_applications", {"input": {"detail": "full"}})
        if row.get("id") == site["id"]), None)
    ctx.readback_value("application_after_certificate",
        {"id": detail.get("id"), "certificate_id": detail.get("certificate_id")})
    ctx.expect("site_update_assigned_certificate",
        detail is not None and detail.get("certificate_id") == cert_id, detail.get("certificate_id"))

    https_port = _https_port(ctx.state)
    fingerprint = _wait_tls(https_port, HOST, info["root"], seconds=40)
    ctx.observe("https_after_issuance", {"port": https_port, "sha256": fingerprint})
    ctx.expect("https_serves_the_issued_certificate", bool(fingerprint), fingerprint)

    renewal = agent.op("POST", f"/api/certificates/{cert_id}/renew", {})
    ctx.observe("renewal_response", renewal)
    if not renewal.get("id"):
        raise lib.DrillError(f"renewal was not queued: {renewal}")
    second_job = _wait_job(agent, cert_id, job_id=renewal["id"])
    ctx.observe("renewal_job", {"id": second_job.get("id"), "status": second_job.get("status"),
        "attempts": second_job.get("attempts")})
    ctx.expect("renewal_job_succeeded", second_job.get("status") == "succeeded", second_job)

    renewed = _certificate_row(agent, cert_id)
    ctx.readback_value("certificate_after_renewal", renewed)
    changed = (renewed.get("not_before") != certificate.get("not_before")
        or renewed.get("updated_at") != certificate.get("updated_at"))
    ctx.expect("certificate_readback_changed", changed,
        {"before": {"not_before": certificate.get("not_before"), "updated_at": certificate.get("updated_at")},
         "after": {"not_before": renewed.get("not_before"), "updated_at": renewed.get("updated_at")}})

    renewed_fingerprint = lib.drill.wait_until(
        lambda: _fingerprint_if_changed(https_port, HOST, info["root"], fingerprint),
        seconds=40, interval=1.0)
    ctx.observe("https_after_renewal", {"sha256": renewed_fingerprint})
    ctx.expect("https_serves_the_renewed_certificate",
        bool(renewed_fingerprint) and renewed_fingerprint != fingerprint, renewed_fingerprint)
