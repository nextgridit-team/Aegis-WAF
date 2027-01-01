#!/usr/bin/env python3
"""Configuration and browser checks for the real Authentik login harness.

This file runs inside the isolated driver container on the harness network.
``provision`` creates synthetic groups, users, OIDC clients, a proxy provider,
a proxy outpost and the Aegis identity providers/access rules. ``test`` drives
real OIDC sign-ins for both setups described in docs/authentik.md and writes a
JSON report of the checks that passed.

All hostnames are reserved example.com names, all accounts and secrets are
generated for the run, and no external host is contacted.
"""
import argparse
import http.cookiejar
import json
import os
import re
import socket
import ssl
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass
from pathlib import Path
from typing import Callable, NoReturn

DEPENDENCIES = []

AUTH = "https://auth.example.com"
AEGIS = "http://aegis:9090"
APP1 = "https://app.example.com"
APP2 = "https://app2.example.com"
OUT = Path("/out")
GROUP = "aegis-users"
DEFAULT_FLOW_SLUGS = (
    "default-provider-authorization-implicit-consent",
    "default-invalidation-flow",
)
DEFAULT_SCOPE_NAMES = ("openid", "profile", "email")


@dataclass(frozen=True)
class Settings:
    """Synthetic credentials and paths handed to the driver."""

    ca_file: str
    authentik_token: str
    alice_password: str
    bob_password: str
    aegis_admin_user: str
    aegis_admin_password: str
    aegis_bootstrap: str
    app1_secret: str
    app2_secret: str
    app1_client_secret: str

    @property
    def ca_pem(self) -> str:
        """Return the test CA certificate as PEM text."""
        return Path(self.ca_file).read_text(encoding="utf-8")


@dataclass(frozen=True)
class OidcClient:
    """One Authentik OAuth2/OpenID provider and application pair."""

    name: str
    slug: str
    client_id: str
    secret: str
    redirect_uri: str


class FullHelpArgumentParser(argparse.ArgumentParser):
    """Print full help for any usage error."""

    def error(self, message: str) -> NoReturn:
        """Print the error and full help, then exit nonzero."""
        print(f"{self.prog}: error: {message}", file=sys.stderr)
        self.print_help()
        sys.exit(2)


def expect_dict(value: object) -> dict[str, object]:
    """Return value as a JSON object or raise."""
    if not isinstance(value, dict):
        raise AssertionError(f"expected a JSON object, saw {type(value).__name__}")
    return value


def expect_list(value: object) -> list[object]:
    """Return value as a JSON array or raise."""
    if not isinstance(value, list):
        raise AssertionError(f"expected a JSON array, saw {type(value).__name__}")
    return value


def tls_context(ca_file: str) -> ssl.SSLContext:
    """Return a verifying TLS client context trusting the test CA."""
    return ssl.create_default_context(cafile=ca_file)


def wait(condition: Callable[[], bool], seconds: int, label: str,
         interval: float = 1.0) -> None:
    """Poll a condition with a fixed bound and raise when it never holds."""
    attempts = int(seconds / interval) + 1
    last = "condition never ran"
    for _ in range(attempts):
        try:
            if condition():
                return
            last = "condition returned false"
        except (OSError, AssertionError, RuntimeError, urllib.error.URLError) as error:
            last = str(error)
        time.sleep(interval)
    raise AssertionError(f"timed out waiting for {label}: {last}")


class Response:
    """One HTTP response kept without automatic redirects."""

    def __init__(self, status: int, headers: object, body: bytes, url: str) -> None:
        """Store status, headers, body and the request URL."""
        self.status = status
        self.headers = headers
        self.body = body
        self.url = url

    def location(self) -> str:
        """Return the Location header value or an empty string."""
        if hasattr(self.headers, "get"):
            value = self.headers.get("location")
            if isinstance(value, list):
                return str(value[0]) if value else ""
            return str(value) if value is not None else ""
        return ""

    def json(self) -> object:
        """Decode the body as JSON."""
        return json.loads(self.body)


class Browser:
    """Cookie-keeping browser simulation for OIDC redirects and login flows."""

    def __init__(self, ca_file: str) -> None:
        """Create an opener with a CA-verifying TLS context and no redirects."""
        self.jar = http.cookiejar.CookieJar()
        self.identifications = 0
        self.password_prompts = 0

        class NoRedirect(urllib.request.HTTPRedirectHandler):
            """Return the redirect response instead of following it."""

            def redirect_request(self, *args: object, **kwargs: object) -> None:
                """Refuse every redirect so the caller controls navigation."""
                return None

        self.opener = urllib.request.build_opener(
            urllib.request.HTTPSHandler(context=tls_context(ca_file)),
            urllib.request.HTTPCookieProcessor(self.jar), NoRedirect())

    def request(self, method: str, url: str, data: bytes | None = None,
                headers: dict[str, str] | None = None) -> Response:
        """Send one request and return its response without following redirects."""
        request = urllib.request.Request(
            url, data=data, method=method, headers=dict(headers or {}))
        try:
            with self.opener.open(request, timeout=30) as response:
                return Response(response.status, response.headers, response.read(), url)
        except urllib.error.HTTPError as error:
            return Response(error.code, error.headers, error.read(), url)

    def get(self, url: str, headers: dict[str, str] | None = None) -> Response:
        """Send a GET request."""
        return self.request("GET", url, headers=headers)

    def post_json(self, url: str, body: dict[str, object],
                  headers: dict[str, str] | None = None) -> Response:
        """Send a JSON POST request."""
        merged = {"Content-Type": "application/json", "Accept": "application/json"}
        merged.update(headers or {})
        data = json.dumps(body).encode()
        return self.request("POST", url, data=data, headers=merged)

    def post_form(self, url: str, fields: dict[str, str],
                  headers: dict[str, str] | None = None) -> Response:
        """Send a form-encoded POST request."""
        merged = {"Content-Type": "application/x-www-form-urlencoded"}
        merged.update(headers or {})
        data = urllib.parse.urlencode(fields).encode()
        return self.request("POST", url, data=data, headers=merged)

    def cookies(self) -> dict[str, str]:
        """Return the current cookie name/value map."""
        return {cookie.name: cookie.value for cookie in self.jar}

    def add_cookie(self, name: str, value: str, domain: str) -> None:
        """Insert one host-only secure cookie for a replay check."""
        cookie = http.cookiejar.Cookie(
            version=0, name=name, value=value, port=None, port_specified=False,
            domain=domain, domain_specified=True, domain_initial_dot=False,
            path="/", path_specified=True, secure=True, expires=None,
            discard=False, comment=None, comment_url=None, rest={}, rfc2109=False)
        self.jar.set_cookie(cookie)

    def settle(self, url: str, response: Response) -> tuple[str, Response]:
        """Follow a bounded number of redirects and return the final JSON response."""
        for _ in range(5):
            if response.status not in (301, 302, 303, 307, 308) or not response.location():
                return url, response
            url = urllib.parse.urljoin(url, response.location())
            response = self.get(url, headers={"Accept": "application/json"})
        return url, response

    def solve_challenge(self, url: str, data: dict[str, object],
                        username: str, password: str) -> Response:
        """Answer one Authentik flow challenge."""
        component = str(data.get("component", ""))
        if component == "ak-stage-identification":
            self.identifications += 1
            return self.post_json(url, {"component": component, "uid_field": username})
        if component == "ak-stage-password":
            self.password_prompts += 1
            return self.post_json(url, {"component": component, "password": password})
        if component == "ak-stage-consent":
            return self.post_json(url, {"component": component, "consent": True})
        if component == "ak-stage-autosubmit":
            return self.post_json(url, data)
        raise AssertionError(f"unsupported flow challenge {component}")

    def flow(self, slug: str, query: str, username: str, password: str) -> None:
        """Solve an Authentik authentication flow until its redirect challenge."""
        url = f"{AUTH}/api/v3/flows/executor/{slug}/?{query}"
        response = self.get(url, headers={"Accept": "application/json"})
        url, response = self.settle(url, response)
        for _ in range(10):
            if response.status != 200 or not response.body.startswith(b"{"):
                raise AssertionError(f"flow executor {response.status} at {url}: {response.body[:200]!r}")
            data = expect_dict(response.json())
            if data.get("component") == "xak-flow-redirect":
                return
            response = self.solve_challenge(url, data, username, password)
            url, response = self.settle(url, response)
        raise AssertionError("flow did not finish")

    def navigate(self, url: str, username: str, password: str,
                 headers: dict[str, str] | None = None) -> tuple[Response, list[str]]:
        """Follow redirects, solving Authentik login flows with credentials."""
        trail: list[str] = []
        for _ in range(30):
            parsed = urllib.parse.urlparse(url)
            if parsed.netloc == "auth.example.com" and parsed.path.startswith("/if/flow/"):
                slug = parsed.path.split("/if/flow/")[1].strip("/")
                next_values = urllib.parse.parse_qs(parsed.query).get("next")
                self.flow(slug, parsed.query, username, password)
                url = urllib.parse.urljoin(AUTH, next_values[0]) if next_values else AUTH + "/"
                continue
            response = self.get(url, headers=headers)
            trail.append(f"{response.status} {url}")
            if response.status in (301, 302, 303, 307, 308) and response.location():
                url = urllib.parse.urljoin(url, response.location())
                continue
            return response, trail
        raise AssertionError(f"too many redirects: {trail[:4]}")


class AegisAPI:
    """Management API client for Aegis using its manual session cookie."""

    def __init__(self, settings: Settings) -> None:
        """Create a client with no session yet."""
        self.settings = settings
        self.opener = urllib.request.build_opener()
        self.csrf = ""
        self.session = ""

    def call(self, path: str, method: str = "GET", body: object = None,
             expected: int = 200) -> dict[str, object]:
        """Send one management request and return the JSON object response."""
        headers = {"X-Requested-With": "aegis-waf", "Content-Type": "application/json",
                   "X-CSRF-Token": self.csrf}
        if self.session:
            headers["Cookie"] = f"aegis_waf_session={self.session}"
        data = None if body is None else json.dumps(body).encode()
        request = urllib.request.Request(AEGIS + path, data=data, method=method, headers=headers)
        try:
            with self.opener.open(request, timeout=60) as response:
                self._store_cookie(response.headers)
                raw = response.read()
                if response.status != expected:
                    raise AssertionError(f"Aegis {method} {path}: {response.status}: {raw[:200]!r}")
                return expect_dict(json.loads(raw)) if raw else {}
        except urllib.error.HTTPError as error:
            raw = error.read()
            raise AssertionError(
                f"Aegis {method} {path}: {error.code} expected {expected}: {raw[:200]!r}") from None

    def _store_cookie(self, headers: object) -> None:
        """Keep the management session cookie from a response."""
        values = headers.get_all("Set-Cookie") if hasattr(headers, "get_all") else []
        for cookie in values or []:
            if cookie.startswith("aegis_waf_session="):
                self.session = cookie.split(";", 1)[0].split("=", 1)[1]

    def setup_and_login(self) -> None:
        """Create the first administrator and sign in."""
        self.call("/api/setup", "POST", {
            "username": self.settings.aegis_admin_user,
            "password": self.settings.aegis_admin_password,
            "secret": self.settings.aegis_bootstrap}, expected=201)
        login = self.call("/api/login", "POST", {
            "username": self.settings.aegis_admin_user,
            "password": self.settings.aegis_admin_password})
        self.csrf = str(login["csrf"])


class AuthentikAPI:
    """Bearer-token client for the Authentik REST API."""

    def __init__(self, settings: Settings) -> None:
        """Create a client using the bootstrap administrator token."""
        self.settings = settings
        self.base = AUTH + "/api/v3"
        self.opener = urllib.request.build_opener(
            urllib.request.HTTPSHandler(context=tls_context(settings.ca_file)))

    def call(self, path: str, method: str = "GET", body: object = None) -> object:
        """Send one request and return the parsed JSON body (empty object on 204)."""
        request = urllib.request.Request(
            self.base + path, method=method,
            data=None if body is None else json.dumps(body).encode(),
            headers={"Authorization": "Bearer " + self.settings.authentik_token,
                     "Content-Type": "application/json"})
        try:
            with self.opener.open(request, timeout=60) as response:
                raw = response.read()
                if response.status not in (200, 201, 204):
                    raise AssertionError(f"Authentik {method} {path}: {response.status}: {raw[:200]!r}")
                return json.loads(raw) if raw else {}
        except urllib.error.HTTPError as error:
            raw = error.read()
            raise AssertionError(f"Authentik {method} {path}: {error.code}: {raw[:200]!r}") from None

    def items(self, path: str) -> list[dict[str, object]]:
        """Return the results array of a paginated list endpoint."""
        page = expect_dict(self.call(path))
        return [expect_dict(item) for item in expect_list(page.get("results", []))]


def read_defaults(ak: AuthentikAPI) -> dict[str, object]:
    """Read the Authentik defaults the setup uses, naming every one missing.

    Return {"flows": {slug: pk}, "scopes": {name: pk}, "signing": pk} and raise
    AssertionError listing each default that does not exist yet.
    """
    flows: dict[str, str] = {}
    missing: list[str] = []
    for slug in DEFAULT_FLOW_SLUGS:
        rows = ak.items(f"/flows/instances/?slug={slug}")
        if rows:
            flows[slug] = str(rows[0]["pk"])
        else:
            missing.append(f"flow {slug}")
    managed = {str(row.get("scope_name")): str(row["pk"]) for row in
               ak.items("/propertymappings/provider/scope/?page_size=100")
               if row.get("managed")}
    scopes: dict[str, str] = {}
    for name in DEFAULT_SCOPE_NAMES:
        if name in managed:
            scopes[name] = managed[name]
        else:
            missing.append(f"scope {name}")
    certificates = ak.items("/crypto/certificatekeypairs/?page_size=20")
    signing = str(certificates[0]["pk"]) if certificates else ""
    if not signing:
        missing.append("signing certificate")
    if missing:
        raise AssertionError("Authentik defaults are missing: " + ", ".join(missing))
    return {"flows": flows, "scopes": scopes, "signing": signing}


def wait_defaults(ak: AuthentikAPI, seconds: int,
                  interval: float = 2.0) -> dict[str, object]:
    """Wait until Authentik has created every default the setup reads.

    Return the defaults read; when the time is up the error names what is missing.
    """
    defaults: dict[str, object] | None = None

    def ready() -> bool:
        """Read the defaults once they all exist, else raise naming the missing ones."""
        nonlocal defaults
        defaults = read_defaults(ak)
        return True

    wait(ready, seconds, "Authentik defaults", interval)
    assert defaults is not None
    return defaults


class Provisioner:
    """Create all synthetic Authentik and Aegis configuration for the run."""

    def __init__(self, settings: Settings) -> None:
        """Store settings and create the API clients."""
        self.settings = settings
        self.ak = AuthentikAPI(settings)
        self.aegis = AegisAPI(settings)

    def run(self) -> None:
        """Wait for both services, configure Authentik and Aegis."""
        wait(self._authentik_ready, 180, "Authentik readiness", 2.0)
        wait(self._aegis_ready, 120, "Aegis management readiness")
        context = wait_defaults(self.ak, 120, 2.0)
        state = self._configure_authentik(context)
        self._configure_aegis(state)
        print("Authentik and Aegis provisioned", flush=True)

    def _authentik_ready(self) -> bool:
        """Return whether the Authentik readiness endpoint answers."""
        response = Browser(self.settings.ca_file).get(AUTH + "/-/health/ready/")
        return response.status in (200, 204)

    def _aegis_ready(self) -> bool:
        """Return whether the Aegis management port accepts connections."""
        try:
            with socket.create_connection(("aegis", 9090), timeout=2):
                return True
        except OSError:
            return False

    def _configure_authentik(self, context: dict[str, object]) -> dict[str, object]:
        """Create users, providers, applications and the proxy outpost."""
        group = expect_dict(self.ak.call("/core/groups/", "POST", {"name": GROUP}))
        users = self._create_users(str(group["pk"]))
        self._create_oidc_clients(context)
        outpost = self._create_proxy_outpost(expect_dict(context["flows"]))
        token = expect_dict(self.ak.call(
            f"/core/tokens/{outpost['token_identifier']}/view_key/"))
        OUT.mkdir(exist_ok=True)
        (OUT / "outpost_token.txt").write_text(str(token["key"]) + "\n", encoding="utf-8")
        state = {"outpost_uuid": outpost["pk"], "users": users}
        (OUT / "state.json").write_text(json.dumps(state, indent=2), encoding="utf-8")
        return state

    def _create_users(self, group_pk: str) -> dict[str, int]:
        """Create two synthetic accounts, one inside the allowed group."""
        created: dict[str, int] = {}
        accounts = (("alice", self.settings.alice_password, True),
                    ("bob", self.settings.bob_password, False))
        for name, password, member in accounts:
            groups = [group_pk] if member else []
            user = expect_dict(self.ak.call("/core/users/", "POST", {
                "username": name, "name": name.title() + " Example",
                "email": f"{name}@example.com", "is_active": True, "groups": groups}))
            self.ak.call(f"/core/users/{user['pk']}/set_password/", "POST", {"password": password})
            created[name] = int(str(user["pk"]))
        return created

    def _create_oidc_provider(self, client: OidcClient,
                              context: dict[str, object]) -> int:
        """Create one OAuth2/OpenID provider and its application."""
        flows = expect_dict(context["flows"])
        scopes = expect_dict(context["scopes"])
        provider = expect_dict(self.ak.call("/providers/oauth2/", "POST", {
            "name": client.name, "authorization_flow": flows["default-provider-authorization-implicit-consent"],
            "invalidation_flow": flows["default-invalidation-flow"],
            "client_type": "confidential", "client_id": client.client_id,
            "client_secret": client.secret,
            "grant_types": ["authorization_code", "refresh_token"],
            "include_claims_in_id_token": True,
            "redirect_uris": [{"matching_mode": "strict", "url": client.redirect_uri,
                               "redirect_uri_type": "authorization"}],
            "property_mappings": [scopes["openid"], scopes["profile"], scopes["email"]],
            "signing_key": context["signing"], "issuer_mode": "per_provider",
            "sub_mode": "user_username"}))
        self.ak.call("/core/applications/", "POST", {
            "name": client.name, "slug": client.slug, "provider": provider["pk"]})
        return int(str(provider["pk"]))

    def _create_oidc_clients(self, context: dict[str, object]) -> None:
        """Create the OIDC registrations for both setups and the Aegis gates."""
        clients = (
            OidcClient("Aegis app one", "aegis-app1", "aegis-app1",
                       self.settings.app1_secret, APP1 + "/__aegis/auth/callback"),
            OidcClient("App one portal", "app1-portal", "app1-internal",
                       self.settings.app1_client_secret, APP1 + "/app/callback"),
            OidcClient("Aegis app two", "aegis-app2", "aegis-app2",
                       self.settings.app2_secret, APP2 + "/__aegis/auth/callback"),
        )
        for client in clients:
            self._create_oidc_provider(client, context)

    def _create_proxy_outpost(self, flows: dict[str, object]) -> dict[str, object]:
        """Create the proxy provider, application and manual outpost."""
        provider = expect_dict(self.ak.call("/providers/proxy/", "POST", {
            "name": "App Two proxy",
            "authorization_flow": flows["default-provider-authorization-implicit-consent"],
            "invalidation_flow": flows["default-invalidation-flow"],
            "external_host": APP2, "internal_host": "http://app2:8000", "mode": "proxy"}))
        self.ak.call("/core/applications/", "POST", {
            "name": "App Two", "slug": "app2", "provider": provider["pk"]})
        return expect_dict(self.ak.call("/outposts/instances/", "POST", {
            "name": "Aegis test outpost", "type": "proxy", "providers": [provider["pk"]],
            "config": {"authentik_host": AUTH, "authentik_host_browser": AUTH}}))

    def _configure_aegis(self, state: dict[str, object]) -> None:
        """Create the certificate, sites, providers and access rules in Aegis."""
        self.aegis.setup_and_login()
        cert_id = self._upload_certificate()
        sites = self._create_sites(cert_id)
        providers = {
            "app1": self._create_provider(
                "Authentik app one", "aegis-app1", self.settings.app1_secret, "aegis-app1"),
            "app2": self._create_provider(
                "Authentik app two", "aegis-app2", self.settings.app2_secret, "aegis-app2"),
        }
        for name, provider_id in providers.items():
            tested = self.aegis.call(f"/api/identity-providers/{provider_id}/test", "POST", {})
            if not tested.get("ok"):
                raise AssertionError(f"provider test failed for {name}: {tested}")
        for host, provider_id in ((APP1, providers["app1"]), (APP2, providers["app2"])):
            site_id = sites["one" if host == APP1 else "two"]
            self.aegis.call(f"/api/application-access/{site_id}", "PUT", {
                "revision": 0, "enabled": True, "provider_id": provider_id,
                "public_origin": host, "allowed_groups": [GROUP],
                "allow_any_authenticated": False, "session_minutes": 30})
        state.update({"sites": sites, "providers": providers})
        (OUT / "state.json").write_text(json.dumps(state, indent=2), encoding="utf-8")

    def _upload_certificate(self) -> int:
        """Upload the generated HTTPS certificate to Aegis and return its id."""
        certificate = self.aegis.call("/api/certificates", "POST", {
            "name": "Authentik test",
            "chain_pem": Path("/certs/app.crt").read_text(encoding="utf-8"),
            "private_key_pem": Path("/certs/app.key").read_text(encoding="utf-8")})
        return int(str(certificate["id"]))

    def _create_sites(self, certificate_id: int) -> dict[str, int]:
        """Create the two protected sites; the second forwards to the outpost."""
        first = self.aegis.call("/api/sites", "POST", {
            "name": "App One", "hostnames": ["app.example.com"], "upstream": "http://app1:8000",
            "certificate_id": certificate_id, "redirect_https": False,
            "preserve_host": True, "enabled": True, "initial_policy_id": 0})
        second = self.aegis.call("/api/sites", "POST", {
            "name": "App Two", "hostnames": ["app2.example.com"],
            "upstream": "http://outpost:9000", "certificate_id": certificate_id,
            "redirect_https": False, "preserve_host": True, "enabled": True,
            "initial_policy_id": 0})
        return {"one": int(str(first["id"])), "two": int(str(second["id"]))}

    def _create_provider(self, name: str, client_id: str, secret: str, slug: str) -> int:
        """Create one Aegis OIDC identity provider trusting the test CA."""
        provider = self.aegis.call("/api/identity-providers", "POST", {
            "name": name, "type": "oidc", "enabled": True, "secret": secret,
            "ca_pem": self.settings.ca_pem,
            "oidc": {"issuer": f"{AUTH}/application/o/{slug}/", "client_id": client_id,
                     "scopes": ["openid", "profile", "email"], "groups_claim": "groups"}})
        return int(str(provider["id"]))


class Checks:
    """Drive the browser checks for both setups and write the report."""

    def __init__(self, settings: Settings, state: dict[str, object]) -> None:
        """Store settings, provisioned state and an empty result list."""
        self.settings = settings
        self.state = state
        self.results: list[str] = []

    def run(self) -> list[str]:
        """Wait for the gates, run both setups and write the report file."""
        self._wait_gates()
        self._run_setup_one()
        self._run_setup_two(str(self.state["outpost_uuid"]))
        (OUT / "report.json").write_text(json.dumps({"checks": self.results}, indent=2),
                                         encoding="utf-8")
        print(f"ALL {len(self.results)} CHECKS PASSED", flush=True)
        return self.results

    def _wait_gates(self) -> None:
        """Wait until both Aegis applications redirect anonymous visitors."""
        for origin in (APP1, APP2):
            condition = lambda origin=origin: Browser(self.settings.ca_file).get(
                origin + "/").status in (302, 303)
            wait(condition, 60, f"gate on {origin}")

    def _record(self, name: str, action: Callable[[], None]) -> None:
        """Run one check, print its pass line and record its name."""
        action()
        self.results.append(name)
        print("PASS:", name, flush=True)

    def _run_setup_one(self) -> None:
        """Run all setup one checks."""
        self._record("setup 1: a visitor without a login reaches nothing",
                     self._one_anonymous)
        self._record("setup 1: one Authentik sign-in opens Aegis and the application login",
                     self._one_login)
        self._record("setup 1: a user outside the group is refused", self._one_outsider)
        self._record("setup 1: identity headers sent by the visitor never reach the application",
                     self._one_headers)
        self._record("setup 1: sign-out ends the access", self._one_signout)

    def _one_anonymous(self) -> None:
        """Assert anonymous and forged-header requests never reach app one."""
        before = self._app_state("app1")["requests"]
        response = Browser(self.settings.ca_file).get(APP1 + "/")
        self._expect_login_redirect(response, APP1)
        forged = Browser(self.settings.ca_file).get(APP1 + "/", headers={
            "X-Aegis-Identity-User": "forged-visitor",
            "X-Aegis-Identity-Groups": "forged-group",
            "X-Aegis-Identity-Token": "forged-token",
            "X-Aegis-Identity-Subject": "forged-subject",
            "X-Aegis-Identity-Email": "forged@example.com"})
        self._expect_login_redirect(forged, APP1)
        if self._app_state("app1")["requests"] != before:
            raise AssertionError("anonymous request reached the application")

    def _one_login(self) -> None:
        """Assert one Authentik sign-in opens Aegis and the app's own login."""
        browser = Browser(self.settings.ca_file)
        response, trail = browser.navigate(APP1 + "/", "alice", self.settings.alice_password)
        if response.status != 200:
            raise AssertionError(f"Aegis login failed: {response.status} {trail[-3:]}")
        payload = expect_dict(response.json())
        if payload.get("app") != "oidc" or payload.get("user") is not None:
            raise AssertionError(f"unexpected first page: {str(payload)[:200]}")
        if browser.password_prompts != 1:
            raise AssertionError(f"expected one password prompt, saw {browser.password_prompts}")
        response, trail = browser.navigate(APP1 + "/app/login", "alice", self.settings.alice_password)
        if response.status != 200:
            raise AssertionError(f"application login failed: {response.status} {trail[-3:]}")
        payload = expect_dict(response.json())
        user = expect_dict(payload.get("user"))
        groups = expect_list(user.get("groups"))
        if user.get("username") != "alice" or GROUP not in groups:
            raise AssertionError(f"application identity mismatch: {user}")
        if browser.password_prompts != 1:
            raise AssertionError(f"second password prompt appeared: {browser.password_prompts}")

    def _one_outsider(self) -> None:
        """Assert a user outside the allowed group is refused by Aegis."""
        browser = Browser(self.settings.ca_file)
        response, _ = browser.navigate(APP1 + "/", "bob", self.settings.bob_password)
        if response.status != 403 or b"identity does not belong to an allowed group" not in response.body:
            raise AssertionError(f"outsider was not refused by group: {response.status}")

    def _one_headers(self) -> None:
        """Assert forged identity headers never reach app one."""
        browser = Browser(self.settings.ca_file)
        browser.navigate(APP1 + "/", "alice", self.settings.alice_password)
        self._assert_headers_stripped(browser, APP1, self._forged_headers())

    def _one_signout(self) -> None:
        """Assert Aegis sign-out ends access and Authentik sign-out ends SSO."""
        browser = Browser(self.settings.ca_file)
        browser.navigate(APP1 + "/", "alice", self.settings.alice_password)
        saved = browser.cookies().get("__Host-aegis_application", "")
        if not saved:
            raise AssertionError("no Aegis session cookie")
        self._logout_aegis(browser, APP1)
        replay = Browser(self.settings.ca_file)
        replay.add_cookie("__Host-aegis_application", saved, "app.example.com")
        before = self._app_state("app1")["requests"]
        self._expect_login_redirect(replay.get(APP1 + "/"), APP1)
        if self._app_state("app1")["requests"] != before:
            raise AssertionError("signed-out request reached the application")
        self._logout_authentik(browser)
        fresh = Browser(self.settings.ca_file)
        response, _ = fresh.navigate(APP1 + "/", "alice", self.settings.alice_password)
        if response.status != 200 or fresh.password_prompts != 1:
            raise AssertionError("Authentik session survived its sign-out flow")

    def _run_setup_two(self, outpost_uuid: str) -> None:
        """Run all setup two checks after the proxy outpost is healthy."""
        self._wait_outpost(outpost_uuid)
        wait(lambda: Browser(self.settings.ca_file).get(APP2 + "/").status in (302, 303),
             60, "gate on " + APP2)
        self._record("setup 2: a visitor without a login reaches nothing",
                     self._two_anonymous)
        self._record("setup 2: one Authentik sign-in opens the gate and the proxy outpost",
                     self._two_login)
        self._record("setup 2: a user outside the group is refused", self._two_outsider)
        self._record("setup 2: identity headers sent by the visitor never reach the application",
                     self._two_headers)
        self._record("setup 2: sign-out ends the access", self._two_signout)

    def _wait_outpost(self, outpost_uuid: str) -> None:
        """Wait until Authentik reports the proxy outpost healthy."""
        api = AuthentikAPI(self.settings)
        def healthy() -> bool:
            data = api.call(f"/outposts/instances/{outpost_uuid}/health/")
            if isinstance(data, list):
                return bool(data)
            return bool(expect_dict(data).get("healthy"))
        wait(healthy, 120, "Authentik proxy outpost", 2.0)

    def _two_anonymous(self) -> None:
        """Assert anonymous and forged-header requests never reach app two."""
        before = self._app_state("app2")["requests"]
        response = Browser(self.settings.ca_file).get(APP2 + "/")
        self._expect_login_redirect(response, APP2)
        forged = Browser(self.settings.ca_file).get(APP2 + "/", headers={
            "X-Aegis-Identity-User": "forged-visitor",
            "X-authentik-username": "forged-outpost",
            "X-authentik-groups": "forged-outpost-group"})
        self._expect_login_redirect(forged, APP2)
        if self._app_state("app2")["requests"] != before:
            raise AssertionError("anonymous request reached the application")

    def _two_login(self) -> None:
        """Assert one sign-in opens Aegis and the proxy outpost path."""
        browser = Browser(self.settings.ca_file)
        response, trail = browser.navigate(APP2 + "/", "alice", self.settings.alice_password)
        if response.status != 200:
            raise AssertionError(f"Aegis/outpost login failed: {response.status} {trail[-4:]}")
        payload = expect_dict(response.json())
        if payload.get("app") != "proxy" or payload.get("user") != "alice":
            raise AssertionError(f"unexpected outpost identity: {str(payload)[:200]}")
        if GROUP not in str(payload.get("groups", "")):
            raise AssertionError(f"group missing from outpost headers: {payload.get('groups')!r}")
        if browser.password_prompts != 1:
            raise AssertionError(f"expected one password prompt, saw {browser.password_prompts}")

    def _two_outsider(self) -> None:
        """Assert a user outside the group is refused before the outpost."""
        before = self._app_state("app2")["requests"]
        browser = Browser(self.settings.ca_file)
        response, _ = browser.navigate(APP2 + "/", "bob", self.settings.bob_password)
        if response.status != 403 or b"identity does not belong to an allowed group" not in response.body:
            raise AssertionError(f"outsider was not refused by group: {response.status}")
        if self._app_state("app2")["requests"] != before:
            raise AssertionError("refused user reached the application")

    def _two_headers(self) -> None:
        """Assert forged identity and outpost headers never reach app two."""
        browser = Browser(self.settings.ca_file)
        browser.navigate(APP2 + "/", "alice", self.settings.alice_password)
        forged = self._forged_headers()
        forged.update({"X-authentik-username": "forged-outpost-alice",
                       "X-authentik-groups": "forged-outpost-groups",
                       "X-authentik-email": "forged-outpost@example.com"})
        self._assert_headers_stripped(browser, APP2, forged)

    def _two_signout(self) -> None:
        """Assert sign-out ends app two access and Authentik SSO."""
        browser = Browser(self.settings.ca_file)
        browser.navigate(APP2 + "/", "alice", self.settings.alice_password)
        saved = browser.cookies().get("__Host-aegis_application", "")
        if not saved:
            raise AssertionError("no Aegis session cookie")
        self._logout_aegis(browser, APP2)
        replay = Browser(self.settings.ca_file)
        replay.add_cookie("__Host-aegis_application", saved, "app2.example.com")
        before = self._app_state("app2")["requests"]
        self._expect_login_redirect(replay.get(APP2 + "/"), APP2)
        if self._app_state("app2")["requests"] != before:
            raise AssertionError("signed-out request reached the application")
        self._logout_authentik(browser)
        fresh = Browser(self.settings.ca_file)
        response, _ = fresh.navigate(APP2 + "/", "alice", self.settings.alice_password)
        if response.status != 200 or fresh.password_prompts != 1:
            raise AssertionError("Authentik session survived its sign-out flow")

    def _forged_headers(self) -> dict[str, str]:
        """Return the visitor-supplied identity headers the harness sends."""
        return {
            "X-Aegis-Identity-User": "forged-user-alice",
            "X-Aegis-Identity-Groups": "forged-groups-alice",
            "X-Aegis-Identity-Token": "forged-token-alice",
            "X-Aegis-Identity-Subject": "forged-subject-alice",
            "X-Aegis-Identity-Email": "forged-email-alice",
        }

    def _assert_headers_stripped(self, browser: Browser, origin: str,
                                 forged: dict[str, str]) -> None:
        """Assert no forged header value or Aegis identity header reached the app."""
        response = browser.get(origin + "/", headers=forged)
        if response.status != 200:
            raise AssertionError(f"signed-in request failed: {response.status}")
        payload = expect_dict(response.json())
        text = json.dumps(payload.get("headers", []))
        if "forged-" in text:
            raise AssertionError(f"forged header reached the application: {text[:300]}")
        headers = expect_list(payload.get("headers", []))
        names = [str(expect_list(item)[0]).lower() for item in headers]
        if any(name.startswith("x-aegis-identity-") for name in names):
            raise AssertionError(f"Aegis identity header reached the application: {names}")
        if origin == APP2 and payload.get("user") != "alice":
            raise AssertionError(f"outpost identity changed: {payload.get('user')!r}")

    def _app_state(self, host: str) -> dict[str, object]:
        """Read the fixture application request counters on the test network."""
        response = Browser(self.settings.ca_file).get(f"http://{host}:8000/__test/state")
        if response.status != 200:
            raise AssertionError(f"app state on {host}: {response.status}")
        return expect_dict(response.json())

    def _expect_login_redirect(self, response: Response, origin: str) -> None:
        """Assert the response redirects to the Aegis login route."""
        if response.status != 302:
            raise AssertionError(f"expected login redirect, got {response.status}")
        location = urllib.parse.urljoin(origin + "/", response.location())
        if not location.startswith(origin + "/__aegis/auth/login"):
            raise AssertionError(f"unexpected redirect location: {location!r}")

    def _logout_aegis(self, browser: Browser, origin: str) -> None:
        """Submit the Aegis sign-out form from the browser's session."""
        page = browser.get(origin + "/__aegis/auth/logout")
        if page.status != 200:
            raise AssertionError(f"logout page returned {page.status}")
        match = re.search(rb'name="csrf"[^>]*value="([^"]+)"', page.body)
        if not match:
            raise AssertionError(f"logout page had no csrf: {page.body[:200]!r}")
        response = browser.post_form(origin + "/__aegis/auth/logout",
                                     {"csrf": match.group(1).decode()}, {"Origin": origin})
        if response.status != 200 or b"Signed out" not in response.body:
            raise AssertionError(f"logout POST returned {response.status}")

    def _logout_authentik(self, browser: Browser) -> None:
        """Run Authentik's default invalidation flow for the browser session."""
        page = browser.get(AUTH + "/if/flow/default-invalidation-flow/?next=/")
        if page.status != 200:
            raise AssertionError(f"Authentik logout page returned {page.status}")
        response = browser.get(AUTH + "/api/v3/flows/executor/default-invalidation-flow/?next=/",
                               {"Accept": "application/json"})
        if response.status != 200:
            raise AssertionError(f"Authentik logout flow returned {response.status}")
        data = expect_dict(response.json())
        if data.get("component") != "xak-flow-redirect":
            raise AssertionError(f"Authentik logout did not complete: {data.get('component')}")


def settings_from_environment() -> Settings:
    """Build driver settings from the container environment."""
    return Settings(
        ca_file=os.environ["CA_FILE"], authentik_token=os.environ["AUTHENTIK_TOKEN"],
        alice_password=os.environ["ALICE_PASSWORD"], bob_password=os.environ["BOB_PASSWORD"],
        aegis_admin_user=os.environ["AEGIS_ADMIN_USER"],
        aegis_admin_password=os.environ["AEGIS_ADMIN_PASSWORD"],
        aegis_bootstrap=os.environ["AEGIS_BOOTSTRAP_SECRET"],
        app1_secret=os.environ["AEGIS_APP1_SECRET"],
        app2_secret=os.environ["AEGIS_APP2_SECRET"],
        app1_client_secret=os.environ["APP1_CLIENT_SECRET"])


def build_parser() -> FullHelpArgumentParser:
    """Build the phase CLI with documented options and examples."""
    parser = FullHelpArgumentParser(
        description="Provision or exercise the real Authentik login harness.",
        epilog=("Examples:\n"
                "  python3 authentik_login_driver.py provision\n"
                "  python3 authentik_login_driver.py test\n"),
        formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("phase", choices=("provision", "test"),
                        help="Run configuration (provision) or browser checks (test)")
    return parser


def main(argv: list[str] | None = None) -> int:
    """Run the requested driver phase and return the process exit code."""
    parser = build_parser()
    if argv is None and len(sys.argv) == 1:
        parser.print_help()
        return 2
    args = parser.parse_args(argv)
    settings = settings_from_environment()
    if args.phase == "provision":
        Provisioner(settings).run()
        return 0
    state = expect_dict(json.loads((OUT / "state.json").read_text(encoding="utf-8")))
    Checks(settings, state).run()
    return 0


if __name__ == "__main__":
    sys.exit(main())
