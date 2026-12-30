#!/usr/bin/env python3
"""Fixture application for the real Authentik login harness.

Two roles share one small HTTP server:

* ``APP_ROLE=oidc`` is an application with its own OpenID Connect login through
  Authentik. It exposes ``/app/login`` and ``/app/callback`` and shows the
  signed-in identity on ``/``.
* ``APP_ROLE=proxy`` is an application with no login of its own. It returns the
  request headers and the Authentik outpost identity headers it received.

``/__test/state`` reports how many ordinary requests reached the application
and which headers they carried, so the harness can prove that unauthenticated
or forged traffic never arrived. All values are synthetic.
"""
import base64
import hashlib
import http.cookies
import http.server
import json
import os
import secrets
import ssl
import threading
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass
from typing import NamedTuple

DEPENDENCIES = []


class Reply(NamedTuple):
    """One HTTP reply produced by the fixture application."""

    status: int
    content_type: str
    body: bytes
    cookies: tuple[str, ...] = ()
    location: str = ""


@dataclass(frozen=True)
class Config:
    """Fixture configuration supplied through environment variables."""

    role: str
    issuer: str
    client_id: str
    client_secret: str
    redirect_uri: str
    ca_file: str


def json_reply(payload: object, status: int = 200) -> Reply:
    """Return a JSON HTTP reply."""
    return Reply(status, "application/json", json.dumps(payload).encode())


def html_reply(status: int, text: str, cookies: tuple[str, ...] = (),
               location: str = "") -> Reply:
    """Return a small HTML reply, optionally with cookies and a redirect."""
    return Reply(status, "text/html; charset=utf-8", text.encode(), cookies, location)


def decode_jwt_payload(token: str) -> dict[str, object]:
    """Decode the payload segment of a compact JWT without verifying it."""
    part = token.split(".")[1]
    part += "=" * (-len(part) % 4)
    decoded = json.loads(base64.urlsafe_b64decode(part))
    if not isinstance(decoded, dict):
        raise ValueError("JWT payload is not an object")
    return decoded


class Application:
    """State and routing of one fixture application instance."""

    def __init__(self, config: Config) -> None:
        """Create empty session, flow and request state for one role."""
        self.config = config
        self.lock = threading.Lock()
        self.sessions: dict[str, dict[str, object]] = {}
        self.flows: dict[str, dict[str, str]] = {}
        self.metadata: dict[str, object] | None = None
        self.requests = 0
        self.paths: list[str] = []
        self.seen_headers: list[list[list[str]]] = []

    def tls_context(self) -> ssl.SSLContext:
        """Return a TLS client context that trusts the configured test CA."""
        if self.config.ca_file:
            return ssl.create_default_context(cafile=self.config.ca_file)
        return ssl.create_default_context()

    def discovery(self) -> dict[str, object]:
        """Fetch and cache the provider discovery document."""
        if self.metadata is None:
            url = self.config.issuer.rstrip("/") + "/.well-known/openid-configuration"
            with urllib.request.urlopen(url, context=self.tls_context(), timeout=15) as response:
                if response.getcode() != 200:
                    raise OSError(f"discovery returned HTTP {response.getcode()}")
                payload = json.load(response)
            if not isinstance(payload, dict):
                raise ValueError("discovery document is not an object")
            self.metadata = payload
        return self.metadata

    def token_request(self, code: str, verifier: str) -> dict[str, object]:
        """Exchange one authorization code for tokens."""
        metadata = self.discovery()
        token_endpoint = str(metadata["token_endpoint"])
        body = urllib.parse.urlencode({
            "grant_type": "authorization_code", "code": code,
            "redirect_uri": self.config.redirect_uri,
            "client_id": self.config.client_id, "client_secret": self.config.client_secret,
            "code_verifier": verifier,
        }).encode()
        request = urllib.request.Request(token_endpoint, data=body,
            headers={"Content-Type": "application/x-www-form-urlencoded"})
        with urllib.request.urlopen(request, context=self.tls_context(), timeout=15) as response:
            if response.getcode() != 200:
                raise OSError(f"token endpoint returned HTTP {response.getcode()}")
            tokens = json.load(response)
        if not isinstance(tokens, dict):
            raise ValueError("token response is not an object")
        return tokens

    def record(self, path: str, headers: list[list[str]]) -> None:
        """Record one ordinary (non-inspection) request."""
        with self.lock:
            self.requests += 1
            self.paths.append(path)
            self.seen_headers.append(headers)

    def state_reply(self) -> Reply:
        """Return the current request counter and captured headers."""
        with self.lock:
            payload = {"requests": self.requests, "paths": self.paths,
                       "seen_headers": self.seen_headers}
        return json_reply(payload)

    def proxy_reply(self, path: str, query: str, headers: list[list[str]]) -> Reply:
        """Return what the outpost-protected application received."""
        lowered = {name.lower(): value for name, value in headers}
        return json_reply({
            "app": "proxy", "path": path, "query": query,
            "user": lowered.get("x-authentik-username"),
            "groups": lowered.get("x-authentik-groups"),
            "headers": headers,
        })

    def oidc_payload(self, path: str, session_id: str,
                     headers: list[list[str]]) -> Reply:
        """Return the application page for an optional application session."""
        info: dict[str, object] | None = None
        if session_id:
            with self.lock:
                info = self.sessions.get(session_id)
        return json_reply({"app": "oidc", "path": path, "user": info, "headers": headers})

    def oidc_login(self) -> Reply:
        """Start the application's own OIDC login through Authentik."""
        state = secrets.token_urlsafe(24)
        verifier = secrets.token_urlsafe(64)
        nonce = secrets.token_urlsafe(24)
        challenge = base64.urlsafe_b64encode(
            hashlib.sha256(verifier.encode()).digest()).decode().rstrip("=")
        flow_cookie = secrets.token_urlsafe(24)
        with self.lock:
            self.flows[flow_cookie] = {"state": state, "verifier": verifier, "nonce": nonce}
        query = urllib.parse.urlencode({
            "client_id": self.config.client_id, "response_type": "code",
            "scope": "openid profile email", "redirect_uri": self.config.redirect_uri,
            "state": state, "nonce": nonce, "code_challenge": challenge,
            "code_challenge_method": "S256",
        })
        cookie = f"app1_flow={flow_cookie}; Path=/; Secure; HttpOnly; SameSite=Lax"
        endpoint = str(self.discovery()["authorization_endpoint"])
        return html_reply(302, "", (cookie,), endpoint + "?" + query)

    def oidc_callback(self, query: str, cookies: dict[str, str]) -> Reply:
        """Finish the application's own OIDC login and create its session."""
        values = urllib.parse.parse_qs(query)
        code = (values.get("code") or [""])[0]
        state = (values.get("state") or [""])[0]
        flow_cookie = cookies.get("app1_flow", "")
        with self.lock:
            flow = self.flows.pop(flow_cookie, None)
        if flow is None or flow["state"] != state or not code:
            return json_reply({"error": "invalid application login callback"}, 400)
        try:
            tokens = self.token_request(code, flow["verifier"])
            claims = decode_jwt_payload(str(tokens["id_token"]))
        except (OSError, ValueError, KeyError, IndexError) as error:
            return json_reply({"error": f"token exchange failed: {type(error).__name__}"}, 401)
        if claims.get("nonce") != flow["nonce"]:
            return json_reply({"error": "nonce mismatch"}, 401)
        session_id = secrets.token_urlsafe(24)
        groups = claims.get("groups")
        with self.lock:
            self.sessions[session_id] = {
                "username": claims.get("preferred_username") or claims.get("sub"),
                "subject": claims.get("sub"), "email": claims.get("email"),
                "groups": groups if isinstance(groups, list) else [],
            }
        cookie = f"app1_session={session_id}; Path=/; Secure; HttpOnly; SameSite=Lax"
        return html_reply(303, "", (cookie,), "/")

    def oidc_page(self, path: str, query: str, cookies: dict[str, str],
                  headers: list[list[str]]) -> Reply:
        """Serve the application's own login routes and its home page."""
        if path == "/app/login":
            return self.oidc_login()
        if path == "/app/callback":
            return self.oidc_callback(query, cookies)
        return self.oidc_payload(path, cookies.get("app1_session", ""), headers)

    def get(self, path: str, query: str, cookie_header: str,
            headers: list[list[str]]) -> Reply:
        """Route one GET request for the configured role."""
        if path == "/__test/state":
            return self.state_reply()
        self.record(path, headers)
        if self.config.role == "proxy":
            return self.proxy_reply(path, query, headers)
        jar = http.cookies.SimpleCookie()
        if cookie_header:
            jar.load(cookie_header)
        cookies = {name: morsel.value for name, morsel in jar.items()}
        return self.oidc_page(path, query, cookies, headers)


class FixtureServer(http.server.ThreadingHTTPServer):
    """HTTP server carrying the fixture application state."""

    daemon_threads = True
    application: Application


class Handler(http.server.BaseHTTPRequestHandler):
    """Serve requests from the thread-safe fixture application."""

    server: FixtureServer

    def log_message(self, format_string: str, *args: object) -> None:
        """Suppress the default access log line."""
        return

    def do_GET(self) -> None:
        """Answer one GET request from the application state machine."""
        parsed = urllib.parse.urlparse(self.path)
        headers = [[name, value] for name, value in self.headers.items()]
        reply = self.server.application.get(
            parsed.path, parsed.query, self.headers.get("Cookie", ""), headers)
        self.send_response(reply.status)
        self.send_header("Content-Type", reply.content_type)
        self.send_header("Content-Length", str(len(reply.body)))
        for cookie in reply.cookies:
            self.send_header("Set-Cookie", cookie)
        if reply.location:
            self.send_header("Location", reply.location)
        self.end_headers()
        self.wfile.write(reply.body)


def config_from_environment() -> Config:
    """Build the fixture configuration from the process environment."""
    return Config(
        role=os.environ.get("APP_ROLE", "proxy"),
        issuer=os.environ.get("APP_ISSUER", ""),
        client_id=os.environ.get("APP_CLIENT_ID", ""),
        client_secret=os.environ.get("APP_CLIENT_SECRET", ""),
        redirect_uri=os.environ.get("APP_REDIRECT_URI", ""),
        ca_file=os.environ.get("CA_FILE", ""),
    )


def main() -> None:
    """Serve the fixture application on port 8000."""
    server = FixtureServer(("0.0.0.0", 8000), Handler)
    server.application = Application(config_from_environment())
    server.serve_forever()


if __name__ == "__main__":
    main()
