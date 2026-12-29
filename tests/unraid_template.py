#!/usr/bin/env python3
"""Read and validate the Unraid template stored under deploy/unraid.

The repository keeps the template as the source for its own public template
repository. This module holds the checks shared by the static self-test and
the Docker runtime test; the settings it names are checked against the Aegis
source and the deployment guide, so a typo or a removed setting fails here.
"""
from pathlib import Path
from typing import NamedTuple
import re
import shlex
import xml.etree.ElementTree as ET

TEMPLATE_PATH = Path("deploy/unraid/aegis-waf.xml")
PROFILE_PATH = Path("deploy/unraid/ca_profile.xml")
WEBUI = "https://[IP]:[PORT:9090]/"
CONTAINER_PORTS = {"8080", "8443", "9090"}
CONFIG_ATTRIBUTES = ("Name", "Target", "Default", "Mode", "Description", "Type", "Display", "Required", "Mask")
CONFIG_TYPES = {"Path", "Port", "Variable", "Label", "Device"}
ALLOWED_CATEGORIES = {
    "AI:", "Backup:", "Cloud:", "Crypto:", "Downloaders:", "Drivers:", "GameServers:",
    "HomeAutomation:", "MediaApp:", "MediaApp:Books", "MediaApp:Music", "MediaApp:Photos",
    "MediaApp:Video", "MediaApp:Other", "MediaServer:", "MediaServer:Books", "MediaServer:Music",
    "MediaServer:Photos", "MediaServer:Video", "MediaServer:Other", "Network:", "Network:DNS",
    "Network:FTP", "Network:Management", "Network:Messenger", "Network:Proxy", "Network:Voip",
    "Network:VPN", "Network:Privacy", "Network:Web", "Network:Other", "Plugins:", "Productivity:",
    "Security:", "Tools:", "Tools:System", "Tools:Utilities", "Other:",
}
UNRAID_RESERVED_PORTS = {
    22: "SSH service",
    80: "web interface",
    139: "SMB service",
    443: "web interface",
    445: "SMB service",
}
ALLOWED_EXTRA_PARAMS = {
    "--user", "--read-only", "--tmpfs", "--cap-drop", "--security-opt", "--restart",
    "--stop-timeout", "--log-driver", "--log-opt",
}
REQUIRED_TAGS = (
    "Name", "Repository", "Registry", "Support", "Project", "ReadMe", "Overview", "Category",
    "License", "Requires", "Icon", "Screenshot", "WebUI", "TemplateURL", "ExtraParams",
)
ENV_SOURCES = (
    "internal/app/config.go",
    "internal/app/config_database.go",
    "internal/app/startup_secrets.go",
    "cmd/aegis-waf/main.go",
)
LISTENER_DEFAULTS = {
    "HTTP_ADDR": "8080",
    "HTTPS_ADDR": "8443",
    "MANAGEMENT_ADDR": "9090",
}


class TemplateError(Exception):
    """The template file cannot be read or parsed as XML."""


class ConfigEntry(NamedTuple):
    """One Config element of an Unraid template with all nine attributes."""

    name: str
    target: str
    default: str
    mode: str
    description: str
    kind: str
    display: str
    required: str
    mask: str


class TemplateSpec(NamedTuple):
    """The template fields the runtime test needs to run the container."""

    name: str
    repository: str
    webui: str
    extra_params: list[str]
    configs: list[ConfigEntry]


def parse_xml(path: Path) -> ET.Element:
    """Parse one XML file, turning parse and read failures into TemplateError."""
    try:
        text = path.read_text(encoding="utf-8")
    except OSError as error:
        raise TemplateError(f"cannot read {path}: {error}") from error
    try:
        return ET.fromstring(text)
    except ET.ParseError as error:
        raise TemplateError(f"{path} is not valid XML: {error}") from error


def text_of(root: ET.Element, tag: str) -> str:
    """Return the stripped text of the first child with this tag, or empty."""
    element = root.find(tag)
    return (element.text or "").strip() if element is not None else ""


def configs_of(root: ET.Element) -> list[ConfigEntry]:
    """Return every Config element as a ConfigEntry; missing attributes stay empty."""
    entries = []
    for element in root.findall("Config"):
        values = [element.attrib.get(attribute, "") for attribute in CONFIG_ATTRIBUTES]
        entries.append(ConfigEntry(*values))
    return entries


def load_spec(path: Path) -> TemplateSpec:
    """Read the container name, repository, WebUI and Config entries."""
    root = parse_xml(path)
    if root.tag != "Container":
        raise TemplateError(f"{path}: root element must be Container")
    params = shlex.split(text_of(root, "ExtraParams"))
    return TemplateSpec(text_of(root, "Name"), text_of(root, "Repository"), text_of(root, "WebUI"), params, configs_of(root))


def aegis_environment_names(repo_root: Path) -> set[str]:
    """Return environment variable names referenced by Aegis startup source."""
    names: set[str] = set()
    for relative in ENV_SOURCES:
        source = (repo_root / relative).read_text(encoding="utf-8")
        names.update(re.findall(r'"([A-Z][A-Z0-9_]{2,})"', source))
    return names


def aegis_listener_ports(repo_root: Path) -> dict[str, str]:
    """Return the listener environment names and their documented default ports."""
    source = (repo_root / "internal/app/config.go").read_text(encoding="utf-8")
    found = {}
    for name in LISTENER_DEFAULTS:
        match = re.search(rf'env\("{name}", ":(\d+)"\)', source)
        if match is None:
            raise TemplateError(f"internal/app/config.go no longer defines a default for {name}")
        found[name] = match.group(1)
    return found


def check_common_fields(root: ET.Element) -> list[str]:
    """Check the metadata tags every Unraid Docker template needs."""
    problems = []
    for tag in REQUIRED_TAGS:
        if not text_of(root, tag):
            problems.append(f"missing or empty <{tag}>")
    name = text_of(root, "Name")
    if name and not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]*", name):
        problems.append(f"<Name> contains characters Community Apps does not allow: {name!r}")
    repository = text_of(root, "Repository")
    if repository:
        image, separator, tag = repository.rpartition(":")
        if not separator or "/" in tag:
            problems.append("<Repository> must include an image tag")
        elif tag == "latest":
            problems.append("<Repository> must not follow latest; use stable or a version tag")
        elif not (tag == "stable" or re.fullmatch(r"v\d+\.\d+\.\d+(?:-rc\d+)?", tag)):
            problems.append(f"<Repository> tag must be stable or a version tag, not {tag!r}")
        if image != "ghcr.io/nextgridit-team/aegis-waf":
            problems.append("<Repository> must point at the published Aegis image")
    if text_of(root, "Privileged").lower() != "false":
        problems.append("<Privileged> must be false")
    if text_of(root, "WebUI") != WEBUI:
        problems.append(f"<WebUI> must be {WEBUI!r}, not {text_of(root, 'WebUI')!r}")
    if text_of(root, "Beta").lower() not in ("", "true"):
        problems.append("<Beta> must be true or absent")
    for tag in ("Icon", "Screenshot"):
        for element in root.findall(tag):
            url = (element.text or "").strip()
            if not url.startswith("https://raw.githubusercontent.com/"):
                problems.append(f"<{tag}> must be on an approved GitHub raw host: {url!r}")
    template_url = text_of(root, "TemplateURL")
    if template_url and (not template_url.startswith("https://raw.githubusercontent.com/") or not template_url.endswith(".xml")):
        problems.append(f"<TemplateURL> must be a raw GitHub XML address: {template_url!r}")
    for tag in ("Support", "Project", "ReadMe"):
        url = text_of(root, tag)
        if url and not url.startswith("https://"):
            problems.append(f"<{tag}> must be an https address")
    if not root.findall("Screenshot"):
        problems.append("add at least one <Screenshot>")
    categories = text_of(root, "Category").split()
    if not categories:
        problems.append("<Category> is empty")
    for category in categories:
        if category not in ALLOWED_CATEGORIES:
            problems.append(f"unknown Community Apps category: {category!r}")
    requires = text_of(root, "Requires").lower()
    if "postgresql" not in requires or "18" not in requires:
        problems.append("<Requires> must name PostgreSQL 18")
    return problems


def check_config_entries(entries: list[ConfigEntry]) -> list[str]:
    """Check each Config has all nine attributes and a known type."""
    problems = []
    for index, entry in enumerate(entries, 1):
        if not entry.name or not entry.target or entry.kind not in CONFIG_TYPES:
            problems.append(f"Config {index} ({entry.name}) has unknown Type {entry.kind!r}")
        if entry.kind == "Path" and not entry.target.startswith("/"):
            problems.append(f"Path Config {entry.name} needs an absolute container Target")
        if entry.required not in ("true", "false"):
            problems.append(f"Config {entry.name} Required must be true or false")
        if entry.mask not in ("true", "false"):
            problems.append(f"Config {entry.name} Mask must be true or false")
    return problems


def check_paths(entries: list[ConfigEntry]) -> list[str]:
    """Require the /config appdata path with a backup warning."""
    paths = [entry for entry in entries if entry.kind == "Path"]
    if len(paths) != 1:
        return ["the template must map exactly one Path, /config"]
    path = paths[0]
    problems = []
    if path.target != "/config":
        problems.append(f"Path Target must be /config, not {path.target!r}")
    if path.mode != "rw":
        problems.append(f"/config Mode must be rw, not {path.mode!r}")
    if not path.default.startswith("/mnt/user/appdata/"):
        problems.append("/config Default must start with /mnt/user/appdata/")
    if path.required != "true" or path.display != "always":
        problems.append("/config must be required and always visible")
    if ("back up" not in path.description.lower() and "back it up" not in path.description.lower()) or "database" not in path.description.lower():
        problems.append("/config description must warn to back it up together with the database")
    return problems


def check_ports(entries: list[ConfigEntry], root: ET.Element, repo_root: Path) -> list[str]:
    """Match Port Targets to Aegis listeners; keep defaults off Unraid's ports."""
    defaults = aegis_listener_ports(repo_root)
    expected = set(defaults.values())
    ports = [entry for entry in entries if entry.kind == "Port"]
    problems = []
    if {entry.target for entry in ports} != expected:
        problems.append(f"Port Targets must be {sorted(expected)}, got {sorted(entry.target for entry in ports)}")
    host_ports = []
    for entry in ports:
        if entry.mode != "tcp":
            problems.append(f"Port {entry.name} Mode must be tcp")
        if not entry.default.isdigit() or not 1 <= int(entry.default) <= 65535:
            problems.append(f"Port {entry.name} Default is not a valid port: {entry.default!r}")
            continue
        host_ports.append(int(entry.default))
        service = UNRAID_RESERVED_PORTS.get(int(entry.default))
        if service:
            problems.append(f"Port {entry.name} default {entry.default} collides with Unraid's {service}")
    if len(host_ports) != len(set(host_ports)):
        problems.append("Port defaults must be distinct")
    webui_target = text_of(root, "WebUI").split("[PORT:", 1)[-1].split("]", 1)[0]
    if webui_target not in {entry.target for entry in ports}:
        problems.append(f"WebUI port {webui_target!r} has no matching Port Target")
    return problems


def check_variables(entries: list[ConfigEntry], repo_root: Path) -> list[str]:
    """Check every Variable exists in Aegis and the database/login settings are present."""
    known = aegis_environment_names(repo_root)
    variables = {entry.target: entry for entry in entries if entry.kind == "Variable"}
    problems = []
    for target in sorted(variables):
        if target not in known:
            problems.append(f"Variable {target!r} does not exist in Aegis")
    for required in ("DATABASE_HOST", "DATABASE_PASSWORD", "DATABASE_NAME", "DATABASE_USER", "DATABASE_PORT", "MANAGEMENT_TLS"):
        if required not in variables:
            problems.append(f"missing Variable {required}")
    password = variables.get("DATABASE_PASSWORD")
    if password and (password.mask != "true" or password.default != "" or password.required != "true"):
        problems.append("DATABASE_PASSWORD must be a required, hidden field with no default")
    tls = variables.get("MANAGEMENT_TLS")
    if tls and tls.default != "auto":
        problems.append("MANAGEMENT_TLS must default to auto so the dashboard works over HTTPS from first start")
    if variables.get("DATABASE_HOST") and variables["DATABASE_HOST"].default != "aegis-db":
        problems.append("DATABASE_HOST should default to the aegis-db database container")
    if variables.get("DATABASE_NAME") and variables["DATABASE_NAME"].default != "aegis_waf":
        problems.append("DATABASE_NAME should default to aegis_waf")
    if variables.get("DATABASE_USER") and variables["DATABASE_USER"].default != "aegis_waf":
        problems.append("DATABASE_USER should default to aegis_waf")
    if variables.get("DATABASE_PORT") and variables["DATABASE_PORT"].default != "5432":
        problems.append("DATABASE_PORT should default to 5432")
    return problems


VALUE_OPTIONS = {
    "--user", "--tmpfs", "--cap-drop", "--security-opt", "--restart", "--stop-timeout",
    "--log-driver", "--log-opt",
}


def extra_param_options(params: list[str]) -> list[tuple[str, str]]:
    """Split ExtraParams words into (option, value) pairs, including separate values."""
    options = []
    index = 0
    while index < len(params):
        token = params[index]
        index += 1
        option, separator, value = token.partition("=")
        if option not in ALLOWED_EXTRA_PARAMS:
            options.append((option, value))
            continue
        if separator:
            options.append((option, value))
        elif option in VALUE_OPTIONS and index < len(params):
            options.append((option, params[index]))
            index += 1
        else:
            options.append((option, ""))
    return options


def check_extra_params(params: list[str]) -> list[str]:
    """Require the compose.yaml isolation flags and refuse privileged additions."""
    problems = []
    options = extra_param_options(params)
    for option, value in options:
        if option in ("--privileged", "--cap-add", "--device", "--pid", "--ipc", "--network"):
            problems.append(f"disallowed container option: {option}={value}".rstrip("="))
        elif option not in ALLOWED_EXTRA_PARAMS:
            problems.append(f"unknown container option: {option or params}")
    values = dict(options)
    if values.get("--user") != "99:100":
        problems.append("ExtraParams must run the container as --user=99:100")
    if "--read-only" not in values:
        problems.append("ExtraParams must set --read-only")
    if values.get("--cap-drop") != "ALL":
        problems.append("ExtraParams must set --cap-drop=ALL")
    if values.get("--security-opt") != "no-new-privileges:true":
        problems.append("ExtraParams must set --security-opt=no-new-privileges:true")
    if not (values.get("--tmpfs", "").startswith("/tmp:") and "rw" in values.get("--tmpfs", "")):
        problems.append("ExtraParams must mount a writable /tmp tmpfs")
    if any("docker.sock" in value for _, value in options):
        problems.append("ExtraParams must not mount the Docker socket")
    return problems


def validate_template(path: Path, repo_root: Path) -> list[str]:
    """Return every problem found in one Unraid template file."""
    try:
        root = parse_xml(path)
    except TemplateError as error:
        return [str(error)]
    if root.tag != "Container" or root.attrib.get("version") != "2":
        return ["template root must be <Container version='2'>"]
    problems = []
    for index, element in enumerate(root.findall("Config"), 1):
        missing = [attribute for attribute in CONFIG_ATTRIBUTES if attribute not in element.attrib]
        if missing:
            label = element.attrib.get("Name") or f"#{index}"
            problems.append(f"Config {label} is missing attributes: {', '.join(missing)}")
    entries = configs_of(root)
    problems.extend(check_common_fields(root))
    problems.extend(check_config_entries(entries))
    problems.extend(check_paths(entries))
    problems.extend(check_ports(entries, root, repo_root))
    problems.extend(check_variables(entries, repo_root))
    try:
        params = shlex.split(text_of(root, "ExtraParams"))
    except ValueError as error:
        problems.append(f"ExtraParams is not valid shell word syntax: {error}")
        params = []
    problems.extend(check_extra_params(params))
    return problems


def validate_profile(path: Path) -> list[str]:
    """Check ca_profile.xml has a profile and an approved-host icon."""
    try:
        root = parse_xml(path)
    except TemplateError as error:
        return [str(error)]
    if root.tag != "CommunityApplications":
        return ["ca_profile.xml root must be <CommunityApplications>"]
    problems = []
    if not text_of(root, "Profile"):
        problems.append("ca_profile.xml needs a non-empty <Profile>")
    icon = text_of(root, "Icon")
    if icon and not icon.startswith("https://raw.githubusercontent.com/"):
        problems.append(f"ca_profile.xml <Icon> must be on GitHub raw: {icon!r}")
    return problems
