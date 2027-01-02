#!/usr/bin/env python3
"""Read and validate the Portainer template and its stack compose file.

The repository publishes one Portainer template in portainer-template.json.
That template points at deploy/portainer/compose.yaml, which starts Aegis and
PostgreSQL 18 together. This module holds the checks shared by the static
self-test and the runtime test: the template fields follow the community
list's format, the stack file parses, and its image, container ports and
isolation settings match compose.yaml.
"""
from pathlib import Path
import json
import re
from typing import NamedTuple

TEMPLATE_PATH = Path("portainer-template.json")
STACK_PATH = Path("deploy/portainer/compose.yaml")
BASE_COMPOSE_PATH = Path("compose.yaml")
DOCS_PATH = Path("docs/portainer.md")
DOCKERFILE_PATH = Path("Dockerfile")
REPOSITORY_URL = "https://github.com/nextgridit-team/Aegis-WAF"
LOGO_PREFIX = "https://raw.githubusercontent.com/"
ALLOWED_TEMPLATE_FIELDS = {
    "type", "title", "name", "description", "categories", "platform", "logo",
    "restart_policy", "repository", "env", "note",
}
REQUIRED_TEMPLATE_FIELDS = ("type", "title", "description", "repository")
RECOMMENDED_TEMPLATE_FIELDS = ("logo", "categories", "note", "platform", "restart_policy")
ALLOWED_CATEGORIES = {
    "AI", "Analytics", "Automation", "Backup", "Books", "Chat", "CMS", "Cloud",
    "Dashboard", "Database", "Development", "DNS", "Documents", "Downloaders",
    "Email", "File Sharing", "Finance", "Games", "Home Automation", "Media",
    "Messaging", "Monitoring", "Music", "Networking", "Photos", "Productivity",
    "Project Management", "Proxy", "Remote Desktop", "Security", "Social",
    "Storage", "Tools", "Video", "VPN", "Web", "Wiki",
}
ALLOWED_ENV_FIELDS = {"name", "label", "description", "default", "preset", "select"}
EXPECTED_ENV_NAMES = {
    "DATABASE_PASSWORD", "AEGIS_HTTP_PORT", "AEGIS_HTTPS_PORT", "AEGIS_MANAGEMENT_PORT",
}
PORT_DEFAULTS = {
    "HTTP": ("AEGIS_HTTP_PORT", "80", "8080"),
    "HTTPS": ("AEGIS_HTTPS_PORT", "443", "8443"),
    "MANAGEMENT": ("AEGIS_MANAGEMENT_PORT", "9090", "9090"),
}
SHARED_APP_ENV = ("ENCRYPTION_KEY_ID", "HTTP_ADDR", "HTTPS_ADDR", "MANAGEMENT_ADDR", "TMPDIR")
ALLOWED_APP_ENV = set(SHARED_APP_ENV) | {
    "DATABASE_HOST", "DATABASE_PORT", "DATABASE_NAME", "DATABASE_USER",
    "DATABASE_PASSWORD", "MANAGEMENT_TLS",
}
ALLOWED_DB_ENV = {"POSTGRES_DB", "POSTGRES_USER", "POSTGRES_PASSWORD"}
MAX_YAML_DEPTH = 16
NAME_PATTERN = re.compile(r"^[a-z0-9][a-z0-9_-]*$")
VARIABLE_DEFAULT = re.compile(r"^\$\{[A-Za-z_][A-Za-z0-9_]*:-(.*)\}$")
REQUIRED_VARIABLE = re.compile(r"^\$\{([A-Za-z_][A-Za-z0-9_]*):\?(.+)\}$")
PORT_HOST_VARIABLE = re.compile(r"^\$\{([A-Z][A-Z0-9_]*):-(\d+)\}$")


class TemplateError(Exception):
    """A template or compose file cannot be read or parsed."""


class YamlLine(NamedTuple):
    """One significant line of the compose file with its indentation."""

    number: int
    indent: int
    text: str


def yaml_lines(path: Path) -> list[YamlLine]:
    """Read a compose file, drop blank and comment lines, and refuse tabs."""
    try:
        text = path.read_text(encoding="utf-8")
    except OSError as error:
        raise TemplateError(f"cannot read {path}: {error}") from error
    lines: list[YamlLine] = []
    for number, raw in enumerate(text.splitlines(), 1):
        if "\t" in raw:
            raise TemplateError(f"{path}:{number}: tab characters are not allowed")
        stripped = raw.strip()
        if not stripped or stripped.startswith("#"):
            continue
        lines.append(YamlLine(number, len(raw) - len(raw.lstrip(" ")), stripped))
    if not lines:
        raise TemplateError(f"{path} is empty")
    if lines[0].indent != 0:
        raise TemplateError(f"{path}:{lines[0].number}: top-level content must start at column 1")
    return lines


def split_mapping(text: str, path: Path, number: int) -> tuple[str, str]:
    """Split one mapping line into its key and the text after the colon."""
    index = text.find(":")
    if index <= 0:
        raise TemplateError(f"{path}:{number}: expected 'key: value'")
    key = text[:index].strip()
    rest = text[index + 1:]
    if rest and not rest.startswith(" "):
        raise TemplateError(f"{path}:{number}: expected a space after ':'")
    if not re.fullmatch(r"[A-Za-z0-9_.-]+", key):
        raise TemplateError(f"{path}:{number}: unsupported mapping key {key!r}")
    return key, rest.strip()


def split_flow_list(text: str, path: Path, number: int) -> list[str]:
    """Split the inner text of an inline YAML list on commas outside quotes."""
    items: list[str] = []
    current: list[str] = []
    quote = ""
    for char in text:
        if quote:
            current.append(char)
            if char == quote:
                quote = ""
            continue
        if char in ("'", '"'):
            quote = char
            current.append(char)
        elif char == ",":
            item = "".join(current).strip()
            if not item:
                raise TemplateError(f"{path}:{number}: empty list item")
            items.append(item)
            current = []
        else:
            current.append(char)
    if quote:
        raise TemplateError(f"{path}:{number}: unterminated quoted string")
    tail = "".join(current).strip()
    if tail:
        items.append(tail)
    return items


def parse_scalar(value: str, path: Path, number: int) -> object:
    """Parse one scalar, quoted string or inline list value."""
    if value.startswith('"'):
        if len(value) < 2 or not value.endswith('"'):
            raise TemplateError(f"{path}:{number}: unterminated double-quoted string")
        try:
            decoded = json.loads(value)
        except json.JSONDecodeError as error:
            raise TemplateError(f"{path}:{number}: invalid double-quoted string: {error}") from error
        if not isinstance(decoded, str):
            raise TemplateError(f"{path}:{number}: expected a string value")
        return decoded
    if value.startswith("'"):
        if len(value) < 2 or not value.endswith("'"):
            raise TemplateError(f"{path}:{number}: unterminated single-quoted string")
        return value[1:-1].replace("''", "'")
    if value.startswith("["):
        if not value.endswith("]"):
            raise TemplateError(f"{path}:{number}: unterminated inline list")
        inner = value[1:-1].strip()
        if not inner:
            return []
        return [parse_scalar(item, path, number) for item in split_flow_list(inner, path, number)]
    if value.startswith("{") or value.startswith("?"):
        raise TemplateError(f"{path}:{number}: unsupported YAML value {value!r}")
    if value in ("null", "~"):
        return None
    return value


def parse_mapping(
    lines: list[YamlLine], index: int, indent: int, path: Path, depth: int,
) -> tuple[dict[str, object], int]:
    """Parse one indented YAML mapping block."""
    result: dict[str, object] = {}
    while index < len(lines):
        line = lines[index]
        if line.indent < indent:
            break
        if line.indent > indent:
            raise TemplateError(f"{path}:{line.number}: unexpected indentation")
        if line.text.startswith("- "):
            raise TemplateError(f"{path}:{line.number}: unexpected list item")
        key, value_text = split_mapping(line.text, path, line.number)
        if key in result:
            raise TemplateError(f"{path}:{line.number}: duplicate key {key!r}")
        if value_text == "":
            index += 1
            if index < len(lines) and lines[index].indent > indent:
                child_indent = lines[index].indent
                result[key], index = parse_block(lines, index, child_indent, path, depth + 1)
            else:
                result[key] = None
        else:
            result[key] = parse_scalar(value_text, path, line.number)
            index += 1
    return result, index


def parse_sequence(
    lines: list[YamlLine], index: int, indent: int, path: Path, depth: int,
) -> tuple[list[object], int]:
    """Parse one indented YAML sequence block of scalar items."""
    result: list[object] = []
    while index < len(lines):
        line = lines[index]
        if line.indent < indent:
            break
        if line.indent > indent:
            raise TemplateError(f"{path}:{line.number}: unexpected indentation")
        if not line.text.startswith("- "):
            break
        item_text = line.text[2:].strip()
        if not item_text:
            index += 1
            if index >= len(lines) or lines[index].indent <= indent:
                result.append(None)
                continue
            child_indent = lines[index].indent
            child, index = parse_block(lines, index, child_indent, path, depth + 1)
            result.append(child)
            continue
        result.append(parse_scalar(item_text, path, line.number))
        index += 1
    return result, index


def parse_block(
    lines: list[YamlLine], index: int, indent: int, path: Path, depth: int = 0,
) -> tuple[object, int]:
    """Parse one YAML block at the given indentation, bounded in depth."""
    if depth > MAX_YAML_DEPTH:
        raise TemplateError(f"{path}: YAML nesting is deeper than {MAX_YAML_DEPTH}")
    if index >= len(lines) or lines[index].indent != indent:
        raise TemplateError(f"{path}: expected content at indentation {indent}")
    if lines[index].text.startswith("- "):
        return parse_sequence(lines, index, indent, path, depth)
    return parse_mapping(lines, index, indent, path, depth)


def load_compose(path: Path) -> dict[str, object]:
    """Parse the Compose YAML subset this repository's stack files use."""
    lines = yaml_lines(path)
    value, index = parse_block(lines, 0, lines[0].indent, path)
    if index != len(lines):
        raise TemplateError(f"{path}:{lines[index].number}: unexpected content")
    if not isinstance(value, dict):
        raise TemplateError(f"{path}: top level must be a mapping")
    return value


def load_template(path: Path) -> dict[str, object]:
    """Read one template JSON file, turning read and parse errors into TemplateError."""
    try:
        text = path.read_text(encoding="utf-8")
    except OSError as error:
        raise TemplateError(f"cannot read {path}: {error}") from error
    try:
        payload = json.loads(text)
    except json.JSONDecodeError as error:
        raise TemplateError(f"{path} is not valid JSON: {error}") from error
    if not isinstance(payload, dict):
        raise TemplateError(f"{path}: top level must be a JSON object")
    return payload


def document_entry(payload: dict[str, object]) -> tuple[dict[str, object] | None, list[str]]:
    """Check the Portainer template list wrapper and return its single template."""
    problems: list[str] = []
    extra = sorted(set(payload) - {"version", "templates"})
    if extra:
        problems.append(f"unknown top-level field(s): {', '.join(extra)}")
    if payload.get("version") != "3":
        problems.append('top-level "version" must be the string "3"')
    templates = payload.get("templates")
    if not isinstance(templates, list):
        problems.append('top-level "templates" must be a list')
        return None, problems
    if len(templates) != 1:
        problems.append(f"the file must hold exactly one template, got {len(templates)}")
    if not templates or not isinstance(templates[0], dict):
        problems.append("the template entry must be a JSON object")
        return None, problems
    return templates[0], problems


def check_env(entry: dict[str, object]) -> list[str]:
    """Check the template form offers only the database password and port fields."""
    env = entry.get("env")
    if not isinstance(env, list) or not env:
        return ['"env" must be a non-empty list']
    problems: list[str] = []
    entries: dict[str, dict[str, object]] = {}
    for index, item in enumerate(env, 1):
        if not isinstance(item, dict):
            problems.append(f"env entry {index} must be an object")
            continue
        unknown = sorted(set(item) - ALLOWED_ENV_FIELDS)
        if unknown:
            problems.append(f"env entry {index} has unknown field(s): {', '.join(unknown)}")
        name = item.get("name")
        if not isinstance(name, str) or not name:
            problems.append(f"env entry {index} needs a name")
            continue
        if name in entries:
            problems.append(f"duplicate environment variable {name!r}")
        entries[name] = item
        for field in ("label", "description"):
            value = item.get(field)
            if not isinstance(value, str) or not value.strip():
                problems.append(f"env {name} needs a non-empty {field}")
        if "preset" in item and not isinstance(item["preset"], bool):
            problems.append(f"env {name} preset must be a boolean")
        if "select" in item and not isinstance(item["select"], list):
            problems.append(f"env {name} select must be a list")
    missing = sorted(EXPECTED_ENV_NAMES - set(entries))
    for name in missing:
        problems.append(f"missing environment variable {name}")
    unexpected = sorted(set(entries) - EXPECTED_ENV_NAMES)
    for name in unexpected:
        problems.append(f"unexpected environment variable {name}; the form offers only the database password and ports")
    problems.extend(check_password_env(entries.get("DATABASE_PASSWORD")))
    problems.extend(check_port_env(entries))
    return problems


def check_password_env(entry: dict[str, object] | None) -> list[str]:
    """Require a labelled, hidden-free, defaultless required database password."""
    if entry is None:
        return []
    problems: list[str] = []
    if "default" in entry or entry.get("default") not in (None, ""):
        problems.append("DATABASE_PASSWORD must have no default value")
    label = entry.get("label")
    if not isinstance(label, str) or "(required)" not in label.lower():
        problems.append("DATABASE_PASSWORD label must mark it as (required)")
    description = entry.get("description")
    if not isinstance(description, str) or "password" not in description.lower() or "generate" not in description.lower():
        problems.append("DATABASE_PASSWORD description must explain the password and how to generate one")
    return problems


def check_port_env(entries: dict[str, dict[str, object]]) -> list[str]:
    """Check the optional port fields, their defaults and that they differ."""
    problems: list[str] = []
    seen_defaults: set[str] = set()
    for label, (name, expected, _) in PORT_DEFAULTS.items():
        entry = entries.get(name)
        if entry is None:
            continue
        default = entry.get("default")
        if not isinstance(default, str) or not default.isdigit() or not 1 <= int(default) <= 65535:
            problems.append(f"{name} default must be a port number, got {default!r}")
            continue
        if default != expected:
            problems.append(f"{name} default must be {expected} to match compose.yaml, got {default!r}")
        if default in seen_defaults:
            problems.append(f"{label} port default {default} is not distinct")
        seen_defaults.add(default)
    return problems


def check_note(entry: dict[str, object], repo_root: Path) -> list[str]:
    """Require the note to explain the required password and the setup code in Portainer."""
    note = entry.get("note")
    if not isinstance(note, str) or not note.strip():
        return ["missing or empty note"]
    problems: list[str] = []
    lowered = note.lower()
    if "database password" not in lowered:
        problems.append("note must say a database password is required")
    if "bootstrap_secret" not in note or "/config" not in note:
        problems.append("note must point at /config/bootstrap_secret for the setup code")
    if "Containers" not in note or "Console" not in note:
        problems.append("note must explain how to find the setup code in Portainer (Containers and Console)")
    docs_url = f"{REPOSITORY_URL}/blob/main/docs/portainer.md"
    if "docs/portainer.md" not in note or docs_url not in note:
        problems.append(f"note must link {docs_url}")
    if not (repo_root / DOCS_PATH).is_file():
        problems.append(f"{DOCS_PATH} is missing")
    if re.search(r"<script|javascript:", note, re.I):
        problems.append("note must not contain scripts")
    return problems


def check_repository(entry: dict[str, object], repo_root: Path) -> list[str]:
    """Check the template points at this repository and an existing stack file."""
    repository = entry.get("repository")
    if not isinstance(repository, dict):
        return ['"repository" must be an object with url and stackfile']
    problems: list[str] = []
    if set(repository) != {"url", "stackfile"}:
        problems.append('"repository" must contain only url and stackfile')
    if repository.get("url") != REPOSITORY_URL:
        problems.append(f"repository url must be {REPOSITORY_URL!r}, got {repository.get('url')!r}")
    stackfile = repository.get("stackfile")
    if stackfile != STACK_PATH.as_posix():
        problems.append(f"repository stackfile must be {STACK_PATH.as_posix()!r}, got {stackfile!r}")
    elif not (repo_root / STACK_PATH).is_file():
        problems.append(f"{STACK_PATH} is missing")
    return problems


def check_entry(entry: dict[str, object], repo_root: Path) -> list[str]:
    """Check the single template entry's fields against the Portainer format."""
    problems: list[str] = []
    unknown = sorted(set(entry) - ALLOWED_TEMPLATE_FIELDS)
    if unknown:
        problems.append(f"unknown template field(s): {', '.join(unknown)}")
    for field in REQUIRED_TEMPLATE_FIELDS:
        if field not in entry or entry[field] in (None, ""):
            problems.append(f"missing required field {field!r}")
    for field in RECOMMENDED_TEMPLATE_FIELDS:
        if not entry.get(field):
            problems.append(f"missing recommended field {field!r}")
    value = entry.get("type")
    if not isinstance(value, int) or isinstance(value, bool) or value != 3:
        problems.append('"type" must be the integer 3 (docker compose stack)')
    title = entry.get("title")
    if not isinstance(title, str) or not title.strip():
        problems.append('"title" must be a non-empty string')
    name = entry.get("name")
    if not isinstance(name, str) or not NAME_PATTERN.match(name):
        problems.append('"name" must use lowercase letters, digits, "-" and "_"')
    description = entry.get("description")
    if not isinstance(description, str) or not description.strip():
        problems.append('"description" must be a non-empty string')
    elif not description.rstrip().endswith(f"Source: {REPOSITORY_URL}"):
        problems.append(f"description must end with Source: {REPOSITORY_URL}")
    categories = entry.get("categories")
    if not isinstance(categories, list) or not 1 <= len(categories) <= 3:
        problems.append('"categories" must list one to three categories')
    else:
        if len(set(categories)) != len(categories):
            problems.append("categories must be distinct")
        for category in categories:
            if not isinstance(category, str) or category not in ALLOWED_CATEGORIES:
                problems.append(f"unknown category {category!r}")
    if entry.get("platform") != "linux":
        problems.append('"platform" must be linux')
    logo = entry.get("logo")
    if not isinstance(logo, str) or not logo.startswith(LOGO_PREFIX) or not logo.endswith((".png", ".svg")):
        problems.append("logo must be a stable https PNG or SVG on raw.githubusercontent.com")
    if entry.get("restart_policy") != "unless-stopped":
        problems.append('"restart_policy" must be unless-stopped')
    problems.extend(check_repository(entry, repo_root))
    problems.extend(check_env(entry))
    problems.extend(check_note(entry, repo_root))
    return problems


def resolve_default(value: object) -> object:
    """Return the default inside ${VAR:-default}, or the value unchanged."""
    if isinstance(value, str):
        match = VARIABLE_DEFAULT.match(value)
        if match:
            return match.group(1)
    return value


def required_message(value: object) -> tuple[str, str] | None:
    """Return (variable, message) for a ${VAR:?message} interpolation."""
    if not isinstance(value, str):
        return None
    match = REQUIRED_VARIABLE.match(value)
    if not match:
        return None
    return match.group(1), match.group(2).strip()


def environment_map(service: dict[str, object], where: str) -> dict[str, str]:
    """Return one service's environment mapping, refusing non-string values."""
    environment = service.get("environment")
    if not isinstance(environment, dict):
        raise TemplateError(f"{where}: environment must be a mapping")
    result: dict[str, str] = {}
    for key, value in environment.items():
        if not isinstance(value, str):
            raise TemplateError(f"{where}: environment {key} must be a string")
        result[str(key)] = value
    return result


def split_port(value: object, where: str) -> tuple[str, str]:
    """Split a Compose port string into host and container parts."""
    if not isinstance(value, str) or ":" not in value:
        raise TemplateError(f"{where}: port {value!r} must be a host:container string")
    depth = 0
    split = -1
    for index, char in enumerate(value):
        if char == "{":
            depth += 1
        elif char == "}":
            depth = max(0, depth - 1)
        elif char == ":" and depth == 0:
            split = index
    if split <= 0:
        raise TemplateError(f"{where}: port {value!r} has no host part")
    return value[:split], value[split + 1:]


def parse_container_port(value: str, where: str) -> tuple[str, str]:
    """Return (port number, protocol) for a container port."""
    port_text, _, protocol = value.partition("/")
    protocol = protocol or "tcp"
    if not port_text.isdigit() or not 1 <= int(port_text) <= 65535:
        raise TemplateError(f"{where}: invalid container port {value!r}")
    if protocol not in ("tcp", "udp"):
        raise TemplateError(f"{where}: invalid port protocol {protocol!r}")
    return port_text, protocol


def host_port_number(host_part: str, where: str) -> str:
    """Return the numeric host port of a Compose port host expression."""
    resolved = resolve_default(host_part)
    if not isinstance(resolved, str) or "${" in resolved:
        raise TemplateError(f"{where}: host port {host_part!r} needs a default port")
    port = resolved.rsplit(":", 1)[-1]
    if not port.isdigit() or not 1 <= int(port) <= 65535:
        raise TemplateError(f"{where}: invalid host port {resolved!r}")
    return port


def parse_ports(values: object, where: str, allow_variables: bool) -> dict[str, tuple[str, str]]:
    """Return container port -> (host port, host variable) for a service."""
    if not isinstance(values, list) or not values:
        raise TemplateError(f"{where}: ports must be a non-empty list")
    result: dict[str, tuple[str, str]] = {}
    for value in values:
        host_part, container_part = split_port(value, where)
        port, protocol = parse_container_port(container_part, where)
        key = f"{port}/{protocol}"
        if key in result:
            raise TemplateError(f"{where}: duplicate container port {key}")
        host_port = host_port_number(host_part, where)
        variable = ""
        if allow_variables:
            match = PORT_HOST_VARIABLE.match(host_part)
            if not match:
                raise TemplateError(f"{where}: host port {host_part!r} must be ${{VAR:-port}} without a host address")
            variable = match.group(1)
            if match.group(2) != host_port:
                raise TemplateError(f"{where}: host port default does not match {host_part!r}")
        result[key] = (host_port, variable)
    return result


def check_ports(app: dict[str, object], base_app: dict[str, object], entry: dict[str, object]) -> list[str]:
    """Compare container ports and host defaults with compose.yaml and the form."""
    problems: list[str] = []
    try:
        base_ports = parse_ports(base_app.get("ports"), "compose.yaml app", False)
        stack_ports = parse_ports(app.get("ports"), "Portainer app", True)
    except TemplateError as error:
        return [str(error)]
    if set(stack_ports) != set(base_ports):
        problems.append(
            f"container ports must match compose.yaml {sorted(base_ports)}, got {sorted(stack_ports)}"
        )
    for key in sorted(set(stack_ports) & set(base_ports)):
        if stack_ports[key][0] != base_ports[key][0]:
            problems.append(
                f"port {key} host default must be {base_ports[key][0]} to match compose.yaml, got {stack_ports[key][0]}"
            )
    env = entry.get("env")
    env_entries = {
        item.get("name"): item
        for item in (env if isinstance(env, list) else [])
        if isinstance(item, dict)
    }
    expected_vars = {name: default for name, default, _ in PORT_DEFAULTS.values()}
    for key, (_, variable) in stack_ports.items():
        if variable not in expected_vars:
            problems.append(f"port {key} uses {variable or 'a fixed host port'}; use one of {sorted(expected_vars)}")
        elif env_entries.get(variable, {}).get("default") != stack_ports[key][0]:
            problems.append(f"{variable} default must match the port mapping in {STACK_PATH}")
    used_vars = {variable for _, variable in stack_ports.values() if variable}
    for variable in sorted(set(expected_vars) - used_vars):
        problems.append(f"template variable {variable} is not used by the stack ports")
    return problems


def check_logging(app: dict[str, object], base_app: dict[str, object]) -> list[str]:
    """Compare the app logging driver and its resolved options with compose.yaml."""
    base_logging = base_app.get("logging")
    stack_logging = app.get("logging")
    if not isinstance(base_logging, dict) or not isinstance(stack_logging, dict):
        return ["app logging must be a mapping in both compose files"]
    problems: list[str] = []
    if stack_logging.get("driver") != base_logging.get("driver"):
        problems.append(f"app logging driver must match compose.yaml ({base_logging.get('driver')})")
    base_options = base_logging.get("options") if isinstance(base_logging.get("options"), dict) else {}
    stack_options = stack_logging.get("options") if isinstance(stack_logging.get("options"), dict) else {}
    resolved_base = {key: resolve_default(value) for key, value in base_options.items()}
    resolved_stack = {key: resolve_default(value) for key, value in stack_options.items()}
    if resolved_stack != resolved_base:
        problems.append(f"app logging options must match compose.yaml {resolved_base}, got {resolved_stack}")
    return problems


def check_app_environment(
    env: dict[str, str], base_env: dict[str, str], where: str,
) -> list[str]:
    """Check the app's database, secret and listener environment settings."""
    problems: list[str] = []
    unknown = sorted(set(env) - ALLOWED_APP_ENV)
    if unknown:
        problems.append(f"{where}: unexpected app environment setting(s): {', '.join(unknown)}")
    for key in SHARED_APP_ENV:
        base_value = resolve_default(base_env.get(key))
        if env.get(key) != base_value:
            problems.append(f"{where}: {key} must match compose.yaml ({base_value!r}), got {env.get(key)!r}")
    expected = {"DATABASE_HOST": "db", "DATABASE_PORT": "5432", "DATABASE_NAME": "aegis_waf", "DATABASE_USER": "aegis_waf", "MANAGEMENT_TLS": "auto"}
    for key, value in expected.items():
        if env.get(key) != value:
            problems.append(f"{where}: {key} must be {value!r}, got {env.get(key)!r}")
    problems.extend(check_required_password(env.get("DATABASE_PASSWORD"), f"{where}: DATABASE_PASSWORD"))
    for forbidden in ("DATABASE_URL", "DATABASE_URL_FILE", "DATABASE_PASSWORD_FILE",
                      "ENCRYPTION_KEY", "ENCRYPTION_KEY_FILE", "BOOTSTRAP_SECRET", "BOOTSTRAP_SECRET_FILE"):
        if forbidden in env:
            problems.append(f"{where}: {forbidden} must not be set; /config creates the key and setup code")
    return problems


def check_required_password(value: str | None, where: str) -> list[str]:
    """Require a ${DATABASE_PASSWORD:?message} form with a clear message."""
    parsed = required_message(value)
    if parsed is None or parsed[0] != "DATABASE_PASSWORD":
        return [f"{where} must be ${{DATABASE_PASSWORD:?message}} so a blank password stops with a clear message"]
    message = parsed[1].lower()
    if not message or "password" not in message or "database" not in message:
        return [f"{where} refusal message must name the database password"]
    return []


def named_volume_parts(item: object, where: str, declared: set[str]) -> tuple[str, str]:
    """Return (declared volume name, container target) for a named mount string."""
    if not isinstance(item, str) or ":" not in item:
        raise TemplateError(f"{where}: volume {item!r} must be a named volume:target mapping")
    source, target = item.split(":", 1)
    if "/" in source or source.startswith(".") or source.startswith("~") or not source:
        raise TemplateError(f"{where}: volume source {source!r} must be a named volume, not a host path")
    if source not in declared:
        raise TemplateError(f"{where}: volume {source!r} is not declared under top-level volumes")
    target = target.split(":", 1)[0]
    if not target.startswith("/"):
        raise TemplateError(f"{where}: volume target {target!r} must be an absolute container path")
    if "docker.sock" in item:
        raise TemplateError(f"{where}: the Docker socket must not be mounted")
    return source, target


def service_volumes(service: dict[str, object], where: str, declared: set[str]) -> list[tuple[str, str]]:
    """Return every named volume mount of one service."""
    values = service.get("volumes") or []
    if not isinstance(values, list):
        raise TemplateError(f"{where}: volumes must be a list")
    return [named_volume_parts(item, where, declared) for item in values]


def check_app_volumes(app: dict[str, object], declared: set[str]) -> list[str]:
    """Require /config on a named volume and no Docker socket mount."""
    try:
        mounts = service_volumes(app, "Portainer app", declared)
    except TemplateError as error:
        return [str(error)]
    targets = [target for _, target in mounts]
    if targets != ["/config"]:
        return [f"app volumes must mount a named volume at /config only, got {targets}"]
    return []


def truthy(value: object) -> bool:
    """Interpret a parsed YAML boolean or string boolean."""
    return value is True or (isinstance(value, str) and value.lower() == "true")


def check_app_isolation(
    app: dict[str, object], base_app: dict[str, object],
) -> list[str]:
    """Compare the isolation settings and refuse privileged, added capabilities or a user override."""
    problems: list[str] = []
    if not truthy(app.get("read_only")):
        problems.append("app must set read_only: true")
    if app.get("tmpfs") != base_app.get("tmpfs"):
        problems.append(f"app tmpfs must match compose.yaml {base_app.get('tmpfs')}")
    base_cap_drop = base_app.get("cap_drop")
    if app.get("cap_drop") != base_cap_drop or "ALL" not in (app.get("cap_drop") or []):
        problems.append(f"app cap_drop must match compose.yaml {base_cap_drop}")
    if app.get("cap_add"):
        problems.append("app must not add capabilities")
    if app.get("security_opt") != base_app.get("security_opt"):
        problems.append(f"app security_opt must match compose.yaml {base_app.get('security_opt')}")
    if truthy(app.get("privileged")):
        problems.append("app must not run in privileged mode")
    if app.get("stop_grace_period") != base_app.get("stop_grace_period"):
        problems.append(f"app stop_grace_period must match compose.yaml ({base_app.get('stop_grace_period')})")
    if app.get("restart") != base_app.get("restart"):
        problems.append(f"app restart must match compose.yaml ({base_app.get('restart')})")
    if app.get("pull_policy") != base_app.get("pull_policy"):
        problems.append(f"app pull_policy must match compose.yaml ({base_app.get('pull_policy')})")
    for forbidden in ("devices", "volumes_from", "pid", "ipc", "userns_mode", "user"):
        if app.get(forbidden):
            problems.append(f"app must not set {forbidden}")
    if app.get("network_mode") == "host":
        problems.append("app must not use host networking")
    depends_on = app.get("depends_on")
    base_depends = base_app.get("depends_on")
    if not isinstance(depends_on, dict) or not isinstance(depends_on.get("db"), dict):
        problems.append("app must depend on db")
    else:
        base_condition = base_depends.get("db", {}).get("condition") if isinstance(base_depends, dict) and isinstance(base_depends.get("db"), dict) else None
        if depends_on["db"].get("condition") != base_condition:
            problems.append(f"app depends_on db condition must match compose.yaml ({base_condition})")
    return problems


def check_app(
    app: dict[str, object], base_app: dict[str, object], entry: dict[str, object],
    declared: set[str],
) -> list[str]:
    """Check the app service image, settings, ports, volumes and environment."""
    problems: list[str] = []
    base_image = resolve_default(base_app.get("image"))
    image = app.get("image")
    if image != base_image:
        problems.append(f"app image must match compose.yaml {base_image!r}, got {image!r}")
    if isinstance(image, str) and image.rsplit(":", 1)[-1] != "latest":
        problems.append(f"app image must follow latest, got {image!r}")
    if "build" in app:
        problems.append("app must use a published image, not build")
    try:
        base_env = environment_map(base_app, "compose.yaml app")
        env = environment_map(app, "Portainer app")
    except TemplateError as error:
        return [str(error)]
    problems.extend(check_app_environment(env, base_env, "Portainer app"))
    problems.extend(check_ports(app, base_app, entry))
    problems.extend(check_app_volumes(app, declared))
    problems.extend(check_app_isolation(app, base_app))
    problems.extend(check_logging(app, base_app))
    return problems


def check_db(
    db: dict[str, object], base_db: dict[str, object], declared: set[str],
) -> list[str]:
    """Check the database service matches compose.yaml and is not published."""
    problems: list[str] = []
    if db.get("image") != base_db.get("image"):
        problems.append(f"db image must match compose.yaml {base_db.get('image')!r}, got {db.get('image')!r}")
    if db.get("restart") != base_db.get("restart"):
        problems.append(f"db restart must match compose.yaml ({base_db.get('restart')})")
    try:
        base_env = environment_map(base_db, "compose.yaml db")
        env = environment_map(db, "Portainer db")
    except TemplateError as error:
        return problems + [str(error)]
    unknown = sorted(set(env) - ALLOWED_DB_ENV)
    if unknown:
        problems.append(f"Portainer db: unexpected environment setting(s): {', '.join(unknown)}")
    for key in ("POSTGRES_DB", "POSTGRES_USER"):
        if env.get(key) != resolve_default(base_env.get(key)):
            problems.append(f"Portainer db: {key} must match compose.yaml ({resolve_default(base_env.get(key))!r})")
    problems.extend(check_required_password(env.get("POSTGRES_PASSWORD"), "Portainer db: POSTGRES_PASSWORD"))
    base_target = "/var/lib/postgresql"
    base_mounts = base_db.get("volumes")
    if isinstance(base_mounts, list) and base_mounts:
        parts = str(base_mounts[0]).split(":", 1)
        if len(parts) == 2:
            base_target = parts[1].split(":", 1)[0]
    try:
        mounts = service_volumes(db, "Portainer db", declared)
    except TemplateError as error:
        problems.append(str(error))
    else:
        if len(mounts) != 1 or mounts[0][1] != base_target:
            problems.append(f"db must mount one named volume at {base_target}, got {mounts}")
    if db.get("ports"):
        problems.append("db must not publish ports; the database stays on the private stack network")
    if truthy(db.get("privileged")) or db.get("cap_add") or db.get("devices") or db.get("network_mode") == "host":
        problems.append("db must not run privileged, with added capabilities, devices or host networking")
    base_health = base_db.get("healthcheck")
    health = db.get("healthcheck")
    if not isinstance(health, dict) or not isinstance(base_health, dict):
        problems.append("db healthcheck must match compose.yaml")
    else:
        for key in ("test", "interval", "timeout", "retries"):
            if health.get(key) != base_health.get(key):
                problems.append(f"db healthcheck {key} must match compose.yaml ({base_health.get(key)!r})")
    return problems


def validate_stack(entry: dict[str, object], stack_path: Path, base_path: Path) -> list[str]:
    """Validate the stack compose file against compose.yaml and the template form."""
    try:
        stack = load_compose(stack_path)
        base = load_compose(base_path)
    except TemplateError as error:
        return [str(error)]
    problems: list[str] = []
    extra = sorted(set(stack) - {"services", "volumes"})
    if extra:
        problems.append(f"stack has unexpected top-level key(s): {', '.join(extra)}")
    services = stack.get("services")
    base_services = base.get("services")
    if not isinstance(services, dict) or not isinstance(base_services, dict):
        return problems + ["services must be a mapping in both compose files"]
    expected = {"app", "db"}
    if set(services) != expected:
        problems.append(f"stack services must be {sorted(expected)}, got {sorted(services)}")
        return problems
    for name in expected:
        if not isinstance(services[name], dict) or not isinstance(base_services.get(name), dict):
            problems.append(f"service {name} must be a mapping in both compose files")
            return problems
    volumes = stack.get("volumes")
    if not isinstance(volumes, dict) or not volumes:
        return problems + ["stack must declare its named volumes"]
    declared = {str(name) for name in volumes}
    for name in sorted(declared):
        if volumes[name] not in (None, {}):
            problems.append(f"top-level volume {name!r} must be a plain named volume")
    entry = dict(entry)
    problems.extend(check_app(services["app"], base_services["app"], entry, declared))
    problems.extend(check_db(services["db"], base_services["db"], declared))
    return problems


def check_image_config_dir(dockerfile: Path) -> list[str]:
    """Require an empty /config directory owned by the image user for the named volume."""
    try:
        text = dockerfile.read_text(encoding="utf-8")
    except OSError as error:
        return [f"cannot read {dockerfile}: {error}"]
    user = re.search(r"^USER\s+(\d+):(\d+)\s*$", text, re.M)
    if user is None:
        return [f"{dockerfile} must declare a numeric USER uid:gid"]
    uid, gid = user.group(1), user.group(2)
    problems: list[str] = []
    if not re.search(r"mkdir\s+-p\s+/config\b", text):
        problems.append(f"{dockerfile} must create /config so Docker initialises its named volume")
    chown = re.search(r"chown\s+(\d+):(\d+)\s+/config\b", text)
    if chown is None or (chown.group(1), chown.group(2)) != (uid, gid):
        problems.append(f"{dockerfile} must chown /config to the image user {uid}:{gid}")
    if not re.search(r"chmod\s+0?700\s+/config\b", text):
        problems.append(f"{dockerfile} must chmod /config to 0700")
    return problems


def validate_template(path: Path, repo_root: Path) -> list[str]:
    """Return every problem found in the template file and its stack file."""
    try:
        payload = load_template(path)
    except TemplateError as error:
        return [str(error)]
    entry, problems = document_entry(payload)
    if entry is None:
        return problems
    problems.extend(check_entry(entry, repo_root))
    problems.extend(check_image_config_dir(repo_root / DOCKERFILE_PATH))
    problems.extend(validate_stack(entry, repo_root / STACK_PATH, repo_root / BASE_COMPOSE_PATH))
    return problems
