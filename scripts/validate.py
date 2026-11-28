"""Validate the shipped Markdown and example files without applying them."""

import argparse
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from configparser import ConfigParser, Error as ConfigError
from ipaddress import ip_address, ip_network
from pathlib import Path
import re
import shlex
from urllib.error import HTTPError, URLError
from urllib.parse import unquote, urlsplit
from urllib.request import HTTPRedirectHandler, Request, build_opener


ROOT = Path(__file__).resolve().parents[1]
INLINE_LINK = re.compile(r"\[[^\[\]\n]+\]\(([^)\n]*)\)|<(https?://[^ >]+|mailto:[^ >]+)>")
HEADING = re.compile(r"^#{1,6} (.+)$", re.MULTILINE)
POINT = re.compile(r"^## (\d+)\. ", re.MULTILINE)
HOSTNAME = r"[A-Za-z0-9](?:[A-Za-z0-9-]*[A-Za-z0-9])?(?:\.[A-Za-z0-9](?:[A-Za-z0-9-]*[A-Za-z0-9])?)*\.[A-Za-z]{2,}"
DOCUMENTATION_NETS = tuple(
    ip_network(cidr) for cidr in ("192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24")
)


def uncomment(path, marker):
    """Read example lines while enforcing that every shipped line is inert."""
    payload = []
    for line in path.read_text(encoding="utf-8").splitlines():
        stripped = line.strip()
        if not stripped or stripped.startswith(marker * 2):
            continue
        if not stripped.startswith(f"{marker} "):
            raise ValueError("expected every example line to be commented")
        payload.append(stripped[len(marker) + 1:])
    return payload


def assignments(raw):
    parser = ConfigParser(interpolation=None, delimiters=("=",))
    parser.read_string(raw)
    if parser.defaults():
        raise ValueError("unexpected inherited config defaults")
    return parser


def require_keys(section, expected):
    if set(section) != set(expected.split()):
        raise ValueError(f"{section.name} has missing or unexpected settings")


def sip_jail(path):
    parser = assignments(path.read_text(encoding="utf-8"))
    if parser.sections() != ["magnusbilling-sip"]:
        raise ValueError("expected one named SIP jail")
    jail = parser["magnusbilling-sip"]
    require_keys(jail, "enabled filter backend logpath port protocol usedns maxretry findtime bantime")
    if jail.getboolean("enabled"):
        raise ValueError("SIP jail must ship disabled")
    if jail["filter"] != "asterisk" or jail["backend"] != "polling":
        raise ValueError("expected the upstream Asterisk filter and file backend")
    if not re.fullmatch(r"/var/log/asterisk/[a-z][a-z0-9_.-]*", jail["logpath"]):
        raise ValueError("log path must be a single Asterisk log file")
    if jail["protocol"] != "udp" or not 1 <= jail.getint("port") <= 65535:
        raise ValueError("expected a valid UDP signaling port")
    if jail["usedns"] != "no":
        raise ValueError("example jail should use logged IPs directly")
    for key in ("maxretry", "findtime", "bantime"):
        if jail.getint(key) <= 0:
            raise ValueError(f"{key} must be positive")


def ufw_rules(path):
    expected = {
        ("default", "deny", "incoming"),
        ("allow", "proto", "tcp", "from", "$ADMIN_CIDR", "to", "any", "port", "$SSH_PORT"),
        ("allow", "proto", "tcp", "from", "$ADMIN_CIDR", "to", "any", "port", "443"),
        ("allow", "proto", "udp", "from", "$SIP_PEER_CIDR", "to", "any", "port", "$SIP_PORT"),
        (
            "allow", "proto", "udp", "from", "$MEDIA_PEER_CIDR", "to", "any", "port",
            "${RTP_START}:${RTP_END}",
        ),
    }
    commands = [shlex.split(line) for line in uncomment(path, "#")]
    if any(command[:3] != ["sudo", "ufw", "--dry-run"] for command in commands):
        raise ValueError("every UFW command must use --dry-run")
    if len(commands) != len(expected) or {tuple(command[3:]) for command in commands} != expected:
        raise ValueError("expected one deny baseline and four source-scoped rules")


def runtime_dirs(path):
    paths = []
    for line in uncomment(path, "#"):
        fields = shlex.split(line)
        if len(fields) != 7:
            raise ValueError("tmpfiles entries need seven fields")
        kind, directory, mode, user, group, age, argument = fields
        if (kind, age, argument) != ("d", "-", "-"):
            raise ValueError("expected directory creation entries with no age or argument")
        if not re.fullmatch(r"0[0-7]{3}", mode):
            raise ValueError("directory mode must use octal without special bits")
        permissions = int(mode, 8)
        if permissions & 0o700 != 0o700 or permissions & 0o022:
            raise ValueError("directory owner needs rwx and shared identities must lack write access")
        if any(name == "root" or not re.fullmatch(r"[a-z_][a-z0-9_-]*", name) for name in (user, group)):
            raise ValueError("runtime entries must use explicit service identities")
        paths.append(directory)
    if Counter(paths) != Counter(("/run/mysqld", "/run/magnus")):
        raise ValueError("expected one entry for each runtime directory")


def pjsip_nat(path):
    parser = assignments("\n".join(uncomment(path, ";")))
    if len(parser.sections()) != 2:
        raise ValueError("expected separate transport and endpoint sections")
    transport, endpoint = (parser[name] for name in parser.sections())
    require_keys(transport, "type protocol bind local_net external_signaling_address external_media_address")
    require_keys(endpoint, "type transport direct_media force_rport rewrite_contact rtp_symmetric")
    if transport["type"] != "transport" or endpoint["type"] != "endpoint":
        raise ValueError("expected one transport followed by one endpoint fragment")
    if transport["protocol"] != "udp" or endpoint["transport"] != transport.name:
        raise ValueError("endpoint must reference the example UDP transport")
    host, _, port = transport["bind"].rpartition(":")
    if not port.isdecimal() or not 1 <= int(port) <= 65535:
        raise ValueError("transport example requires a valid bind port")
    local = ip_network(transport["local_net"])
    if local.version != 4 or ip_address(host) not in local or not any(
        local.subnet_of(net) for net in DOCUMENTATION_NETS
    ):
        raise ValueError("bind and local network must be within the same documentation subnet")
    for key in ("external_signaling_address", "external_media_address"):
        address = ip_address(transport[key])
        if address in local or not any(address in net for net in DOCUMENTATION_NETS):
            raise ValueError("advertised addresses must be outside local_net in documentation space")
    if endpoint["direct_media"] != "no" or any(
        endpoint[key] != "yes" for key in ("force_rport", "rewrite_contact", "rtp_symmetric")
    ):
        raise ValueError("endpoint NAT flags do not match the media-anchored example")


TEMPLATES = {
    "asterisk-sip.local.example": sip_jail,
    "ufw-baseline.sh.example": ufw_rules,
    "magnusbilling-runtime.conf.example": runtime_dirs,
    "pjsip-nat.conf.example": pjsip_nat,
}


def markdown_prose(path):
    """Return lines outside fenced examples for the repo's inline Markdown links."""
    prose = []
    fence = None
    for line in path.read_text(encoding="utf-8").splitlines():
        opening = re.match(r"^ {0,3}(`{3,}|~{3,})(.*)$", line)
        if opening:
            marker, remainder = opening.groups()
            if fence is None:
                fence = marker
            elif marker.startswith(fence) and not remainder.strip():
                fence = None
            continue
        if fence is None:
            prose.append(line)
    if fence is not None:
        raise ValueError("unclosed Markdown code fence")
    return "\n".join(prose)


def anchors(path):
    slugs = Counter()
    result = set()
    for heading in HEADING.findall(markdown_prose(path)):
        slug = re.sub(r"[^\w -]", "", heading.lower()).replace(" ", "-")
        count = slugs[slug]
        result.add(f"{slug}-{count}" if count else slug)
        slugs[slug] += 1
    return result


def validate_link(root, document, href):
    if not href or any(char.isspace() for char in href) or "\\" in href:
        raise ValueError("empty or malformed link")
    link = urlsplit(href)
    if link.scheme == "mailto":
        if not re.fullmatch(rf"[A-Za-z0-9._+-]+@{HOSTNAME}", link.path) or link.query or link.fragment:
            raise ValueError("malformed reporting address")
        return None
    if link.scheme == "https":
        if (
            not re.fullmatch(HOSTNAME, link.hostname or "")
            or link.username is not None
            or link.password is not None
            or link.port is not None
        ):
            raise ValueError("expected an HTTPS documentation URL without credentials or custom ports")
        return link._replace(fragment="").geturl()
    if link.scheme or link.netloc or link.path.startswith("/") or link.query:
        raise ValueError("unsupported or insecure link destination")

    target = (document.parent / unquote(link.path)).resolve() if link.path else document
    if not target.is_relative_to(root) or not target.is_file():
        raise ValueError("missing local target or link outside the repository")
    if link.fragment and (
        target.suffix.lower() != ".md" or unquote(link.fragment) not in anchors(target)
    ):
        raise ValueError("missing local Markdown heading")
    return None


def validate_repository(root):
    root = root.resolve()
    errors = []
    external_links = set()
    template_dir = root / "templates"
    files = {path.name for path in template_dir.iterdir()} if template_dir.is_dir() else set()
    for filename in sorted(files - TEMPLATES.keys()):
        errors.append(f"templates/{filename}: unexpected template")
    for filename, check in TEMPLATES.items():
        try:
            check(template_dir / filename)
        except (OSError, ValueError, KeyError, ConfigError) as error:
            errors.append(f"templates/{filename}: {error}")

    docs = sorted(path for path in root.rglob("*.md") if ".git" not in path.relative_to(root).parts)
    for required in ("README.md", "SECURITY.md", "LICENSE"):
        if not (root / required).is_file():
            errors.append(f"{required}: required file is missing")
    for document in docs:
        label = document.relative_to(root)
        try:
            prose = markdown_prose(document)
        except (OSError, ValueError) as error:
            errors.append(f"{label}: {error}")
            continue
        if label == Path("README.md") and POINT.findall(prose) != [str(i) for i in range(1, 16)]:
            errors.append("README.md: expected checklist points 1 through 15 in order")
        for match in INLINE_LINK.finditer(prose):
            href = match[1] if match[1] is not None else match[2]
            try:
                external = validate_link(root, document, href)
            except (OSError, ValueError) as error:
                errors.append(f"{label}: {href!r}: {error}")
            else:
                if external:
                    external_links.add(external)
    return errors, sorted(external_links)


class HTTPSRedirectsOnly(HTTPRedirectHandler):
    def redirect_request(self, request, response, code, message, headers, new_url):
        destination = urlsplit(new_url)
        if destination.scheme != "https" or not re.fullmatch(HOSTNAME, destination.hostname or ""):
            raise HTTPError(new_url, code, "redirect to a non-documentation URL", headers, response)
        return super().redirect_request(request, response, code, message, headers, new_url)


def check_http(url):
    request = Request(url, headers={"User-Agent": "VoxNOC checklist link verification/1.0"})
    try:
        with build_opener(HTTPSRedirectsOnly()).open(request, timeout=12) as response:
            return 200 <= response.status < 300, f"{response.status} {url}"
    except HTTPError as error:
        return False, f"{error.code} {url}"
    except (URLError, OSError, ValueError) as error:
        return False, f"{url}: {error}"


def main():
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("--online", action="store_true", help="also verify external HTTPS links by GET")
    options = cli.parse_args()
    errors, links = validate_repository(ROOT)
    for error in errors:
        print(f"FAIL {error}")
    if errors:
        return 1

    print(f"PASS: 15 checklist points, {len(TEMPLATES)} reference templates and all local links")
    if not options.online:
        print(f"External links: {len(links)} structurally valid HTTPS targets. HTTP check skipped.")
        return 0

    with ThreadPoolExecutor(max_workers=4) as pool:
        results = list(pool.map(check_http, links))
    for success, message in results:
        print(f"{'PASS' if success else 'FAIL'} {message}")
    failed = sum(not success for success, _ in results)
    print(f"External HTTPS links: {len(results) - failed} passed, {failed} failed")
    return int(bool(failed))


if __name__ == "__main__":
    raise SystemExit(main())
