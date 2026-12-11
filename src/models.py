"""Data models, official Docker Hub/OSV/CISA SSRF allowlists, image/Dockerfile/SBOM parsers & Zero-PII scrubbers."""

from __future__ import annotations

import ipaddress
import json
import math
import re
import urllib.parse
from dataclasses import asdict, dataclass, field
from typing import Any, Dict, FrozenSet, Iterable, List, Mapping, Optional, Tuple

DEFAULT_USER_AGENT: str = (
    "DevPulseLabs container-image-osv-dockerhub-radar-mcp/0.1.0 "
    "(https://github.com/allengoldon/container-image-osv-dockerhub-radar-mcp)"
)

DOCKERHUB_API_BASE: str = "https://hub.docker.com/v2/repositories"
OSV_API_BASE: str = "https://api.osv.dev/v1"
CISA_KEV_URL: str = (
    "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
)

ALLOWED_CONTAINER_RADAR_PATH_PREFIXES: Dict[str, Tuple[str, ...]] = {
    "hub.docker.com": ("/v2/repositories/",),
    "api.osv.dev": ("/v1/query", "/v1/querybatch"),
    "www.cisa.gov": ("/sites/default/files/feeds/known_exploited_vulnerabilities.json",),
}

DEFAULT_IMAGES: Tuple[str, ...] = (
    "nginx:latest",
    "python:3.12-slim",
    "node:20-alpine",
)

SUPPORTED_SORT_MODES: Tuple[str, ...] = (
    "trust_score_desc",
    "risk_score_desc",
    "freshness_days_asc",
    "size_mb_asc",
)

FLOATING_TAG_NAMES: FrozenSet[str] = frozenset(
    {
        "latest",
        "stable",
        "edge",
        "nightly",
        "main",
        "master",
        "dev",
        "alpine",
        "slim",
        "bookworm",
        "bullseye",
        "jammy",
        "noble",
        "lts",
    }
)

BLOCKED_HOSTNAMES: FrozenSet[str] = frozenset(
    {
        "localhost",
        "localhost.localdomain",
        "ip6-localhost",
        "ip6-loopback",
        "metadata",
        "metadata.google.internal",
        "metadata.goog",
        "instance-data",
        "instance-data.ec2.internal",
    }
)

BLOCKED_HOSTNAME_SUFFIXES: Tuple[str, ...] = (
    ".localhost",
    ".local",
    ".localdomain",
    ".internal",
    ".home.arpa",
    ".lan",
    ".corp",
)

BLOCKED_V4_NETWORKS = (
    ipaddress.ip_network("0.0.0.0/8"),
    ipaddress.ip_network("10.0.0.0/8"),
    ipaddress.ip_network("100.64.0.0/10"),
    ipaddress.ip_network("127.0.0.0/8"),
    ipaddress.ip_network("169.254.0.0/16"),
    ipaddress.ip_network("172.16.0.0/12"),
    ipaddress.ip_network("192.0.0.0/24"),
    ipaddress.ip_network("192.0.2.0/24"),
    ipaddress.ip_network("192.168.0.0/16"),
    ipaddress.ip_network("198.18.0.0/15"),
    ipaddress.ip_network("198.51.100.0/24"),
    ipaddress.ip_network("203.0.113.0/24"),
    ipaddress.ip_network("224.0.0.0/4"),
    ipaddress.ip_network("240.0.0.0/4"),
)

BLOCKED_V6_NETWORKS = (
    ipaddress.ip_network("::/128"),
    ipaddress.ip_network("::1/128"),
    ipaddress.ip_network("64:ff9b::/96"),
    ipaddress.ip_network("100::/64"),
    ipaddress.ip_network("fc00::/7"),
    ipaddress.ip_network("fe80::/10"),
    ipaddress.ip_network("ff00::/8"),
    ipaddress.ip_network("2001:db8::/32"),
    ipaddress.ip_network("fd00:ec2::254/128"),
)

METADATA_IPS: FrozenSet[str] = frozenset(
    {
        "169.254.169.254",
        "169.254.170.2",
        "100.100.100.200",
        "fd00:ec2::254",
    }
)

_HOSTNAME_LABEL_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")
_NAMESPACE_RE = re.compile(r"^[a-z0-9][a-z0-9._-]{0,127}$")
_REPO_RE = re.compile(r"^[a-z0-9][a-z0-9._-]{0,254}$")
_TAG_RE = re.compile(r"^[A-Za-z0-9_][A-Za-z0-9._-]{0,127}$")
_DIGEST_RE = re.compile(r"^sha256:[a-f0-9]{64}$", re.IGNORECASE)

_SENSITIVE_KEY_NAMES: FrozenSet[str] = frozenset(
    {
        "email",
        "e_mail",
        "personal_email",
        "author_email",
        "maintainer_email",
        "phone",
        "telephone",
        "mobile",
        "fax",
        "ssn",
        "street_address",
        "home_address",
        "api_key",
        "apikey",
        "access_token",
        "authorization",
        "secret",
        "password",
        "docker_password",
        "registry_token",
    }
)

_EMAIL_RE = re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")
_PHONE_RE = re.compile(
    r"(?<!\w)(?:\+?\d{1,3}[\s.-]?)?(?:\(\d{3}\)|\d{3})[\s.-]\d{3}[\s.-]\d{4}(?!\w)"
)
_SECRET_TOKEN_RE = re.compile(
    r"\b(?:ghp_[A-Za-z0-9]{20,}|dckr_pat_[A-Za-z0-9_-]{12,}|sk-[A-Za-z0-9]{20,})\b"
)


def scrub_pii_text(text: Any) -> str:
    """Redact emails, phone numbers, and secret tokens from text outputs."""
    if text is None:
        return ""
    value = str(text)
    if not value:
        return ""
    value = _EMAIL_RE.sub("[redacted-email]", value)
    value = _PHONE_RE.sub("[redacted-phone]", value)
    value = _SECRET_TOKEN_RE.sub("[redacted-token]", value)
    return value


def scrub_pii_dict(obj: Any) -> Any:
    """Recursively scrub PII keys and email/phone/token strings from dicts/lists."""
    if isinstance(obj, Mapping):
        cleaned: Dict[str, Any] = {}
        for k, v in obj.items():
            key_str = str(k)
            if key_str.strip().lower() in _SENSITIVE_KEY_NAMES:
                continue
            cleaned[key_str] = scrub_pii_dict(v)
        return cleaned
    if isinstance(obj, list):
        return [scrub_pii_dict(item) for item in obj]
    if isinstance(obj, tuple):
        return [scrub_pii_dict(item) for item in obj]
    if isinstance(obj, str):
        return scrub_pii_text(obj)
    return obj


def sanitize_user_agent(raw: Optional[str]) -> str:
    """Return a clean single-line HTTP User-Agent string."""
    text = (raw or "").replace("\r", " ").replace("\n", " ").strip()
    return text[:200] if text else DEFAULT_USER_AGENT


def is_non_public_ip(ip_text: str) -> bool:
    """Return True if IP is private, loopback, link-local, CGNAT, multicast, reserved, or IMDS."""
    candidate = ip_text.split("%", 1)[0].strip()
    if candidate in METADATA_IPS:
        return True
    try:
        addr = ipaddress.ip_address(candidate)
    except ValueError:
        return True
    if addr.is_private or addr.is_loopback or addr.is_link_local or addr.is_multicast:
        return True
    if addr.is_reserved or addr.is_unspecified:
        return True
    if isinstance(addr, ipaddress.IPv4Address):
        return any(addr in net for net in BLOCKED_V4_NETWORKS)
    mapped = getattr(addr, "ipv4_mapped", None)
    if mapped is not None and is_non_public_ip(str(mapped)):
        return True
    return any(addr in net for net in BLOCKED_V6_NETWORKS)


def is_obfuscated_ip_host(hostname: str) -> bool:
    """Detect IP literals including integer, hex, octal, and IPv6 bracketed forms."""
    host = hostname.strip().lower().strip("[]")
    if not host:
        return True
    try:
        ipaddress.ip_address(host.split("%", 1)[0])
        return True
    except ValueError:
        pass
    if re.fullmatch(r"0x[0-9a-f]+", host) or re.fullmatch(r"\d+", host):
        return True
    parts = host.split(".")
    if len(parts) in (2, 3, 4) and all(
        re.fullmatch(r"(?:0x[0-9a-f]+|0[0-7]+|\d+)", p) for p in parts
    ):
        return True
    return False


def is_valid_public_hostname(hostname: str) -> bool:
    """Validate an ASCII public DNS hostname (blocks single-label internal names)."""
    host = hostname.strip().lower().rstrip(".")
    if not host or len(host) > 253 or "." not in host:
        return False
    if host in BLOCKED_HOSTNAMES or any(
        host.endswith(suffix) for suffix in BLOCKED_HOSTNAME_SUFFIXES
    ):
        return False
    if is_obfuscated_ip_host(host):
        return False
    labels = host.split(".")
    if any(not _HOSTNAME_LABEL_RE.fullmatch(label) for label in labels):
        return False
    if labels[-1].isdigit():
        return False
    return True


@dataclass(frozen=True)
class ContainerImageRef:
    """Normalized Docker Hub container image reference."""

    raw: str
    namespace: str
    repository: str
    tag: str
    pinned_digest: str = ""

    @property
    def full_repo(self) -> str:
        return f"{self.namespace}/{self.repository}"

    @property
    def canonical_ref(self) -> str:
        base = f"{self.namespace}/{self.repository}:{self.tag}"
        if self.pinned_digest:
            return f"{base}@{self.pinned_digest}"
        return base


def parse_container_image_ref(raw: str) -> Tuple[Optional[ContainerImageRef], Optional[str]]:
    """Parse and SSRF-validate a Docker Hub container image reference.

    Accepts official library shorthand (``nginx:latest``, ``python:3.12-slim``),
    namespace/repo refs (``bitnami/nginx:1.27``), and explicit Docker Hub
    prefixes (``docker.io/library/redis:7.4``, ``index.docker.io/grafana/grafana:11.0``).
    Rejects non-Docker Hub registries, private/loopback hosts, URLs, and traversal.
    """
    if not isinstance(raw, str):
        return None, "Image reference must be a string."
    cleaned = raw.strip()
    if not cleaned:
        return None, "Empty container image reference."
    if any(ch.isspace() or ord(ch) < 32 for ch in cleaned):
        return None, "Image reference contains whitespace or control characters."
    if "://" in cleaned or "?" in cleaned or "#" in cleaned or "\\" in cleaned or ".." in cleaned:
        return None, f"Blocked invalid URL or traversal syntax in image reference '{cleaned}'."

    pinned_digest = ""
    work = cleaned
    if "@" in work:
        work, digest_part = work.split("@", 1)
        if not _DIGEST_RE.fullmatch(digest_part.strip()):
            return None, f"Invalid OCI digest format in image reference '{cleaned}'."
        pinned_digest = digest_part.strip().lower()

    segments = work.split("/")
    if len(segments) > 3:
        return None, f"Unsupported nested registry path in image reference '{cleaned}'."

    if len(segments) >= 2 and (
        "." in segments[0] or ":" in segments[0] or segments[0].lower() == "localhost"
    ):
        registry_host = segments[0].lower()
        if registry_host not in ("docker.io", "index.docker.io", "registry-1.docker.io"):
            return None, (
                f"Registry host '{registry_host}' is outside the Docker Hub allowlist "
                "(only Docker Hub images are queried)."
            )
        segments = segments[1:]

    if len(segments) == 1:
        namespace = "library"
        repo_and_tag = segments[0]
    elif len(segments) == 2:
        namespace = segments[0].strip().lower()
        repo_and_tag = segments[1]
    else:
        return None, f"Invalid container image reference '{cleaned}'."

    if ":" in repo_and_tag:
        repo_part, tag_part = repo_and_tag.split(":", 1)
        tag = tag_part.strip() or "latest"
    else:
        repo_part = repo_and_tag
        tag = "latest"

    repo = repo_part.strip().lower()
    if not _NAMESPACE_RE.fullmatch(namespace) or ".." in namespace:
        return None, f"Invalid Docker Hub namespace '{namespace}'."
    if not _REPO_RE.fullmatch(repo) or ".." in repo:
        return None, f"Invalid Docker Hub repository '{repo}'."
    if not _TAG_RE.fullmatch(tag) or ".." in tag:
        return None, f"Invalid Docker Hub tag '{tag}'."

    return (
        ContainerImageRef(
            raw=cleaned,
            namespace=namespace,
            repository=repo,
            tag=tag,
            pinned_digest=pinned_digest,
        ),
        None,
    )


def is_floating_tag(tag: str) -> bool:
    """Return True if a tag is floating (e.g. 'latest', 'alpine', 'slim') without version pins."""
    lower = tag.strip().lower()
    if lower in FLOATING_TAG_NAMES:
        return True
    if not any(ch.isdigit() for ch in lower):
        return True
    return False


@dataclass(frozen=True)
class PackageVersionSpec:
    """Normalized ecosystem/package/version tuple for Google OSV API lookup."""

    ecosystem: str
    name: str
    version: str
    source: str = "sbom"

    @property
    def label(self) -> str:
        if self.version:
            return f"{self.ecosystem}:{self.name}@{self.version}"
        return f"{self.ecosystem}:{self.name}"


_ECOSYSTEM_ALIASES: Dict[str, str] = {
    "pypi": "PyPI",
    "pip": "PyPI",
    "python": "PyPI",
    "npm": "npm",
    "node": "npm",
    "go": "Go",
    "golang": "Go",
    "cargo": "crates.io",
    "crates": "crates.io",
    "crates.io": "crates.io",
    "maven": "Maven",
    "nuget": "NuGet",
    "rubygems": "RubyGems",
    "gem": "RubyGems",
    "packagist": "Packagist",
    "deb": "Debian",
    "debian": "Debian",
    "apk": "Alpine",
    "alpine": "Alpine",
    "ubuntu": "Ubuntu",
}


def normalize_osv_ecosystem(raw: str) -> str:
    """Normalize ecosystem aliases into canonical OSV ecosystem names."""
    cleaned = raw.strip()
    if not cleaned:
        return "npm"
    if ":" in cleaned:
        prefix, rest = cleaned.split(":", 1)
        canon = _ECOSYSTEM_ALIASES.get(prefix.strip().lower(), prefix.strip())
        return f"{canon}:{rest.strip()}"
    return _ECOSYSTEM_ALIASES.get(cleaned.lower(), cleaned)


def parse_purl(purl: str, source: str = "sbom") -> Optional[PackageVersionSpec]:
    """Parse a Package URL (pkg:<type>/[<namespace>/]<name>@<version>[?...])."""
    text = purl.strip()
    if not text.lower().startswith("pkg:"):
        return None
    body = text[4:]
    qualifiers_str = ""
    if "#" in body:
        body = body.split("#", 1)[0]
    if "?" in body:
        body, qualifiers_str = body.split("?", 1)

    if "/" not in body:
        return None
    pkg_type, rest = body.split("/", 1)
    pkg_type = pkg_type.strip().lower()

    version = ""
    if "@" in rest:
        name_part, version_part = rest.rsplit("@", 1)
        version = urllib.parse.unquote(version_part.strip())
    else:
        name_part = rest

    name_part = urllib.parse.unquote(name_part.strip())
    if not name_part:
        return None

    qualifiers = urllib.parse.parse_qs(qualifiers_str)
    distro = (qualifiers.get("distro") or [""])[0].strip()

    if pkg_type in ("deb", "debian"):
        base_eco = "Debian"
        if distro.startswith("debian-"):
            base_eco = f"Debian:{distro.split('-', 1)[1]}"
        elif distro.startswith("ubuntu-"):
            base_eco = f"Ubuntu:{distro.split('-', 1)[1]}"
        name = name_part.split("/")[-1]
        return PackageVersionSpec(ecosystem=base_eco, name=name, version=version, source=source)

    if pkg_type in ("apk", "alpine"):
        base_eco = "Alpine"
        if distro.startswith("alpine-"):
            ver = distro.split("-", 1)[1]
            if not ver.startswith("v"):
                ver = f"v{ver}"
            base_eco = f"Alpine:{ver}"
        name = name_part.split("/")[-1]
        return PackageVersionSpec(ecosystem=base_eco, name=name, version=version, source=source)

    ecosystem = normalize_osv_ecosystem(pkg_type)
    if pkg_type == "maven" and "/" in name_part:
        name_part = name_part.replace("/", ":")
    elif pkg_type in ("pypi", "npm", "crates", "cargo", "rubygems", "nuget"):
        if pkg_type == "npm" and name_part.startswith("@"):
            pass
        elif "/" in name_part and pkg_type not in ("npm", "golang", "go"):
            name_part = name_part.split("/")[-1]

    return PackageVersionSpec(ecosystem=ecosystem, name=name_part, version=version, source=source)


def parse_sbom_package_spec(raw: Any, source: str = "sbom") -> Optional[PackageVersionSpec]:
    """Parse package specs like 'PyPI:requests==2.31.0', 'npm:lodash@4.17.20', or PURL/dict."""
    if isinstance(raw, Mapping):
        if raw.get("purl"):
            parsed = parse_purl(str(raw["purl"]), source=source)
            if parsed is not None:
                return parsed
        eco = normalize_osv_ecosystem(str(raw.get("ecosystem") or "npm"))
        name = str(raw.get("name") or "").strip()
        version = str(raw.get("version") or "").strip()
        if name:
            return PackageVersionSpec(ecosystem=eco, name=name, version=version, source=source)
        return None

    if not isinstance(raw, str):
        return None
    text = raw.strip()
    if not text:
        return None
    if text.lower().startswith("pkg:"):
        return parse_purl(text, source=source)

    # Support Debian:12:openssl@3.0.11-1~deb12u2 or Alpine:v3.18:openssl@3.1.4-r0
    parts = text.split(":")
    if len(parts) >= 3 and parts[0].strip().lower() in ("debian", "alpine", "ubuntu"):
        ecosystem = normalize_osv_ecosystem(f"{parts[0]}:{parts[1]}")
        pkg_part = ":".join(parts[2:]).strip()
    elif len(parts) >= 2:
        ecosystem = normalize_osv_ecosystem(parts[0])
        pkg_part = ":".join(parts[1:]).strip()
    else:
        ecosystem = "npm"
        pkg_part = text

    name = pkg_part
    version = ""
    if "==" in pkg_part:
        name, version = pkg_part.split("==", 1)
    elif "@" in pkg_part:
        # Preserve scoped npm package names like @scope/name@1.2.3
        if pkg_part.startswith("@"):
            idx = pkg_part.rfind("@")
            if idx > pkg_part.find("/"):
                name = pkg_part[:idx]
                version = pkg_part[idx + 1 :]
        else:
            name, version = pkg_part.split("@", 1)

    name = name.strip()
    version = version.strip()
    if not name:
        return None
    return PackageVersionSpec(ecosystem=ecosystem, name=name, version=version, source=source)


def extract_sbom_packages_from_json(raw_json: Any) -> List[PackageVersionSpec]:
    """Extract PackageVersionSpec entries from CycloneDX or SPDX JSON strings/dicts."""
    if not raw_json:
        return []
    data: Any = raw_json
    if isinstance(raw_json, str):
        try:
            data = json.loads(raw_json)
        except json.JSONDecodeError:
            return []
    if not isinstance(data, Mapping):
        return []

    specs: List[PackageVersionSpec] = []
    # CycloneDX
    components = data.get("components")
    if isinstance(components, list):
        for comp in components[:200]:
            if not isinstance(comp, Mapping):
                continue
            if comp.get("purl"):
                parsed = parse_purl(str(comp["purl"]), source="cyclonedx")
                if parsed is not None:
                    specs.append(parsed)
                    continue
            name = str(comp.get("name") or "").strip()
            version = str(comp.get("version") or "").strip()
            comp_type = str(comp.get("type") or "").strip().lower()
            eco = normalize_osv_ecosystem(str(comp.get("ecosystem") or ("npm" if comp_type == "library" else "PyPI")))
            if name and version:
                specs.append(PackageVersionSpec(ecosystem=eco, name=name, version=version, source="cyclonedx"))

    # SPDX
    packages = data.get("packages")
    if isinstance(packages, list):
        for pkg in packages[:200]:
            if not isinstance(pkg, Mapping):
                continue
            ext_refs = pkg.get("externalRefs")
            found_purl = False
            if isinstance(ext_refs, list):
                for ref in ext_refs:
                    if isinstance(ref, Mapping) and str(ref.get("referenceType") or "").lower() == "purl":
                        parsed = parse_purl(str(ref.get("referenceLocator") or ""), source="spdx")
                        if parsed is not None:
                            specs.append(parsed)
                            found_purl = True
                            break
            if not found_purl:
                name = str(pkg.get("name") or "").strip()
                version = str(pkg.get("versionInfo") or "").strip()
                if name and version and version.upper() != "NOASSERTION":
                    specs.append(PackageVersionSpec(ecosystem="npm", name=name, version=version, source="spdx"))

    return dedupe_package_specs(specs)


def dedupe_package_specs(specs: Iterable[PackageVersionSpec]) -> List[PackageVersionSpec]:
    out: List[PackageVersionSpec] = []
    seen = set()
    for spec in specs:
        key = (spec.ecosystem.lower(), spec.name.lower(), spec.version)
        if key not in seen:
            seen.add(key)
            out.append(spec)
    return out


_FROM_RE = re.compile(
    r"^FROM\s+(?:--platform=\S+\s+)?([^\s]+)(?:\s+AS\s+([A-Za-z0-9._-]+))?",
    re.IGNORECASE,
)
_ARG_RE = re.compile(r"^ARG\s+([A-Za-z_][A-Za-z0-9_]*)(?:=(.*))?$", re.IGNORECASE)
_ENV_VAR_SUB_RE = re.compile(r"\$\{?([A-Za-z_][A-Za-z0-9_]*)\}?")
_PIP_PIN_RE = re.compile(r"\b([A-Za-z0-9][A-Za-z0-9._-]{0,100})==([A-Za-z0-9._+-]+)")
_NPM_PIN_RE = re.compile(r"\b((?:@[A-Za-z0-9._-]+/)?[A-Za-z0-9._-]+)@([0-9][A-Za-z0-9._-]+)")
_APK_PIN_RE = re.compile(r"\b([a-z0-9][a-z0-9._+-]{0,80})=([0-9][A-Za-z0-9._~+-]+)")


def parse_dockerfile(content: str) -> Tuple[List[str], List[PackageVersionSpec]]:
    """Extract Docker Hub base images and pinned pip/npm/apk packages from a Dockerfile."""
    if not content or not isinstance(content, str):
        return [], []

    # Join line continuations cleanly
    logical_lines: List[str] = []
    buf = ""
    for raw_line in content.splitlines():
        stripped = raw_line.strip()
        if not stripped or stripped.startswith("#"):
            if buf:
                logical_lines.append(buf.strip())
                buf = ""
            continue
        if stripped.endswith("\\"):
            buf += stripped[:-1] + " "
        else:
            buf += stripped
            logical_lines.append(buf.strip())
            buf = ""
    if buf:
        logical_lines.append(buf.strip())

    args_map: Dict[str, str] = {}
    stage_aliases = set()
    base_images: List[str] = []
    packages: List[PackageVersionSpec] = []

    for line in logical_lines:
        arg_m = _ARG_RE.match(line)
        if arg_m:
            k = arg_m.group(1)
            v = (arg_m.group(2) or "").strip().strip("'\"")
            if v:
                args_map[k] = v
            continue

        from_m = _FROM_RE.match(line)
        if from_m:
            raw_img = from_m.group(1).strip()
            alias = from_m.group(2)
            # Substitute known ARG values
            resolved_img = _ENV_VAR_SUB_RE.sub(
                lambda m: args_map.get(m.group(1), m.group(0)), raw_img
            )
            if alias:
                stage_aliases.add(alias.lower())
            if resolved_img.lower() == "scratch" or resolved_img.lower() in stage_aliases:
                continue
            if "$" in resolved_img:
                continue
            if resolved_img not in base_images:
                base_images.append(resolved_img)
            continue

        upper = line.upper()
        if upper.startswith("RUN "):
            cmd = line[4:]
            if "pip install" in cmd.lower() or "pip3 install" in cmd.lower():
                for name, ver in _PIP_PIN_RE.findall(cmd):
                    packages.append(
                        PackageVersionSpec(
                            ecosystem="PyPI",
                            name=name,
                            version=ver,
                            source="dockerfile_pip",
                        )
                    )
            if "npm install" in cmd.lower() or "npm i " in cmd.lower():
                for name, ver in _NPM_PIN_RE.findall(cmd):
                    packages.append(
                        PackageVersionSpec(
                            ecosystem="npm",
                            name=name,
                            version=ver,
                            source="dockerfile_npm",
                        )
                    )
            if "apk add" in cmd.lower():
                for name, ver in _APK_PIN_RE.findall(cmd):
                    packages.append(
                        PackageVersionSpec(
                            ecosystem="Alpine",
                            name=name,
                            version=ver,
                            source="dockerfile_apk",
                        )
                    )

    return base_images, dedupe_package_specs(packages)


def normalize_raw_images(raw: Any, default_to_samples: bool = True) -> List[str]:
    """Normalize image references from string or list input."""
    items: List[str] = []
    if isinstance(raw, str):
        items = [part.strip() for part in re.split(r"[,;\n]+", raw) if part.strip()]
    elif isinstance(raw, Iterable) and not isinstance(raw, (bytes, Mapping)):
        items = [str(x).strip() for x in raw if str(x).strip()]

    deduped: List[str] = []
    seen = set()
    for item in items:
        key = item.lower()
        if key not in seen:
            seen.add(key)
            deduped.append(item)
    if deduped:
        return deduped
    return list(DEFAULT_IMAGES) if default_to_samples else []


def normalize_raw_sbom_packages(raw: Any) -> List[PackageVersionSpec]:
    """Normalize SBOM package specs from string, list, or list of dicts."""
    specs: List[PackageVersionSpec] = []
    if isinstance(raw, str):
        parts = [part.strip() for part in re.split(r"[,;\n]+", raw) if part.strip()]
        for part in parts:
            parsed = parse_sbom_package_spec(part, source="sbom")
            if parsed is not None:
                specs.append(parsed)
    elif isinstance(raw, Iterable) and not isinstance(raw, (bytes, Mapping)):
        for item in raw:
            parsed = parse_sbom_package_spec(item, source="sbom")
            if parsed is not None:
                specs.append(parsed)
    return dedupe_package_specs(specs)


def parse_optional_budget_usd(raw: Any) -> Optional[float]:
    """Parse finite non-negative USD budget cap; treat inf/NaN/None/<=0 as unlimited."""
    if raw is None or isinstance(raw, bool):
        return None
    try:
        numeric = float(raw)
    except (TypeError, ValueError):
        return None
    if not math.isfinite(numeric) or numeric <= 0.0:
        return None
    return numeric


def _parse_bool(value: Any, default: bool) -> bool:
    if value is None:
        return default
    if isinstance(value, bool):
        return value
    if isinstance(value, (int, float)):
        return bool(value)
    text = str(value).strip().lower()
    if text in ("1", "true", "yes", "y", "on"):
        return True
    if text in ("0", "false", "no", "n", "off"):
        return False
    return default


@dataclass
class ContainerRadarConfig:
    """Normalized configuration for Docker Hub + Google OSV & CISA KEV Radar."""

    images: List[str] = field(default_factory=lambda: list(DEFAULT_IMAGES))
    dockerfile_content: str = ""
    sbom_packages: List[PackageVersionSpec] = field(default_factory=list)
    sbom_json: str = ""
    include_digest_drift_check: bool = True
    include_osv: bool = True
    include_cisa_kev: bool = True
    require_multi_arch: bool = False
    stale_days_threshold: int = 180
    min_trust_score: float = 0.0
    sort_by: str = "trust_score_desc"
    max_results: int = 25
    user_agent: str = DEFAULT_USER_AGENT
    max_budget_usd: Optional[float] = None

    @classmethod
    def from_input(
        cls,
        raw: Optional[Mapping[str, Any]],
        env_max_charge_usd: Optional[str] = None,
        env_user_agent: Optional[str] = None,
    ) -> "ContainerRadarConfig":
        data = dict(raw or {})
        dockerfile_content = str(
            data.get("dockerfileContent", data.get("dockerfile_content", "")) or ""
        )
        raw_sbom_json = data.get("sbomJson", data.get("sbom_json", ""))
        if isinstance(raw_sbom_json, Mapping):
            sbom_json = json.dumps(raw_sbom_json)
        else:
            sbom_json = str(raw_sbom_json or "")

        raw_sbom_pkgs = data.get("sbomPackages", data.get("sbom_packages"))
        if raw_sbom_pkgs is None:
            raw_sbom_pkgs = data.get("packages")
        sbom_packages = normalize_raw_sbom_packages(raw_sbom_pkgs)
        if sbom_json.strip():
            sbom_packages = dedupe_package_specs(
                list(sbom_packages) + extract_sbom_packages_from_json(sbom_json)
            )

        raw_images = data.get("images")
        if raw_images is None:
            raw_images = data.get("image") or data.get("targets")

        has_dockerfile_or_sbom = bool(dockerfile_content.strip() or sbom_packages)
        images = normalize_raw_images(
            raw_images,
            default_to_samples=(not has_dockerfile_or_sbom),
        )

        include_drift = _parse_bool(
            data.get("includeDigestDriftCheck", data.get("include_digest_drift_check")),
            True,
        )
        include_osv = _parse_bool(
            data.get("includeOsv", data.get("include_osv")),
            True,
        )
        include_kev = _parse_bool(
            data.get("includeCisaKev", data.get("include_cisa_kev")),
            True,
        )
        req_multi_arch = _parse_bool(
            data.get("requireMultiArch", data.get("require_multi_arch")),
            False,
        )

        try:
            stale_days = int(
                data.get("staleDaysThreshold", data.get("stale_days_threshold", 180)) or 180
            )
        except (TypeError, ValueError):
            stale_days = 180
        stale_days = max(30, min(730, stale_days))

        try:
            min_score = float(
                data.get("minTrustScore", data.get("min_trust_score", 0.0)) or 0.0
            )
            min_score = max(0.0, min(100.0, min_score)) if math.isfinite(min_score) else 0.0
        except (TypeError, ValueError):
            min_score = 0.0

        sort_raw = str(
            data.get("sortBy", data.get("sort_by", "trust_score_desc")) or "trust_score_desc"
        ).strip()
        sort_by = sort_raw if sort_raw in SUPPORTED_SORT_MODES else "trust_score_desc"

        try:
            max_results = int(data.get("maxResults", data.get("max_results", 25)) or 25)
        except (TypeError, ValueError):
            max_results = 25
        max_results = max(1, min(50, max_results))

        ua = sanitize_user_agent(
            data.get("userAgent") or data.get("user_agent") or env_user_agent
        )

        budget_usd = parse_optional_budget_usd(
            data.get("maxBudgetUsd", data.get("max_budget_usd"))
        )
        if budget_usd is None:
            cents_raw = data.get("maxBudgetCents", data.get("max_budget_cents"))
            if cents_raw is not None and not isinstance(cents_raw, bool):
                try:
                    cents_val = float(cents_raw)
                    if math.isfinite(cents_val) and cents_val > 0:
                        budget_usd = round(cents_val / 100.0, 6)
                except (TypeError, ValueError):
                    pass
        if budget_usd is None and env_max_charge_usd:
            budget_usd = parse_optional_budget_usd(env_max_charge_usd)

        return cls(
            images=images,
            dockerfile_content=dockerfile_content,
            sbom_packages=sbom_packages,
            sbom_json=sbom_json,
            include_digest_drift_check=include_drift,
            include_osv=include_osv,
            include_cisa_kev=include_kev,
            require_multi_arch=req_multi_arch,
            stale_days_threshold=stale_days,
            min_trust_score=min_score,
            sort_by=sort_by,
            max_results=max_results,
            user_agent=ua,
            max_budget_usd=budget_usd,
        )


@dataclass
class ContainerImageProfile:
    """Normalized Zero-PII Docker Hub, Multi-Arch, Size/Digest Drift & OSV/CISA KEV risk profile."""

    image_ref: str
    profile_kind: str = "container_image"  # container_image | sbom_audit
    namespace: str = ""
    repository: str = ""
    tag: str = ""
    pinned_digest: str = ""
    is_official_library: bool = False
    is_floating_tag: bool = False
    repo_status: str = ""
    is_private: bool = False
    is_automated: bool = False
    pull_count: int = 0
    star_count: int = 0
    repo_registered_at: str = ""
    repo_last_updated_at: str = ""
    tag_last_pushed_at: str = ""
    tag_last_pulled_at: str = ""
    freshness_days: Optional[int] = None
    freshness_tier: str = "UNKNOWN"
    tag_digest: str = ""
    latest_tag_digest: str = ""
    digest_drift_vs_latest: str = "UNKNOWN"
    compressed_size_bytes: int = 0
    compressed_size_mb: float = 0.0
    amd64_size_mb: Optional[float] = None
    arm64_size_mb: Optional[float] = None
    has_linux_amd64: bool = False
    has_linux_arm64: bool = False
    multi_arch_supported: bool = False
    architectures: List[str] = field(default_factory=list)
    arch_digests: Dict[str, str] = field(default_factory=dict)
    recent_tags_count: int = 0
    recent_tags_sample: List[str] = field(default_factory=list)
    osv_lookup_mode: str = "no_sbom_supplied"
    sbom_packages_checked: List[str] = field(default_factory=list)
    osv_vuln_count: int = 0
    osv_cve_ids: List[str] = field(default_factory=list)
    osv_severity_counts: Dict[str, int] = field(default_factory=dict)
    osv_findings: List[Dict[str, Any]] = field(default_factory=list)
    cisa_kev_count: int = 0
    cisa_kev_matches: List[Dict[str, Any]] = field(default_factory=list)
    security_trust_score: float = 0.0
    risk_score: float = 100.0
    risk_tier: str = "HIGH_RISK"
    score_breakdown: Dict[str, float] = field(default_factory=dict)
    risk_flags: List[str] = field(default_factory=list)
    source_feeds: List[str] = field(default_factory=list)
    notes: List[str] = field(default_factory=list)

    def to_dict(self) -> Dict[str, Any]:
        raw = asdict(self)
        raw["architectures_label"] = ", ".join(self.architectures)
        raw["source_feeds_label"] = ", ".join(self.source_feeds)
        raw["risk_flags_label"] = ", ".join(self.risk_flags)
        return scrub_pii_dict(raw)
