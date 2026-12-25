"""Validated configuration; public URLs never come from request headers."""
from dataclasses import dataclass, field
import base64
import binascii
import ipaddress
import logging
import os
from pathlib import Path
import re
import secrets
import stat
import tempfile
from urllib.parse import urlsplit

from argon2 import extract_parameters, Type


OPENCLAW_SEARCH_TOKEN_PATH = "/openclaw-job-configs/.openclaw-search-token"
GEMINI_CIMD_CLIENT_ID_RE = re.compile(
    r"https://accountlinking\.google\.com/clientidmetadata/user_bound_provider/(user_bound_custom-mcp-[A-Za-z0-9_-]{8,128})"
)
GEMINI_CIMD_REDIRECT_URI_RE = re.compile(
    r"https://oauth-redirect\.googleusercontent\.com/r/(user_bound_custom-mcp-[A-Za-z0-9_-]{8,128})"
)


def validate_gemini_cimd(client_id: str, redirect_uri: str) -> tuple[str, str]:
    if not client_id and not redirect_uri:
        return "", ""
    client_match = (
        GEMINI_CIMD_CLIENT_ID_RE.fullmatch(client_id)
        if isinstance(client_id, str) and len(client_id) <= 512
        else None
    )
    if not client_match:
        raise ValueError(
            "MCP_OAUTH_GEMINI_CLIENT_ID must be an exact Google accountlinking CIMD URL"
        )
    redirect_match = (
        GEMINI_CIMD_REDIRECT_URI_RE.fullmatch(redirect_uri)
        if isinstance(redirect_uri, str) and len(redirect_uri) <= 512
        else None
    )
    if not redirect_match:
        raise ValueError(
            "MCP_OAUTH_GEMINI_REDIRECT_URI must be an exact Google oauth-redirect URI"
        )
    if client_match.group(1) != redirect_match.group(1):
        raise ValueError(
            "MCP_OAUTH_GEMINI_REDIRECT_URI must match the provider ID of MCP_OAUTH_GEMINI_CLIENT_ID"
        )
    return client_id, redirect_uri


def _valid_search_token(value):
    return (
        isinstance(value, str)
        and 32 <= len(value) <= 4096
        and all(32 < ord(c) < 127 for c in value)
    )


def _read_search_token_file(path):
    """Read a regular, non-symlink token file without exposing its contents."""
    target = Path(path)
    try:
        info = target.lstat()
    except OSError:
        return None
    if not stat.S_ISREG(info.st_mode) or info.st_size > 4096:
        return None
    try:
        value = target.read_text(encoding="utf-8").strip()
    except (OSError, UnicodeError):
        return None
    return value if _valid_search_token(value) else None


def _write_search_token_atomic(target):
    """Atomically create a token file with mode 0644 and return the token.

    0644 is intentional: CK MCP runs as UID/GID 10001, while OpenClaw runs as
    1000:1000 and reads the file through the "other" bit inside the 0700
    workspace. 0600 would break the plugin unless ownership/ACL or a Docker
    secret replaces the shared-file transport.
    """
    token = secrets.token_urlsafe(32)
    try:
        descriptor, temp_name = tempfile.mkstemp(
            prefix="." + target.name + ".",
            suffix=".tmp",
            dir=str(target.parent),
        )
    except OSError:
        logging.getLogger(__name__).warning(
            "OpenClaw search endpoint disabled: token temp file could not be created"
        )
        return ""
    temporary = Path(temp_name)
    try:
        with os.fdopen(descriptor, "w", encoding="utf-8") as handle:
            handle.write(token + "\n")
            handle.flush()
            os.fsync(handle.fileno())
        os.chmod(temporary, 0o644)
        os.replace(temporary, target)
    except OSError:
        try:
            temporary.unlink()
        except OSError:
            pass
        logging.getLogger(__name__).warning(
            "OpenClaw search endpoint disabled: token file could not be written"
        )
        return ""
    return token


def resolve_openclaw_search_token(env=None):
    """Resolve the dedicated OpenClaw search token.

    Explicit environment/file configuration wins. If neither is set, a random
    token is created once in the existing rw job-configs mount, so no new
    container mount or environment variable is required on the NAS. The file is
    readable by the OpenClaw UID inside the 0700 workspace; failures never log
    or return the token value.
    """
    env = os.environ if env is None else env
    explicit = secret("OPENCLAW_SEARCH_CLIENT_TOKEN")
    if explicit:
        return explicit
    configured_path = env.get("OPENCLAW_SEARCH_TOKEN_PATH")
    explicit_path = configured_path is not None
    path = configured_path if explicit_path else OPENCLAW_SEARCH_TOKEN_PATH
    if not path:
        return ""
    target = Path(path)
    try:
        info = target.lstat()
    except FileNotFoundError:
        info = None
    except OSError:
        raise ValueError("OPENCLAW_SEARCH_TOKEN_PATH is not accessible") from None
    if info is not None:
        if not stat.S_ISREG(info.st_mode):
            raise ValueError(
                "OPENCLAW_SEARCH_TOKEN_PATH must be a regular non-symlink file"
            )
        value = _read_search_token_file(target)
        if value:
            return value
        if explicit_path:
            raise ValueError(
                "OPENCLAW_SEARCH_TOKEN_PATH must contain a valid search token"
            )
        # The default auto-provisioned file is not operator-managed. A
        # crash-truncated file is replaced atomically instead of bricking
        # CK MCP startup on every restart.
        logging.getLogger(__name__).warning(
            "OpenClaw search token file was invalid; regenerating the default file"
        )
        try:
            target.unlink()
        except OSError:
            raise ValueError(
                "OPENCLAW_SEARCH_TOKEN_PATH could not replace an invalid token file"
            ) from None
    if not target.parent.is_dir():
        if explicit_path:
            raise ValueError("OPENCLAW_SEARCH_TOKEN_PATH parent directory does not exist")
        return ""
    token = _write_search_token_atomic(target)
    if not token:
        return ""
    logging.getLogger(__name__).info(
        "OpenClaw search endpoint token provisioned in the job-configs mount"
    )
    return token


def validate_password_hash(value: str) -> str:
    """Require a complete, single Argon2id PHC hash with bounded strong parameters."""
    message = "MCP_OAUTH_PASSWORD_HASH must be one complete Argon2id hash (m>=65536, t>=3)"
    match = re.fullmatch(r"\$argon2id\$v=19\$m=\d+,t=\d+,p=\d+\$([A-Za-z0-9+/]+)\$([A-Za-z0-9+/]+)", value)
    if not match:
        raise ValueError(message)
    try:
        params = extract_parameters(value)
        decoded = [base64.b64decode(part + "=" * (-len(part) % 4), validate=True) for part in match.groups()]
    except (ValueError, binascii.Error) as exc:
        raise ValueError(message) from exc
    if (params.type != Type.ID or params.version != 19 or not 65536 <= params.memory_cost <= 262144
            or not 3 <= params.time_cost <= 10 or not 1 <= params.parallelism <= 16
            or len(decoded[0]) < 16 or len(decoded[1]) < 32):
        raise ValueError(message)
    return value


def boolean_env(name: str, default: bool) -> bool:
    value = os.environ.get(name, str(default)).strip().lower()
    if value not in ("true", "false"):
        raise ValueError(name + " must be true or false")
    return value == "true"


def secret(name: str) -> str:
    filename = os.environ.get(name + "_FILE")
    if not filename:
        return os.environ.get(name, "")
    try:
        return Path(filename).read_text(encoding="utf-8").strip()
    except OSError:
        raise OSError(name + "_FILE cannot be read") from None
    except UnicodeError:
        raise ValueError(name + "_FILE must be UTF-8") from None


def _seconds(name: str, default: int) -> int:
    try:
        return int(os.environ.get(name, str(default)))
    except ValueError:
        raise ValueError(name + " must be an integer") from None


_SEARCH_TOKEN_FORBIDDEN_SOURCES = (
    "MCP_AUTH_TOKEN",
    "OPENCLAW_GATEWAY_TOKEN",
    "EXA_API_KEY",
    "MCP_REMOTE_TOKEN",
    "WORKER_MCP_TOKEN",
    "WORKER_MCP_PRECHECK_TOKEN",
    "WORKER_MCP_ADMIN_READ_TOKEN",
    "WORKER_MCP_ADMIN_WRITE_TOKEN",
)


def validate_search_token_isolation(token: str) -> None:
    """Fail closed when the dedicated search token reuses another known secret."""
    if not token:
        return
    for name in _SEARCH_TOKEN_FORBIDDEN_SOURCES:
        try:
            other = secret(name)
        except OSError:
            continue
        if other and secrets.compare_digest(token, other):
            raise ValueError(
                f"OPENCLAW_SEARCH_CLIENT_TOKEN must differ from {name}"
            )


@dataclass(frozen=True)
class OAuthConfig:
    public_base_url: str
    username: str
    password_hash: str
    database: str = "data/oauth.sqlite3"
    access_seconds: int = 3600
    refresh_seconds: int = 63072000
    code_seconds: int = 120
    lan_host: str = "192.168.1.50"
    legacy_token: str = ""
    allow_legacy_token: bool = True
    openclaw_search_token: str = field(default="", repr=False)
    gemini_client_id: str = ""
    gemini_redirect_uri: str = ""
    gemini_allow_write: bool = False

    def __post_init__(self):
        try:
            parsed = urlsplit(self.public_base_url)
            port = parsed.port
        except ValueError:
            raise ValueError("MCP_PUBLIC_BASE_URL is invalid") from None
        if (parsed.scheme != "https" or not parsed.hostname or parsed.username
                or parsed.password or parsed.query or parsed.fragment or parsed.path):
            raise ValueError("MCP_PUBLIC_BASE_URL must be an HTTPS origin without a trailing slash")
        if port is not None and port != 443:
            raise ValueError("MCP_PUBLIC_BASE_URL must use the public HTTPS port 443")
        hostname = parsed.hostname.lower()
        if hostname == "localhost" or hostname.endswith((".localhost", ".local", ".internal")):
            raise ValueError("MCP_PUBLIC_BASE_URL must not be a local hostname")
        try:
            address = ipaddress.ip_address(hostname)
        except ValueError:
            address = None
        if address is not None and not address.is_global:
            raise ValueError("MCP_PUBLIC_BASE_URL must not be a private or loopback address")
        if not self.username or len(self.username) > 200 or any(ord(c) < 32 for c in self.username):
            raise ValueError("Set a valid MCP_OAUTH_USERNAME")
        validate_password_hash(self.password_hash)
        if not self.database or self.database == ":memory:" or self.database.startswith("file:"):
            raise ValueError("MCP_OAUTH_DATABASE must be a persistent SQLite file")
        if not (60 <= self.access_seconds <= 3600 and 60 <= self.refresh_seconds <= 63072000
                and 30 <= self.code_seconds <= 300):
            raise ValueError("Invalid OAuth token lifetime")
        if self.openclaw_search_token:
            if (not 32 <= len(self.openclaw_search_token) <= 4096
                    or any(ord(c) < 33 or ord(c) > 126 for c in self.openclaw_search_token)):
                raise ValueError(
                    "OPENCLAW_SEARCH_CLIENT_TOKEN must be 32-4096 printable, non-whitespace characters"
                )
            if self.legacy_token and secrets.compare_digest(
                self.openclaw_search_token, self.legacy_token
            ):
                raise ValueError(
                    "OPENCLAW_SEARCH_CLIENT_TOKEN must differ from MCP_AUTH_TOKEN"
                )
        validate_gemini_cimd(self.gemini_client_id, self.gemini_redirect_uri)
        if not isinstance(self.gemini_allow_write, bool):
            raise ValueError("MCP_OAUTH_GEMINI_ALLOW_WRITE must be true or false")
        if self.gemini_allow_write and not self.gemini_enabled:
            raise ValueError(
                "MCP_OAUTH_GEMINI_ALLOW_WRITE requires MCP_OAUTH_GEMINI_CLIENT_ID and MCP_OAUTH_GEMINI_REDIRECT_URI"
            )

    @property
    def gemini_enabled(self) -> bool:
        return bool(self.gemini_client_id and self.gemini_redirect_uri)

    @property
    def resource(self):
        return self.public_base_url + "/mcp"

    @classmethod
    def from_env(cls):
        search_token = resolve_openclaw_search_token()
        validate_search_token_isolation(search_token)
        return cls(
            public_base_url=os.environ.get("MCP_PUBLIC_BASE_URL", "").rstrip("/"),
            username=secret("MCP_OAUTH_USERNAME"),
            password_hash=secret("MCP_OAUTH_PASSWORD_HASH"),
            database=os.environ.get("MCP_OAUTH_DATABASE", "data/oauth.sqlite3"),
            access_seconds=_seconds("MCP_ACCESS_TOKEN_SECONDS", 3600),
            refresh_seconds=_seconds("MCP_REFRESH_TOKEN_SECONDS", 63072000),
            code_seconds=_seconds("MCP_AUTH_CODE_SECONDS", 120),
            lan_host=os.environ.get("MCP_LAN_HOST", "192.168.1.50"),
            legacy_token=secret("MCP_AUTH_TOKEN"),
            allow_legacy_token=boolean_env("MCP_ALLOW_LEGACY_TOKEN", True),
            openclaw_search_token=search_token,
            gemini_client_id=os.environ.get("MCP_OAUTH_GEMINI_CLIENT_ID", "").strip(),
            gemini_redirect_uri=os.environ.get("MCP_OAUTH_GEMINI_REDIRECT_URI", "").strip(),
            gemini_allow_write=boolean_env("MCP_OAUTH_GEMINI_ALLOW_WRITE", False),
        )
