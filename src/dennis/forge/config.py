import json
import os
import secrets
import stat

CONFIG_DIR = os.path.expanduser("~/.dennis")
CONFIG_PATH = os.path.join(CONFIG_DIR, "config.json")


def _open_config_dir(*, create=False):
    if not hasattr(os, "O_NOFOLLOW") or not hasattr(os, "O_DIRECTORY") or os.name != "posix":
        raise RuntimeError("Secure Dennis configuration requires no-follow POSIX filesystem support")
    if create:
        try:
            os.mkdir(CONFIG_DIR, 0o700)
        except FileExistsError:
            pass
    flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
    fd = os.open(CONFIG_DIR, flags)
    try:
        info = os.fstat(fd)
        if info.st_uid != os.getuid():
            raise PermissionError("Dennis configuration directory must be owned by the current user")
        if create:
            os.fchmod(fd, 0o700)
        return fd
    except BaseException:
        os.close(fd)
        raise


def ensure_config_dir():
    fd = _open_config_dir(create=True)
    os.close(fd)


def _read_config_at(directory):
    try:
        fd = os.open("config.json", os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=directory)
    except FileNotFoundError:
        return {}
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1 or info.st_uid != os.getuid():
            raise PermissionError("Unsafe Dennis configuration file")
        with os.fdopen(fd, "r", encoding="utf-8") as stream:
            fd = None
            data = json.load(stream)
        if not isinstance(data, dict):
            raise ValueError("Dennis configuration must be an object")
        return data
    finally:
        if fd is not None:
            os.close(fd)


def load_config() -> dict:
    try:
        directory = _open_config_dir()
    except FileNotFoundError:
        cfg = {}
    else:
        try:
            cfg = _read_config_at(directory)
        finally:
            os.close(directory)
    identity = cfg.get("identity")
    if not isinstance(identity, dict):
        identity = {}
    if "active" not in identity:
        identity["active"] = None
    cfg["identity"] = identity
    return cfg


DEFAULT_FORGE_UI = "https://repo.dennis-forge.com"


def get_forge_ui() -> str:
    cfg = load_config()
    return cfg.get("forge", {}).get("ui", DEFAULT_FORGE_UI).rstrip("/")


def save_config(data: dict):
    """Write a private configuration via a pinned directory and atomic replace."""
    directory = _open_config_dir(create=True)
    temporary = None
    fd = None
    try:
        current = _read_config_at(directory)
        current.update(data)
        temporary = ".config-" + secrets.token_hex(16)
        fd = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600, dir_fd=directory)
        with os.fdopen(fd, "w", encoding="utf-8") as stream:
            fd = None
            json.dump(current, stream, indent=2)
            stream.flush()
            os.fsync(stream.fileno())
        # Refuse an existing symlink or unsafe file, including a substituted one.
        _read_config_at(directory)
        os.replace(temporary, "config.json", src_dir_fd=directory, dst_dir_fd=directory)
        temporary = None
    finally:
        if fd is not None:
            os.close(fd)
        if temporary is not None:
            try:
                os.unlink(temporary, dir_fd=directory)
            except FileNotFoundError:
                pass
        os.close(directory)


def session_token_for(config: dict, server: str | None) -> str | None:
    """Use a stored session only with the server it was associated with."""
    auth = config.get("auth")
    auth = auth if isinstance(auth, dict) else {}
    token = auth.get("token")
    bound = auth.get("server")
    if not isinstance(token, str) or not token or not isinstance(bound, str) or not isinstance(server, str):
        return None
    if any(ord(c) < 33 or ord(c) > 126 for c in token) or any(c.isspace() for c in server) or "\\" in server:
        return None
    if bound.rstrip("/") != server.rstrip("/"):
        return None
    from urllib.parse import urlsplit
    try:
        parsed = urlsplit(server)
        parsed.port  # Reject invalid ports.
        if not parsed.hostname or parsed.username is not None or parsed.password is not None or parsed.query or parsed.fragment:
            return None
        if parsed.scheme == "https":
            return token
        if (parsed.scheme == "http" and auth.get("allow_insecure_localhost") is True
                and parsed.hostname.lower() in {"localhost", "127.0.0.1", "::1"}):
            return token
    except ValueError:
        return None
    return None
