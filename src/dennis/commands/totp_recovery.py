"""Restricted authenticator recovery; grants and credentials stay in memory."""
import json
import re
import sys
import urllib.error
import urllib.request

from dennis.commands.account import (
    _auth_prefix,
    _RejectAuthRedirect,
    _validate_auth_server,
)
from dennis.commands.totp_enrollment import (
    _RECOVERY,
    _SECRET,
    _is_private_terminal,
    _private_prompt,
)
from dennis.core.get_configuration import get_env_config
from dennis.forge.config import load_config

_GRANT = re.compile(r"^[0-9a-f]{64}$")


def _request(opener, url, body, *, completion=False):
    request = urllib.request.Request(
        url, data=json.dumps(body).encode("utf-8"),
        headers={"Content-Type": "application/json"}, method="POST",
    )
    try:
        with opener.open(request, timeout=30) as response:
            raw = response.read(16385)
            if response.status != 200 or len(raw) > 16384:
                raise ValueError("Invalid response")
            result = json.loads(raw)
            if not isinstance(result, dict):
                raise TypeError("Invalid response")
            return result
    except urllib.error.HTTPError as exc:
        if exc.code == 429:
            raise SystemExit("Recovery rate limit reached; wait before contacting support.") from None
        if exc.code in (401, 403, 409, 422):
            raise SystemExit("Recovery was rejected or the grant expired. Contact support; do not restart automatically.") from None
        if completion:
            raise SystemExit("Recovery completion may have succeeded. Do not retry or regenerate codes; contact support.") from None
        raise SystemExit("Recovery could not be verified. Do not restart automatically; contact support.") from None
    except Exception:  # noqa: BLE001 - never disclose transport or credential details
        if completion:
            raise SystemExit("Recovery completion may have succeeded. Do not retry or regenerate codes; contact support.") from None
        raise SystemExit("Recovery could not be verified. Do not restart automatically; contact support.") from None


def handle_totp_recovery(args):
    if not _is_private_terminal():
        raise SystemExit("Recovery requires a private interactive terminal")
    config = load_config()
    server = args.server or get_env_config().get("server") or config.get("server")
    if not server:
        raise SystemExit("Server not configured. Use --server or set DENNIS_SERVER")
    base = _validate_auth_server(server) + _auth_prefix() + "/auth/totp/recovery/"
    completion_started = False
    try:
        password = _private_prompt("Password: ")
        recovery_code = _private_prompt("Recovery code: ")
        if _RECOVERY.fullmatch(recovery_code) is None:
            raise SystemExit("Enter a valid recovery code.")
        opener = urllib.request.build_opener(_RejectAuthRedirect())
        credentials = {"email": args.email, "password": password}
        result = _request(opener, base + "begin", {**credentials, "recovery_code": recovery_code})
        grant = result.get("grant")
        if not isinstance(grant, str) or _GRANT.fullmatch(grant) is None:
            raise SystemExit("Recovery may have started but could not be verified. Contact support.")
        data = {**credentials, "grant": grant}
        result = _request(opener, base + "enroll", data)
        secret = result.get("secret")
        if not isinstance(secret, str) or _SECRET.fullmatch(secret) is None:
            raise SystemExit("Replacement enrollment may have started. Contact support; do not restart automatically.")
        print("Add this replacement setup key to your authenticator app:")
        print(secret, flush=True)
        code = _private_prompt("Replacement authenticator code: ")
        if len(code) != 6 or not code.isascii() or not code.isdigit():
            raise SystemExit("Invalid authenticator code. Recovery remains restricted; contact support.")
        result = _request(opener, base + "confirm", {**data, "code": code})
        if result.get("confirmed") is not True or result.get("recovery_active") is not True:
            raise SystemExit("Replacement confirmation could not be verified. Contact support.")
        completion_started = True
        result = _request(opener, base + "complete", data, completion=True)
        codes = result.get("recovery_codes")
        if (not isinstance(codes, list) or len(codes) != 10
                or any(not isinstance(item, str) or _RECOVERY.fullmatch(item) is None for item in codes)
                or len(set(codes)) != 10):
            raise SystemExit("Recovery may have completed, but codes could not be displayed. Do not retry; contact support.")
        try:
            sys.stdout.write("Recovery complete. Save these codes securely; they will not be shown again:\n"
                             + "\n".join(codes) + "\n")
            sys.stdout.flush()
        except (OSError, ValueError):
            raise SystemExit("Recovery completed, but code display failed. Do not retry; contact support.") from None
    except KeyboardInterrupt:
        if completion_started:
            raise SystemExit("Recovery completion may have succeeded. Do not retry; contact support.") from None
        raise SystemExit("Recovery interrupted and may remain restricted. Do not restart automatically; contact support.") from None
