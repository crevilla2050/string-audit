"""
Forge account lifecycle commands.

Owns:
    - user create
    - user verify
    - login
    - logout

This module manages authentication and Forge account state.
Cryptographic identities belong to commands.identity.
"""

import base64
import binascii
import getpass
import json
import sys
import urllib.error
import urllib.request
import warnings
from urllib.parse import urlsplit

import requests

from dennis.core.get_configuration import get_env_config
from dennis.forge.config import load_config, save_config


# user create
def register_account_commands(sub):
    user_cmd = sub.add_parser("user", help="User management")
    user_sub = user_cmd.add_subparsers(dest="user_command")
    user_sub.required = True
    user_create = user_sub.add_parser("create", help="Create a new user")
    user_create.add_argument("email")

    # user verify
    user_verify = user_sub.add_parser("verify", help="Verify user email")
    user_verify.add_argument("--token-stdin", action="store_true", help="Read verification code from standard input")
    
    login_cmd = sub.add_parser("login", help="Authenticate with Dennis The Forge")

    login_cmd.add_argument(
        "--server",
        metavar="URL",
        help="Forge server URL (overrides configuration)"
    )

    login_cmd.add_argument("--email", required=True)
    login_cmd.add_argument("--token", help="Deprecated and rejected: use --token-stdin")
    login_cmd.add_argument("--token-stdin", action="store_true", help="Read an existing token from standard input")
    login_cmd.add_argument("--allow-insecure-localhost", action="store_true", help="Allow HTTP only for localhost or loopback during development")

    logout_cmd = sub.add_parser("logout", help="Clear stored authentication")

    from dennis.commands.totp_enrollment import register_totp_command
    register_totp_command(sub)


def mask_token(token: str) -> str:
    """Show a fixed mask without revealing a complete short token."""
    if len(token) <= 8:
        return "****************"
    return token[:4] + "****************" + token[-4:]


def _validate_auth_server(server: str, allow_local: bool = False) -> str:
    try:
        parsed = urlsplit(server)
        _ = parsed.port
    except (TypeError, ValueError):
        raise SystemExit("Invalid authentication server URL") from None
    if (not parsed.hostname or parsed.username is not None or parsed.password is not None
            or parsed.query or parsed.fragment or any(c.isspace() for c in server)
            or "\\" in server):
        raise SystemExit("Invalid authentication server URL")
    if parsed.scheme != "https":
        if not (parsed.scheme == "http" and allow_local and parsed.hostname.lower() in
                {"localhost", "127.0.0.1", "::1"}):
            raise SystemExit("Authentication requires HTTPS; local HTTP requires --allow-insecure-localhost")
    return server.rstrip("/")


class _RejectAuthRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def _require_mfa_token(token):
    """Check JWT claims; Tessa remains the signature authority."""
    try:
        if not isinstance(token, str) or len(token) > 16384:
            raise ValueError()
        parts = token.split(".")
        if len(parts) != 3:
            raise ValueError()
        payload = json.loads(base64.urlsafe_b64decode(parts[1] + "=" * (-len(parts[1]) % 4)))
        if not isinstance(payload, dict) or payload.get("mfa") is not True or payload.get("is_guest") is not False:
            raise ValueError()
    except (ValueError, TypeError, binascii.Error, UnicodeDecodeError):
        raise SystemExit("Login failed: server did not provide a two-factor session") from None


def _auth_prefix():
    prefix = get_env_config().get("api_prefix") or "/api"
    if not prefix.startswith("/") or prefix.startswith("//") or any(c in prefix for c in "?#\\"):
        raise SystemExit("Invalid authentication API prefix")
    return prefix


def _secure_credential_prompt(label):
    try:
        with warnings.catch_warnings():
            warnings.simplefilter("error", getpass.GetPassWarning)
            return getpass.getpass(label)
    except (getpass.GetPassWarning, EOFError, KeyboardInterrupt):
        raise SystemExit("A secure terminal is required for credentials") from None


def handle_login(args):
    env_cfg = get_env_config()
    cfg = load_config()
    server = getattr(args, "server", None) or env_cfg.get("server") or cfg.get("server")
    if not server:
        raise SystemExit("Server not configured. Use --server or set DENNIS_SERVER")
    server = _validate_auth_server(server, getattr(args, "allow_insecure_localhost", False))
    if getattr(args, "token", None):
        raise SystemExit("--token is unsafe and no longer accepted; use --token-stdin")
    if getattr(args, "token_stdin", False):
        token = sys.stdin.readline(16385).strip()
        if not token or len(token) > 16384:
            raise SystemExit("Invalid token input")
        _require_mfa_token(token)
        req = urllib.request.Request(server + _auth_prefix() + "/auth/me", method="GET",
                                     headers={"Authorization": "Bearer " + token})
        try:
            with urllib.request.build_opener(_RejectAuthRedirect()).open(req, timeout=30) as resp:
                if resp.status != 200:
                    raise ValueError("Invalid session")
        except Exception:  # noqa: BLE001 - never expose transport or credential details
            raise SystemExit("Token validation failed; credentials were not saved") from None
    else:
        password = _secure_credential_prompt("Password: ")
        code = _secure_credential_prompt("Authenticator code: ")
        if len(code) != 6 or not code.isascii() or not code.isdigit():
            raise SystemExit("Enter a six-digit authenticator code")
        payload = json.dumps({"email": args.email, "password": password, "totp_code": code}).encode("utf-8")
        req = urllib.request.Request(server + _auth_prefix() + "/auth/login", data=payload, method="POST",
                                     headers={"Content-Type": "application/json"})
        try:
            opener = urllib.request.build_opener(_RejectAuthRedirect())
            with opener.open(req, timeout=30) as resp:
                raw = resp.read(16385)
                if resp.status != 200 or len(raw) > 16384:
                    raise ValueError("Invalid authentication response")
                result = json.loads(raw)
        except urllib.error.HTTPError as exc:
            if exc.code == 429:
                raise SystemExit("Login rate limit reached; try again later") from None
            raise SystemExit("Login failed: credentials or authenticator code were rejected") from None
        except Exception:  # noqa: BLE001 - never expose transport or credential details
            raise SystemExit("Login failed: authentication service unavailable or rejected the request") from None
        token = result.get("access_token") if isinstance(result, dict) else None
        if not isinstance(token, str) or not token:
            raise SystemExit("Login failed: no token returned")
        _require_mfa_token(token)
    cfg["server"] = server
    auth = cfg.get("auth")
    if not isinstance(auth, dict):
        auth = {}
    auth.update({"token": token, "server": server, "email": args.email,
                 "allow_insecure_localhost": bool(getattr(args, "allow_insecure_localhost", False))})
    cfg["auth"] = auth
    save_config(cfg)
    if getattr(args, "token_stdin", False):
        print("✔ Two-factor session validated and stored")
    else:
        print("✔ Logged in successfully")
        print("✔ Session token issued")
    print("Token: " + mask_token(token))


def handle_logout(args):
    from dennis.forge.config import session_token_for
    config = load_config()
    auth = config.get("auth") if isinstance(config.get("auth"), dict) else {}
    server = auth.get("server") or config.get("server")
    token = session_token_for(config, server)
    revoked = False
    offline = bool(getattr(args, "offline_mode", False))
    if not offline and token:
        try:
            server = _validate_auth_server(server, auth.get("allow_insecure_localhost") is True)
            prefix = get_env_config().get("api_prefix") or "/api"
            if not prefix.startswith("/") or prefix.startswith("//") or any(c in prefix for c in "?#\\"):
                raise ValueError("Invalid API prefix")
            req = urllib.request.Request(server + prefix + "/auth/logout", data=b"", method="POST",
                                         headers={"Authorization": "Bearer " + token})
            with urllib.request.build_opener(_RejectAuthRedirect()).open(req, timeout=10) as response:
                data = response.read(16385)
                result = json.loads(data) if len(data) <= 16384 else None
                revoked = response.status == 200 and isinstance(result, dict) and result.get("revoked") is True
        except Exception:
            revoked = False
    config["auth"] = {}
    config["token"] = None
    save_config(config)
    if revoked:
        print("✔ Remote session revoked")
        print("✔ Local credentials cleared")
        print("✔ Logged out successfully")
    elif offline or not token:
        print("✔ Local credentials cleared; remote session was not revoked")
    else:
        print("✔ Local credentials cleared")
        print("⚠ Remote session revocation could not be confirmed")

def handle_user(args):

    env_cfg = get_env_config()
    api_prefix = env_cfg.get("api_prefix") or "/api"
    server = (
        getattr(args, "server", None)
        or env_cfg.get("server")
        or load_config().get("server")
    )

    if server:
        server = _validate_auth_server(server)
    if not api_prefix.startswith("/") or api_prefix.startswith("//") or any(c in api_prefix for c in "?#\\"):
        raise SystemExit("Invalid authentication API prefix")

    if args.user_command == "create":

        if not server:
            raise SystemExit("Server not configured. Use --server or set DENNIS_SERVER")

        url = f"{server.rstrip('/')}{api_prefix}/auth/register"
        password = _secure_credential_prompt("Password: ")
        try:
            resp = requests.post(url, json={"email": args.email, "password": password},
                                 headers={"Content-Type": "application/json"},
                                 allow_redirects=False, timeout=30)
            if resp.status_code != 200:
                raise ValueError("registration rejected")
            data = resp.json()
            if (not isinstance(data, dict) or data.get("success") is not True
                    or data.get("verification_required") is not True
                    or data.get("delivery") not in {"sent", "failed"}):
                raise ValueError("invalid registration response")
        except Exception:
            raise SystemExit("Registration failed or could not be verified") from None
        print("✔ Registration accepted; email verification is required." if data["delivery"] == "sent" else "Registration accepted, but the verification email could not be sent. Request a new email.")

    elif args.user_command == "verify":

        if not server:
            raise SystemExit("Server not configured")

        code = sys.stdin.readline(1025).strip() if getattr(args, "token_stdin", False) else _secure_credential_prompt("Verification code: ")
        if not code or len(code) > 128:
            raise SystemExit("Verification failed")
        url = f"{server.rstrip('/')}{api_prefix}/auth/verify"
        try:
            resp = requests.post(url, json={"code": code}, allow_redirects=False, timeout=30)
            if resp.status_code != 200 or resp.json() != {"verified": True}:
                raise ValueError()
        except Exception:
            raise SystemExit("Verification request failed") from None
        print("✔ Email verified successfully")
