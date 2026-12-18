"""First-time authenticator enrollment without creating a Forge session."""
import getpass
import json
import re
import sys
import urllib.error
import urllib.request
import warnings

from dennis.commands.account import (
    _auth_prefix,
    _RejectAuthRedirect,
    _validate_auth_server,
)
from dennis.core.get_configuration import get_env_config
from dennis.forge.config import load_config

_SECRET = re.compile(r"^[A-Z2-7]{32}$")
_RECOVERY = re.compile(r"^[0-9a-f]{32}$")


def register_totp_command(sub):
    command = sub.add_parser("totp", help="Set up an authenticator for your Forge account")
    commands = command.add_subparsers(dest="totp_command", required=True)
    enroll = commands.add_parser("enroll", help="Enroll or resume a pending authenticator setup")
    enroll.add_argument("--server", metavar="URL", help="Forge server URL")
    enroll.add_argument("--email", required=True, help="Verified Forge account email")
    recover = commands.add_parser("recover", help="Replace an authenticator using a recovery code")
    recover.add_argument("--server", metavar="URL", help="Forge server URL")
    recover.add_argument("--email", required=True, help="Verified Forge account email")
    mode = enroll.add_mutually_exclusive_group()
    mode.add_argument("--resume", action="store_true", help="Confirm a previously started setup")
    mode.add_argument(
        "--reset-pending", action="store_true",
        help="Reset an unconfirmed setup after explicit confirmation",
    )


def _private_prompt(label):
    try:
        with warnings.catch_warnings():
            warnings.simplefilter("error", getpass.GetPassWarning)
            return getpass.getpass(label)
    except (getpass.GetPassWarning, EOFError):
        raise SystemExit("A secure terminal is required for enrollment") from None


def _post(opener, url, data, *, confirmation=False):
    request = urllib.request.Request(
        url,
        data=json.dumps(data).encode("utf-8"),
        headers={"Content-Type": "application/json"},
        method="POST",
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
    except Exception:  # noqa: BLE001 - suppress server and transport credential details
        if confirmation:
            raise SystemExit(
                "Confirmation could not be verified and may have completed. "
                "Do not restart enrollment or regenerate codes. If setup is still pending "
                "and your authenticator has the secret, use --resume; otherwise contact support."
            ) from None
        raise SystemExit(
            "Enrollment could not be started or its result could not be verified. "
            "If you already added the secret to your authenticator, use --resume; "
            "otherwise contact support."
        ) from None


def _reset_pending(opener, url, email, password):
    request = urllib.request.Request(
        url,
        data=json.dumps({"email": email, "password": password}).encode("utf-8"),
        headers={"Content-Type": "application/json"},
        method="POST",
    )
    try:
        with opener.open(request, timeout=30) as response:
            raw = response.read(16385)
            if response.status != 200 or len(raw) > 16384:
                raise ValueError("Invalid reset response")
            result = json.loads(raw)
            if not isinstance(result, dict) or result.get("reset") is not True:
                raise ValueError("Invalid reset response")
    except urllib.error.HTTPError as exc:
        if exc.code == 409:
            raise SystemExit(
                "No unconfirmed enrollment could be reset. Active authenticators "
                "require a separate recovery process."
            ) from None
        if exc.code == 429:
            raise SystemExit("Reset rate limit reached; try again later.") from None
        if exc.code in (401, 403):
            raise SystemExit("Reset was rejected; check your account credentials.") from None
        raise SystemExit(
            "Reset could not be confirmed and may have completed. Check before retrying."
        ) from None
    except Exception:  # noqa: BLE001 - suppress credential and transport details
        raise SystemExit(
            "Reset could not be confirmed and may have completed. Check before retrying."
        ) from None
    print("Unconfirmed enrollment reset. Run enrollment again to start a new setup.")


def _is_private_terminal():
    return sys.stdout.isatty()


def handle_totp_enrollment(args):
    if not _is_private_terminal():
        raise SystemExit("Enrollment requires a private interactive terminal")
    config = load_config()
    server = args.server or get_env_config().get("server") or config.get("server")
    if not server:
        raise SystemExit("Server not configured. Use --server or set DENNIS_SERVER")
    server = _validate_auth_server(server)
    prefix = _auth_prefix()
    try:
        if getattr(args, "reset_pending", False):
            print(
                "Use this only for an unconfirmed enrollment. "
                "An active authenticator requires a separate recovery process."
            )
            try:
                confirmation = input("Type RESET to continue, or press Enter to cancel: ")
            except EOFError:
                confirmation = ""
            if confirmation != "RESET":
                print("Pending enrollment reset cancelled.")
                return
            password = _private_prompt("Password: ")
            opener = urllib.request.build_opener(_RejectAuthRedirect())
            _reset_pending(opener, server + prefix + "/auth/totp/reset-pending", args.email, password)
            return
        password = _private_prompt("Password: ")
        opener = urllib.request.build_opener(_RejectAuthRedirect())
        credentials = {"email": args.email, "password": password}
        if not args.resume:
            result = _post(opener, server + prefix + "/auth/totp/enroll", credentials)
            secret = result.get("secret")
            if not isinstance(secret, str) or _SECRET.fullmatch(secret) is None:
                raise SystemExit(
                    "Enrollment response was invalid and setup may be pending. "
                    "Do not restart enrollment; contact support."
                )
            print("Add this setup key to your authenticator app:")
            print(secret, flush=True)
            print("If interrupted after adding it, run this command again with --resume.")
        code = _private_prompt("Authenticator code: ")
        if len(code) != 6 or not code.isascii() or not code.isdigit():
            raise SystemExit("Enter a six-digit authenticator code; use --resume to continue.")
        result = _post(
            opener, server + prefix + "/auth/totp/confirm",
            {**credentials, "code": code}, confirmation=True,
        )
        codes = result.get("recovery_codes")
        if (not isinstance(codes, list) or len(codes) != 10
                or any(not isinstance(item, str) or _RECOVERY.fullmatch(item) is None for item in codes)
                or len(set(codes)) != len(codes)):
            raise SystemExit(
                "Confirmation may have completed, but recovery codes could not be displayed. "
                "Do not restart enrollment or regenerate codes; contact support."
            )
        try:
            sys.stdout.write("Authenticator confirmed. Save these recovery codes securely; "
                             "they will not be shown again:\n" + "\n".join(codes) +
                             "\nWait for a fresh authenticator code before running dennis login.\n")
            sys.stdout.flush()
        except (OSError, ValueError):
            raise SystemExit(
                "Confirmation succeeded, but recovery-code display failed. "
                "Do not restart enrollment or regenerate codes; contact support."
            ) from None
    except KeyboardInterrupt:
        if getattr(args, "reset_pending", False):
            raise SystemExit(
                "Reset interrupted and may have completed. Check before retrying."
            ) from None
        raise SystemExit(
            "Enrollment interrupted. If your authenticator has the setup key and confirmation "
            "was not submitted, use --resume; otherwise contact support."
        ) from None
