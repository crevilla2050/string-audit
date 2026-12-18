import os
import urllib.request

from dennis.forge.config import load_config, session_token_for
from dennis.commands.account import _RejectAuthRedirect


def publish_artifact(path: str):
    if not os.path.exists(path):
        raise Exception("Artifact not found")

    config = load_config()
    server = config.get("server")
    token = session_token_for(config, server)

    if not server:
        raise Exception("No server configured")

    if not token:
        raise Exception("Not authenticated")

    with open(path, "rb") as f:
        data = f.read()

    req = urllib.request.Request(
        f"{server}/artifacts/upload",
        method="POST",
        data=data,
        headers={
            "Authorization": f"Bearer {token}",
            "Content-Type": "application/octet-stream"
        }
    )

    try:
        with urllib.request.build_opener(_RejectAuthRedirect()).open(req, timeout=30) as response:
            if not 200 <= response.status < 300:
                raise ValueError("request rejected")
    except Exception:
        raise SystemExit("Artifact publication failed") from None