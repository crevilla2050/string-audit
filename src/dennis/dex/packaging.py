"""DEX v2 packaging profiles."""

import hashlib
import json
import re
import unicodedata
from pathlib import Path, PurePosixPath


PACKAGING_PATH = "meta/packaging.json"
PACKAGING_VERSION = 1
PROFILES = frozenset({"dex", "bdex"})

_SHA256 = re.compile(r"^[0-9a-f]{64}$")


def profile_for_output(output_path):
    """Select the packaging profile from the destination extension."""
    profile = Path(output_path).suffix.lower().lstrip(".")

    if profile not in PROFILES:
        raise ValueError(
            "Output must have a .dex or .bdex extension"
        )

    return profile


def validate_relative_path(value):
    """Require a portable, canonical relative file path."""
    if (
        not isinstance(value, str)
        or not value
        or "\\" in value
        or "\x00" in value
        or ":" in value
    ):
        raise ValueError("Invalid external file path")

    path = PurePosixPath(value)

    if (
        path.is_absolute()
        or any(part in ("", ".", "..") for part in value.split("/"))
        or path.as_posix() != value
    ):
        raise ValueError("Noncanonical external file path")

    return value


def external_file_entry(relative_path, captured_file):
    """Describe a captured binary without embedding its contents."""
    relative_path = validate_relative_path(relative_path)

    digest = hashlib.sha256()
    size = 0

    with Path(captured_file).open("rb") as source:
        for block in iter(
            lambda: source.read(1024 * 1024), b""
        ):
            digest.update(block)
            size += len(block)

    return {
        "path": relative_path,
        "size": size,
        "sha256": digest.hexdigest(),
    }


def validate_packaging(document):
    """Validate the structure of packaging metadata."""
    if (
        not isinstance(document, dict)
        or set(document) != {
            "version", "profile", "external_files"
        }
        or type(document["version"]) is not int
        or document["version"] != PACKAGING_VERSION
        or not isinstance(document["profile"], str)
        or document["profile"] not in PROFILES
        or not isinstance(document["external_files"], list)
    ):
        raise ValueError("Invalid packaging descriptor")

    if (
        document["profile"] == "bdex"
        and document["external_files"]
    ):
        raise ValueError(
            "BDEX cannot declare external file dependencies"
        )

    seen = set()
    paths = []

    for entry in document["external_files"]:
        if (
            not isinstance(entry, dict)
            or set(entry) != {"path", "size", "sha256"}
        ):
            raise ValueError("Invalid external file descriptor")

        path = validate_relative_path(entry["path"])
        normalized = unicodedata.normalize("NFC", path)

        if normalized in seen:
            raise ValueError("Duplicate external file path")

        if (
            type(entry["size"]) is not int
            or entry["size"] < 0
            or not isinstance(entry["sha256"], str)
            or not _SHA256.fullmatch(entry["sha256"])
        ):
            raise ValueError("Invalid external file metadata")

        seen.add(normalized)
        paths.append(path)

    if paths != sorted(paths):
        raise ValueError("Noncanonical external file ordering")

    return document


def build_packaging(profile, external_files=()):
    """Build deterministic packaging metadata."""
    document = {
        "version": PACKAGING_VERSION,
        "profile": profile,
        "external_files": sorted(
            external_files, key=lambda entry: entry["path"]
        ),
    }

    return validate_packaging(document)


def encode_packaging(document):
    """Serialize the validated descriptor deterministically."""
    return json.dumps(
        validate_packaging(document),
        ensure_ascii=False,
        sort_keys=True,
        separators=(",", ":"),
    ).encode("utf-8")


def is_binary_payload(source, relative_path):
    """Classify captured content without transforming its bytes."""
    import codecs
    import io

    if PurePosixPath(relative_path).suffix.lower() in (
        ".dex", ".bdex"
    ):
        return True

    decoder = codecs.getincrementaldecoder("utf-8")(
        errors="strict"
    )

    controls = re.compile(
        rb"[\x00-\x06\x0e-\x1a\x1c-\x1f\x7f]"
    )

    stream = (
        io.BytesIO(source)
        if isinstance(source, bytes)
        else Path(source).open("rb")
    )

    with stream:
        try:
            for block in iter(
                lambda: stream.read(1024 * 1024), b""
            ):
                if controls.search(block):
                    return True

                decoder.decode(block, final=False)

            decoder.decode(b"", final=True)

        except UnicodeDecodeError:
            return True

    return False


def external_inventory(members):
    """Return external path-to-hash references from verified members."""
    source = members.get(PACKAGING_PATH)

    if source is None:
        return {}

    if isinstance(source, bytes):
        data = source
    else:
        with Path(source).open("rb") as stream:
            data = stream.read(16 * 1024**2 + 1)

    if len(data) > 16 * 1024**2:
        raise ValueError("Packaging metadata too large")

    document = validate_packaging(json.loads(data))

    return {
        entry["path"]: entry["sha256"]
        for entry in document["external_files"]
    }
