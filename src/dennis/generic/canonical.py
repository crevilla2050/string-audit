"""Strict JSON parsing and explicit, compatibility-preserving hash profiles."""
import hashlib
import json
import math
from decimal import Decimal, InvalidOperation
from pathlib import Path

from dennis.core.hash import _canonical_json

MAX_INPUT_BYTES = 64 * 1024 * 1024
MAX_INTEGER_DIGITS = 4096
MAX_SAFE_INTEGER = (1 << 53) - 1
PROFILES = ('legacy-json-v1', 'rfc8785-strict-v1')


class InvalidInput(ValueError):
    """Input is malformed, ambiguous or not faithfully representable."""


class UnsupportedProfile(ValueError):
    """The requested profile is not supported."""


def _pairs(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise InvalidInput('Duplicate JSON object key')
        result[key] = value
    return result


def _int(value):
    if len(value.lstrip('-')) > MAX_INTEGER_DIGITS:
        raise InvalidInput('JSON integer exceeds digit limit')
    return int(value)


def _float(value, profile):
    try:
        number = Decimal(value)
        if profile == 'rfc8785-strict-v1' and number == number.to_integral_value() and abs(number) > MAX_SAFE_INTEGER:
            raise InvalidInput('Integer is outside the RFC 8785 safe-integer domain')
        result = float(number)
        if not number.is_finite() or not math.isfinite(result) or Decimal(repr(result)) != number:
            raise InvalidInput('JSON number cannot be represented without decimal precision loss')
        return result
    except (InvalidOperation, OverflowError) as exc:
        raise InvalidInput('Invalid JSON number') from exc


def _invalid_constant(_value):
    raise InvalidInput('Non-finite JSON number')


def _check(value, profile):
    if isinstance(value, str):
        try:
            value.encode('utf-8', errors='strict')
        except UnicodeEncodeError as exc:
            raise InvalidInput('Invalid Unicode scalar value') from exc
    elif type(value) is int and profile == 'rfc8785-strict-v1' and abs(value) > MAX_SAFE_INTEGER:
        raise InvalidInput('Integer is outside the RFC 8785 safe-integer domain')
    elif isinstance(value, list):
        for item in value:
            _check(item, profile)
    elif isinstance(value, dict):
        for key, item in value.items():
            _check(key, profile)
            _check(item, profile)


def canonicalize_with_value(raw, profile):
    if profile not in PROFILES:
        raise UnsupportedProfile('Unsupported canonicalization profile')
    if len(raw) > MAX_INPUT_BYTES:
        raise InvalidInput('JSON input exceeds size limit')
    try:
        from dennis.generic.opaque import _bounded_structure
        _bounded_structure(raw, max_tokens=4000000, max_depth=64)
        value = json.loads(raw.decode('utf-8', 'strict'), object_pairs_hook=_pairs,
                           parse_int=_int, parse_float=lambda value: _float(value, profile), parse_constant=_invalid_constant)
        _check(value, profile)
        if profile == 'legacy-json-v1':
            canonical = _canonical_json(value)
        else:
            import rfc8785
            canonical = rfc8785.dumps(value)
    except InvalidInput:
        raise
    except (UnicodeError, ValueError, TypeError, RecursionError, OverflowError) as exc:
        raise InvalidInput('Malformed or unsupported JSON') from exc
    # The legacy serializer retains the parsed JSON value's numeric types.
    # RFC canonicalization can change them (e.g. 1.0 -> 1), so recover the
    # canonical representation there to match the established CLI semantics.
    if profile == 'rfc8785-strict-v1':
        value = json.loads(canonical)
    return value, canonical


def canonicalize(raw, profile):
    return canonicalize_with_value(raw, profile)[1]


def hash_file(path, profile):
    with Path(path).open('rb') as stream:
        raw = stream.read(MAX_INPUT_BYTES + 1)
    canonical = canonicalize(raw, profile)
    return canonical, hashlib.sha256(canonical).hexdigest()
