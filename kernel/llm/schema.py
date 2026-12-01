"""Local validation of structured LLM output (zero dependencies).

The kernel never trusts vendor-side schema enforcement: Groq's strict mode rejected 50-75 % of gpt-oss samples
(Dec 1) and other vendors only *prompt* for the schema. The router therefore validates every structured response
against the request's schema itself and re-asks on violation (SCHEMA_INVALID).

Supported subset (what WARDEN's flat tool and forger schemas use): ``type`` object / string / integer / number
/ boolean / array / null (or a list of those), ``properties``, ``required``, ``additionalProperties: false``,
``enum``, ``items``, ``maxLength``, ``minimum`` / ``maximum``. An unsupported keyword raises ``ValueError`` at
validation time rather than being silently ignored.
"""

from __future__ import annotations

import json
from collections.abc import Mapping
from typing import Any

MAX_DEPTH = 16
_KNOWN = frozenset({"type", "properties", "required", "additionalProperties", "enum", "items", "maxLength",
                    "minimum", "maximum", "description", "title"})


def _type_ok(t: str, v: Any) -> bool:
    match t:
        case "object":
            return isinstance(v, dict)
        case "array":
            return isinstance(v, list)
        case "string":
            return isinstance(v, str)
        case "integer":
            return isinstance(v, int) and not isinstance(v, bool)
        case "number":
            return isinstance(v, int | float) and not isinstance(v, bool)
        case "boolean":
            return isinstance(v, bool)
        case "null":
            return v is None
    raise ValueError(f"unsupported schema type {t!r}")


def check(schema: Mapping[str, Any], value: Any, path: str = "$", depth: int = 0) -> str | None:
    """First violation as a short message, or None if ``value`` conforms."""
    if depth > MAX_DEPTH:
        return f"{path}: nesting deeper than {MAX_DEPTH}"
    unknown = set(schema) - _KNOWN
    if unknown:
        raise ValueError(f"unsupported schema keywords {sorted(unknown)}")
    types = schema.get("type")
    if types is not None:
        tl = [types] if isinstance(types, str) else list(types)
        if not any(_type_ok(t, value) for t in tl):
            return f"{path}: expected {'/'.join(tl)}, got {type(value).__name__}"
    if "enum" in schema and value not in schema["enum"]:
        return f"{path}: value not in enum"
    if isinstance(value, str) and "maxLength" in schema and len(value) > int(schema["maxLength"]):
        return f"{path}: longer than {schema['maxLength']}"
    if isinstance(value, int | float) and not isinstance(value, bool):
        if "minimum" in schema and value < schema["minimum"]:
            return f"{path}: below minimum {schema['minimum']}"
        if "maximum" in schema and value > schema["maximum"]:
            return f"{path}: above maximum {schema['maximum']}"
    if isinstance(value, dict):
        props: Mapping[str, Any] = schema.get("properties", {})
        for k in schema.get("required", []):
            if k not in value:
                return f"{path}: missing required property {k!r}"
        if schema.get("additionalProperties") is False:
            extra = sorted(set(value) - set(props))
            if extra:
                return f"{path}: unexpected properties {extra[:5]}"
        for k, sub in props.items():
            if k in value:
                err = check(sub, value[k], f"{path}.{k}", depth + 1)
                if err:
                    return err
    if isinstance(value, list) and "items" in schema:
        for i, item in enumerate(value):
            err = check(schema["items"], item, f"{path}[{i}]", depth + 1)
            if err:
                return err
    return None


def check_text(schema: Mapping[str, Any], text: str) -> str | None:
    """Parse ``text`` as one JSON document and validate it; tolerate a surrounding ```json fence only."""
    body = text.strip()
    if body.startswith("```"):
        body = body.removeprefix("```json").removeprefix("```").removesuffix("```").strip()
    try:
        value = json.loads(body)
    except json.JSONDecodeError as exc:
        return f"not valid JSON: {exc.msg}"
    return check(schema, value)


def extract(text: str) -> Any:
    """The JSON value of a response that passed ``check_text``."""
    body = text.strip()
    if body.startswith("```"):
        body = body.removeprefix("```json").removeprefix("```").removesuffix("```").strip()
    return json.loads(body)
