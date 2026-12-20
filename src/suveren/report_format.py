"""Structural checks for saved modern reports, using the shipped schema without I/O to the web."""

from __future__ import annotations

import json
import re
from datetime import date, datetime
from functools import cache
from importlib.resources import files
from typing import Any

from suveren.privacy import public_page_identity
from suveren.utils import parse_target


@cache
def _schema() -> dict[str, Any]:
    data: dict[str, Any] = json.loads(
        files("suveren").joinpath("data/report.schema.json").read_text("utf-8")
    )
    return data


_TYPES = {
    dict: "object",
    list: "array",
    str: "string",
    int: "integer",
    float: "number",
    bool: "boolean",
    type(None): "null",
}


def _issue(value: Any, rule: dict[str, Any], location: str) -> str | None:
    """The subset of JSON Schema used by our bundled contract. Never echo input data."""
    if "$ref" in rule:
        rule = _schema()["$defs"][rule["$ref"].rsplit("/", 1)[1]]
    if "oneOf" in rule:
        return (
            None
            if sum(_issue(value, sub, location) is None for sub in rule["oneOf"]) == 1
            else location
        )
    if "type" in rule:
        types = rule["type"] if isinstance(rule["type"], list) else [rule["type"]]
        actual = _TYPES.get(type(value), "")
        if actual not in types and not (actual == "integer" and "number" in types):
            return location
    if ("const" in rule and value != rule["const"]) or (
        "enum" in rule and value not in rule["enum"]
    ):
        return location
    if isinstance(value, str):
        if "pattern" in rule and not re.search(rule["pattern"], value):
            return location
        try:
            if rule.get("format") == "date-time":
                parsed = datetime.fromisoformat(value)
                if "T" not in value.upper() or parsed.tzinfo is None:
                    return location
            elif rule.get("format") == "date":
                date.fromisoformat(value)
        except ValueError:
            return location
    if type(value) in {int, float} and not rule.get("minimum", value) <= value <= rule.get(
        "maximum", value
    ):
        return location
    if isinstance(value, list):
        if not rule.get("minItems", 0) <= len(value) <= rule.get("maxItems", len(value)):
            return location
        if "items" in rule:
            for i, item in enumerate(value):
                if error := _issue(item, rule["items"], f"{location}[{i}]"):
                    return error
    if isinstance(value, dict):
        for key in rule.get("required", []):
            if key not in value:
                return f"{location}.{key}"
        fields = rule.get("properties", {})
        extra = rule.get("additionalProperties", True)
        for key, item in value.items():
            if key in fields:
                if error := _issue(item, fields[key], f"{location}.{key}"):
                    return error
            elif extra is False:
                return location
            elif isinstance(extra, dict) and (error := _issue(item, extra, location)):
                return error
    return None


def format_issue(data: dict[str, Any], minor: int) -> str | None:
    """Return a known schema location on failure; arbitrary JSON keys/values stay private."""
    if problem := _issue(data, _schema(), "$"):
        return problem
    try:
        # Stored reports use the normalised hostname as a key and to reach the terminal.
        if parse_target(data["target"], domain_only=True).host != data["target"]:
            return "$.target"
    except ValueError:
        return "$.target"
    if minor >= 13:
        page = data.get("requested_page")
        if not isinstance(page, dict):
            return "$.requested_page"
        if (
            page["path"] is not None
            and public_page_identity(page["path"], None)["path"] != page["path"]
        ):
            return "$.requested_page.path"
    return None
