"""Offline inputs: GAM CSV exports and agent-perms raw grant files."""
from __future__ import annotations

import csv
import json
import re
from dataclasses import asdict, fields
from typing import Dict, List, Optional

from .models import Grant

RAW_FORMAT = "agent-perms/grants@1"
_SPLIT = re.compile(r"[\s,;]+")


def _col(row: Dict[str, str], *names: str) -> Optional[str]:
    lower = {k.lower().strip(): v for k, v in row.items() if k}
    for n in names:
        v = lower.get(n.lower())
        if v not in (None, ""):
            return v
    return None


def from_gam_csv(path: str) -> List[Grant]:
    """Read `gam all users print tokens` output (with or without `aggregateusersby`).

    Recognized columns (case-insensitive): user / primaryEmail / userKey, clientId, displayText, scopes,
    and users (aggregate mode: emails separated by spaces, commas or semicolons, or just a count).
    Scope lists may be separated by spaces, commas, semicolons or newlines.
    """
    grants: List[Grant] = []
    with open(path, newline="", encoding="utf-8-sig") as fh:
        for row in csv.DictReader(fh):
            client_id = _col(row, "clientId", "client_id")
            if not client_id:
                continue
            name = _col(row, "displayText", "display_text", "appName") or client_id
            scopes = [s for s in _SPLIT.split(_col(row, "scopes", "scope") or "") if s]
            user = _col(row, "user", "primaryEmail", "userKey", "email")
            users: List[Optional[str]]
            if user:
                users = [user]
            else:
                agg = _col(row, "users") or ""
                emails = [u for u in _SPLIT.split(agg) if "@" in u]
                users = emails or [None]
            for u in users:
                grants.append(Grant(platform="google", app_id=client_id, app_name=name, scopes=scopes, user=u))
    return grants


def save_raw(grants: List[Grant], path: str, platforms: List[str]) -> None:
    with open(path, "w", encoding="utf-8") as fh:
        json.dump({"format": RAW_FORMAT, "platforms": platforms, "grants": [asdict(g) for g in grants]}, fh, indent=1)


def _grant(path: str, raw: Dict) -> Grant:
    known = {f.name for f in fields(Grant)}
    data = {k: v for k, v in raw.items() if k in known}
    scopes = data.get("scopes")
    if isinstance(scopes, str):
        data["scopes"] = [s for s in scopes.split() if s]
    elif isinstance(scopes, list):
        data["scopes"] = [s for s in scopes if isinstance(s, str)]
    elif scopes is None:
        data["scopes"] = []
    else:
        raise ValueError(f"{path} has a grant whose scopes field is not a list")
    try:
        return Grant(**data)
    except TypeError as e:
        raise ValueError(f"{path} has a grant that does not match the expected fields: {e}") from e


def load_raw(path: str) -> (List[Grant], List[str]):
    with open(path, encoding="utf-8") as fh:
        data = json.load(fh)
    if not isinstance(data, dict) or data.get("format") != RAW_FORMAT:
        raise ValueError(f"{path} is not an agent-perms raw grants file (expected format {RAW_FORMAT})")
    raw_grants = data.get("grants", [])
    if not isinstance(raw_grants, list):
        raise ValueError(f"{path} has an unexpected grants field")
    grants = []
    for g in raw_grants:
        if not isinstance(g, dict):
            raise ValueError(f"{path} has a grant that is not an object")
        grants.append(_grant(path, g))
    platforms = data.get("platforms", [])
    if not isinstance(platforms, list):
        platforms = []
    return grants, [str(p) for p in platforms]
