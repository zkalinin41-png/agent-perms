"""Loads the AI app catalog and scope risk tables, and matches apps against them."""
from __future__ import annotations

import json
import re
from functools import lru_cache
from importlib import resources
from typing import Dict, List, Optional

RISK_ORDER = ["low", "unknown", "medium", "high", "critical"]


def _load(name: str) -> Dict:
    return json.loads(resources.files("agent_perms").joinpath("data", name).read_text("utf-8"))


@lru_cache(maxsize=None)
def ai_catalog() -> Dict:
    data = _load("ai_apps.json")
    for app in data["apps"]:
        app["_re"] = [re.compile(p, re.IGNORECASE) for p in app["patterns"]]
    data["_generic"] = [re.compile(p, re.IGNORECASE) for p in data["generic_patterns"]]
    return data


def load_extra_catalog(path: str) -> None:
    """Merge a user-supplied catalog file (same format as data/ai_apps.json)."""
    try:
        with open(path, encoding="utf-8") as fh:
            extra = json.load(fh)
    except (OSError, ValueError) as e:
        raise ValueError(f"Could not read catalog {path}: {e}") from e
    if not isinstance(extra, dict):
        raise ValueError(f"Could not read catalog {path}: expected a JSON object")
    apps = extra.get("apps", [])
    if not isinstance(apps, list):
        raise ValueError(f"Could not read catalog {path}: apps must be a list")
    prepared = []
    for app in apps:
        if not isinstance(app, dict) or not app.get("name"):
            raise ValueError(f"Could not read catalog {path}: each app needs a name")
        app.setdefault("vendor", "unknown")
        app.setdefault("category", "unrecognized-ai")
        patterns = app.get("patterns") or []
        ids = app.get("ids") or []
        if not isinstance(patterns, list) or not all(isinstance(p, str) for p in patterns):
            raise ValueError(f"Could not read catalog {path}: patterns must be a list of strings")
        if not isinstance(ids, list):
            raise ValueError(f"Could not read catalog {path}: ids must be a list")
        try:
            app["_re"] = [re.compile(p, re.IGNORECASE) for p in patterns]
        except re.error as e:
            raise ValueError(f"Could not read catalog {path}: invalid pattern ({e})") from e
        app["patterns"] = patterns
        app["ids"] = ids
        prepared.append(app)
    cat = ai_catalog()
    for app in reversed(prepared):
        cat["apps"].insert(0, app)


@lru_cache(maxsize=None)
def scope_table() -> Dict:
    return _load("scopes.json")


def match_ai(app_id: str, name: str, publisher: Optional[str] = None) -> Optional[Dict]:
    """Return catalog info if this looks like an AI app or agent platform."""
    cat = ai_catalog()
    haystacks = [h for h in (name, publisher) if h]
    for entry in cat["apps"]:
        if app_id and app_id in entry.get("ids", []):
            return _hit(entry, "client-id")
    for entry in cat["apps"]:
        for rx in entry["_re"]:
            if any(rx.search(h) for h in haystacks):
                return _hit(entry, "name")
    for rx in cat["_generic"]:
        if any(rx.search(h) for h in haystacks):
            return {"name": name, "vendor": publisher or "unknown", "category": "unrecognized-ai", "match": "keyword"}
    return None


def _hit(entry: Dict, how: str) -> Dict:
    return {"name": entry["name"], "vendor": entry["vendor"], "category": entry["category"], "match": how}


def scope_info(platform: str, scope: str) -> Dict:
    table = scope_table()[platform]
    info = table.get(scope)
    if info is None and platform == "google" and not scope.startswith("http"):
        info = table.get("https://www.googleapis.com/auth/" + scope)
    if info is None:
        return {"risk": "unknown", "write": None, "description": "Not in the risk table"}
    return info


def short_scope(scope: str) -> str:
    return scope.replace("https://www.googleapis.com/auth/", "").replace("https://", "")


def max_risk(risks: List[str]) -> str:
    return max(risks, key=RISK_ORDER.index) if risks else "low"
