import re
import json
import requests
from datetime import datetime
from typing import Optional, Dict, Any, Tuple
from collections import OrderedDict
import pytz

USER_AGENT = (
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
    "(KHTML, like Gecko) Chrome/126.0.0.0 Safari/537.36"
)

BASE_HEADERS = {
    "User-Agent": USER_AGENT,
    "Accept": "application/json, text/plain, */*",
    "Accept-Language": "en-US,en;q=0.9",
    "referer": "https://claude.ai/",
    "origin": "https://claude.ai",
    "sec-ch-ua": '"Not/A)Brand";v="8", "Chromium";v="126", "Google Chrome";v="126"',
    "sec-ch-ua-mobile": "?0",
    "sec-ch-ua-platform": '"Windows"',
    "sec-fetch-site": "same-origin",
    "sec-fetch-mode": "cors",
    "sec-fetch-dest": "empty",
}


def extract_session_key(content: str) -> Optional[str]:
    if not content:
        return None


    for raw_line in content.splitlines():
        line = raw_line.strip()
        if not line:
            continue
        if line.startswith("#HttpOnly_"):
            line = line[len("#HttpOnly_"):]
        elif line.startswith("#"):
            continue
        parts = line.split("\t")
        if len(parts) >= 7 and parts[5].strip() == "sessionKey":
            return parts[6].strip()


    m = re.search(r"(?:^|[;\s])sessionKey\s*=\s*([^;\s]+)", content)
    if m:
        return m.group(1).strip()


    try:
        data = json.loads(content)
        if isinstance(data, list):
            for c in data:
                if isinstance(c, dict) and c.get("name") == "sessionKey":
                    return str(c.get("value", "")).strip()
    except Exception:
        pass

    return None


def build_session_key_header(content: str) -> str:
    key = extract_session_key(content)
    return f"sessionKey={key}" if key else ""


def detect_plan(capabilities) -> str:
    caps = [str(c).lower() for c in (capabilities or [])]
    if "raven" in caps:
        return "Team"
    if "claude_max" in caps:
        return "Max"
    if "claude_pro" in caps:
        return "Pro"
    return "Free"


class CheckerUnavailable(RuntimeError):
    pass


def probe_session_key(session_key: str) -> Tuple[str, Optional[Dict[str, Any]]]:
    if not session_key:
        return "invalid", None

    session = requests.Session()
    session.cookies.set("sessionKey", session_key, domain=".claude.ai", path="/")
    session.cookies.set("sessionKey", session_key, domain="claude.ai", path="/")

    try:
        r = session.get(
            "https://claude.ai/api/account",
            headers=BASE_HEADERS,
            timeout=15,
            allow_redirects=False,
        )
    except Exception:
        return "unknown", None

    status = r.status_code
    if status in (401, 403):
        return "invalid", None
    if status in (408, 429) or status >= 500 or 300 <= status < 400:
        return "unknown", None
    if status != 200:
        return "invalid", None

    try:
        data = r.json()
    except Exception:
        return "unknown", None
    if not isinstance(data, dict):
        return "unknown", None

    try:
        memberships = data.get("memberships", []) or []
        org_name = None
        org_role = None
        capabilities: list = []
        if memberships:
            first = memberships[0]
            org = first.get("organization", {}) or {}
            org_name = org.get("name")
            org_role = first.get("role")
            capabilities = org.get("capabilities", []) or []

        plan_label = detect_plan(capabilities)

        return "valid", {
            "name": data.get("full_name") or data.get("display_name") or "Unknown",
            "email": data.get("email_address") or "Unknown",
            "plan": plan_label,
            "plan_code": plan_label.lower(),
            "organization": org_name,
            "org_role": org_role,
            "capabilities": capabilities,
            "membership_status": "Active",
            "days_left": "N/A",
            "country": "N/A",
            "member_since": "N/A",
            "next_billing": "N/A",
            "payment_method": "N/A",
            "phone": "N/A",
            "profiles": "N/A",
            "verified": bool(data.get("email_verified", False)),
            "has_password": bool(data.get("has_password", False)),
        }
    except Exception:
        return "unknown", None


def check_session_key(session_key: str) -> Optional[Dict[str, Any]]:
    state, info = probe_session_key(session_key)
    return info if state == "valid" else None


def probe_cookie_content(content: str) -> Tuple[str, Optional[Dict[str, Any]]]:
    if not content:
        return "invalid", None
    key = extract_session_key(content)
    if not key:
        return "invalid", None
    state, info = probe_session_key(key)
    if info:
        info["session_key"] = key
        info["raw_cookies"] = content
    return state, info


def check_cookie_content(content: str) -> Tuple[Optional[str], Optional[Dict[str, Any]]]:
    state, info = probe_cookie_content(content)
    if state == "valid":
        return None, info
    if state == "unknown":
        raise CheckerUnavailable("cookie verdict unavailable (network/challenge/5xx)")
    return None, None


def check_cookie_file(file_path: str) -> Tuple[Optional[str], Optional[Dict[str, Any]]]:
    try:
        with open(file_path, "r", encoding="utf-8", errors="ignore") as f:
            content = f.read()
    except Exception:
        return None, None
    return check_cookie_content(content)


def quick_check_cookie_content(content: str) -> Tuple[bool, Optional[Dict[str, Any]]]:
    state, info = probe_cookie_content(content)
    if state == "unknown":
        raise CheckerUnavailable("cookie verdict unavailable (network/challenge/5xx)")
    return state == "valid", info


if __name__ == "__main__":
    import sys
    if len(sys.argv) > 1:
        try:
            _, info = check_cookie_file(sys.argv[1])
        except CheckerUnavailable:
            print("⚠️ Could not verify the cookie (network/challenge) – it was NOT deleted")
            raise SystemExit(2)
        if info:
            print("✅ Valid Claude session:")
            for k, v in info.items():
                if k not in ("raw_cookies", "session_key"):
                    print(f"{k}: {v}")
        else:
            print("❌ Could not authenticate cookie")
