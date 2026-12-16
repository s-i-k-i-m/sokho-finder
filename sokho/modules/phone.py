"""Phone OSINT module: telecom metadata (with built-in fallback), messaging links, and Ignorant support."""

from __future__ import annotations

import re
import shutil
import subprocess
from typing import Any
from urllib.parse import quote

COUNTRY_PREFIXES: dict[str, tuple[str, str]] = {
    "1": ("US / Canada", "America/New_York"),
    "7": ("Russia / Kazakhstan", "Europe/Moscow"),
    "20": ("Egypt", "Africa/Cairo"),
    "33": ("France", "Europe/Paris"),
    "44": ("United Kingdom", "Europe/London"),
    "49": ("Germany", "Europe/Berlin"),
    "90": ("Turkey", "Europe/Istanbul"),
    "91": ("India", "Asia/Kolkata"),
    "98": ("Iran", "Asia/Tehran"),
    "86": ("China", "Asia/Shanghai"),
    "971": ("United Arab Emirates", "Asia/Dubai"),
    "966": ("Saudi Arabia", "Asia/Riyadh"),
}

IRAN_PREFIX_CARRIERS: dict[str, str] = {
    "910": "Hamrah-e-Aval (MCI)",
    "911": "Hamrah-e-Aval (MCI)",
    "912": "Hamrah-e-Aval (MCI)",
    "913": "Hamrah-e-Aval (MCI)",
    "914": "Hamrah-e-Aval (MCI)",
    "915": "Hamrah-e-Aval (MCI)",
    "916": "Hamrah-e-Aval (MCI)",
    "917": "Hamrah-e-Aval (MCI)",
    "918": "Hamrah-e-Aval (MCI)",
    "919": "Hamrah-e-Aval (MCI)",
    "990": "Hamrah-e-Aval (MCI)",
    "991": "Hamrah-e-Aval (MCI)",
    "992": "Hamrah-e-Aval (MCI)",
    "993": "Hamrah-e-Aval (MCI)",
    "994": "Hamrah-e-Aval (MCI)",
    "901": "Irancell (MTN)",
    "902": "Irancell (MTN)",
    "903": "Irancell (MTN)",
    "904": "Irancell (MTN)",
    "905": "Irancell (MTN)",
    "930": "Irancell (MTN)",
    "933": "Irancell (MTN)",
    "935": "Irancell (MTN)",
    "936": "Irancell (MTN)",
    "937": "Irancell (MTN)",
    "938": "Irancell (MTN)",
    "939": "Irancell (MTN)",
    "920": "RighTel",
    "921": "RighTel",
    "922": "RighTel",
    "923": "RighTel",
    "998": "Shatel Mobile",
}

LINE_TYPE_LABELS = {
    0: "FIXED_LINE",
    1: "MOBILE",
    2: "FIXED_LINE_OR_MOBILE",
    3: "TOLL_FREE",
    4: "PREMIUM_RATE",
    5: "SHARED_COST",
    6: "VOIP",
    7: "PERSONAL_NUMBER",
    8: "PAGER",
    9: "UAN",
    10: "VOICEMAIL",
    99: "UNKNOWN",
}


def _fallback_parse(number: str) -> dict[str, Any]:
    """Built-in fallback parser when phonenumbers is not installed."""
    digits = re.sub(r"\D", "", number)
    if number.strip().startswith("09") and len(digits) == 11:
        digits = "98" + digits[1:]
    e164 = f"+{digits}" if digits else number

    country = "-"
    tzs: list[str] = []
    carrier_name = "-"
    line_type = "UNKNOWN"
    matched_prefix = ""

    for pref in sorted(COUNTRY_PREFIXES.keys(), key=len, reverse=True):
        if digits.startswith(pref):
            country, tz = COUNTRY_PREFIXES[pref]
            tzs = [tz]
            matched_prefix = pref
            break

    if matched_prefix == "98":
        national = digits[2:]
        if len(national) == 10 and national.startswith("9"):
            line_type = "MOBILE"
            carrier_name = IRAN_PREFIX_CARRIERS.get(national[:3], "Iran Mobile Operator")
        elif len(national) >= 8:
            line_type = "FIXED_LINE"

    valid = 8 <= len(digits) <= 15
    return {
        "valid": valid,
        "e164": e164,
        "international": e164,
        "national": digits[len(matched_prefix):] if matched_prefix else digits,
        "country": country,
        "carrier": carrier_name,
        "line_type": line_type,
        "timezones": tzs,
        "engine": "builtin-fallback",
    }


def _build_messaging_links(e164: str) -> dict[str, str]:
    digits = re.sub(r"\D", "", e164)
    if not digits:
        return {}
    return {
        "whatsapp": f"https://wa.me/{digits}",
        "telegram": f"https://t.me/+{digits}",
        "viber": f"viber://chat?number={quote('+' + digits)}",
        "google_dork": f"https://www.google.com/search?q={quote(f'\"{e164}\" OR \"{digits}\"')}",
    }


def run_phone_osint(number: str, scan_social: bool = False) -> dict[str, Any]:
    """Analyze a phone number for carrier/region metadata, messaging links, and optional Ignorant scan."""
    result: dict[str, Any] = {
        "input": number,
        "valid": False,
        "e164": None,
        "international": None,
        "national": None,
        "country": None,
        "carrier": None,
        "line_type": None,
        "timezones": [],
        "messaging_links": {},
        "social": {},
    }

    try:
        import phonenumbers
        from phonenumbers import carrier, geocoder, timezone as pn_timezone

        parsed = phonenumbers.parse(number, None)
        e164 = phonenumbers.format_number(parsed, phonenumbers.PhoneNumberFormat.E164)
        ltype_code = int(phonenumbers.number_type(parsed))
        result.update(
            {
                "valid": phonenumbers.is_valid_number(parsed),
                "possible": phonenumbers.is_possible_number(parsed),
                "e164": e164,
                "international": phonenumbers.format_number(
                    parsed, phonenumbers.PhoneNumberFormat.INTERNATIONAL
                ),
                "national": phonenumbers.format_number(
                    parsed, phonenumbers.PhoneNumberFormat.NATIONAL
                ),
                "country": geocoder.description_for_number(parsed, "en") or "-",
                "carrier": carrier.name_for_number(parsed, "en") or "-",
                "timezones": list(pn_timezone.time_zones_for_number(parsed)),
                "line_type": LINE_TYPE_LABELS.get(ltype_code, str(ltype_code)),
                "engine": "phonenumbers",
            }
        )
    except ImportError:
        result.update(_fallback_parse(number))
        result["note"] = "Install phonenumbers for full global carrier/region coverage."
    except Exception as exc:
        result.update(_fallback_parse(number))
        result["warning"] = f"Phone parse error: {exc}"

    if result.get("e164"):
        result["messaging_links"] = _build_messaging_links(str(result["e164"]))

    if scan_social:
        ignorant_bin = shutil.which("ignorant")
        if ignorant_bin:
            try:
                proc = subprocess.run(
                    [ignorant_bin, str(result.get("e164") or number)],
                    capture_output=True,
                    text=True,
                    timeout=30,
                )
                result["social"] = {"ignorant_output": proc.stdout.strip()}
            except Exception as exc:
                result["social"] = {"error": str(exc)}
        else:
            result["social"] = {"info": "ignorant CLI is not installed on PATH."}

    return result
