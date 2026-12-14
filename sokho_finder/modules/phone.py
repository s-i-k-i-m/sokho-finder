"""Phone number OSINT: normalization, country guess and footprint links."""
from __future__ import annotations

import re
from typing import Dict, Optional

from ..core.engine import Engine
from ..models import ERROR, FOUND, INFO, Finding

COUNTRY_CODES: Dict[str, str] = {
    "1": "United States / Canada",
    "7": "Russia / Kazakhstan",
    "20": "Egypt",
    "27": "South Africa",
    "30": "Greece",
    "31": "Netherlands",
    "32": "Belgium",
    "33": "France",
    "34": "Spain",
    "36": "Hungary",
    "39": "Italy",
    "40": "Romania",
    "41": "Switzerland",
    "43": "Austria",
    "44": "United Kingdom",
    "45": "Denmark",
    "46": "Sweden",
    "47": "Norway",
    "48": "Poland",
    "49": "Germany",
    "51": "Peru",
    "52": "Mexico",
    "53": "Cuba",
    "54": "Argentina",
    "55": "Brazil",
    "56": "Chile",
    "57": "Colombia",
    "58": "Venezuela",
    "60": "Malaysia",
    "61": "Australia",
    "62": "Indonesia",
    "63": "Philippines",
    "64": "New Zealand",
    "65": "Singapore",
    "66": "Thailand",
    "81": "Japan",
    "82": "South Korea",
    "84": "Vietnam",
    "86": "China",
    "90": "Turkey",
    "91": "India",
    "92": "Pakistan",
    "93": "Afghanistan",
    "94": "Sri Lanka",
    "95": "Myanmar",
    "98": "Iran",
    "212": "Morocco",
    "213": "Algeria",
    "216": "Tunisia",
    "218": "Libya",
    "220": "Gambia",
    "221": "Senegal",
    "233": "Ghana",
    "234": "Nigeria",
    "254": "Kenya",
    "255": "Tanzania",
    "256": "Uganda",
    "351": "Portugal",
    "352": "Luxembourg",
    "353": "Ireland",
    "358": "Finland",
    "359": "Bulgaria",
    "370": "Lithuania",
    "371": "Latvia",
    "372": "Estonia",
    "380": "Ukraine",
    "381": "Serbia",
    "385": "Croatia",
    "386": "Slovenia",
    "420": "Czechia",
    "421": "Slovakia",
    "423": "Liechtenstein",
    "852": "Hong Kong",
    "853": "Macau",
    "886": "Taiwan",
    "961": "Lebanon",
    "962": "Jordan",
    "963": "Syria",
    "964": "Iraq",
    "965": "Kuwait",
    "966": "Saudi Arabia",
    "967": "Yemen",
    "968": "Oman",
    "971": "United Arab Emirates",
    "972": "Israel",
    "973": "Bahrain",
    "974": "Qatar",
    "977": "Nepal",
    "880": "Bangladesh",
    "992": "Tajikistan",
    "993": "Turkmenistan",
    "994": "Azerbaijan",
    "995": "Georgia",
    "996": "Kyrgyzstan",
    "998": "Uzbekistan",
}

_SORTED_CODES = sorted(COUNTRY_CODES, key=len, reverse=True)


def normalize(number: str, default_code: str = "1") -> str:
    cleaned = re.sub(r"[^\d+]", "", number.strip())
    if cleaned.startswith("00"):
        cleaned = "+" + cleaned[2:]
    if not cleaned.startswith("+"):
        cleaned = "+" + cleaned
    return cleaned


def country_for(e164: str) -> Optional[str]:
    digits = e164.lstrip("+")
    for code in _SORTED_CODES:
        if digits.startswith(code):
            return f"+{code} {COUNTRY_CODES[code]}"
    return None


def scan_phone(number: str, engine: Engine) -> None:
    original = number.strip()
    e164 = normalize(original)
    digits = e164.lstrip("+")

    if not digits.isdigit() or not 7 <= len(digits) <= 15:
        engine.add(
            Finding(
                module="phone",
                target=original,
                platform="validation",
                status=ERROR,
                detail="phone number must contain 7-15 digits in E.164 form (+countrycode...)",
            )
        )
        return

    engine.add(
        Finding(
            module="phone",
            target=e164,
            platform="E.164",
            status=INFO,
            detail=e164,
            extra={"digits": len(digits)},
        )
    )

    country = country_for(e164)
    if country:
        engine.add(
            Finding(
                module="phone",
                target=e164,
                platform="country",
                status=INFO,
                detail=country,
            )
        )
    else:
        engine.add(
            Finding(
                module="phone",
                target=e164,
                platform="country",
                status=INFO,
                detail="unknown calling code",
            )
        )

    # Optional enrichment when the ``phonenumbers`` package is installed.
    try:
        import phonenumbers  # type: ignore
        from phonenumbers import carrier, geocoder, timezone  # type: ignore

        parsed = phonenumbers.parse(e164, None)
        if phonenumbers.is_valid_number(parsed):
            engine.add(
                Finding(
                    module="phone",
                    target=e164,
                    platform="carrier",
                    status=INFO,
                    detail=carrier.name_for_number(parsed, "en") or "unknown carrier",
                )
            )
            engine.add(
                Finding(
                    module="phone",
                    target=e164,
                    platform="region",
                    status=INFO,
                    detail=geocoder.description_for_number(parsed, "en") or "unknown region",
                )
            )
            zones = timezone.time_zones_for_number(parsed)
            if zones:
                engine.add(
                    Finding(
                        module="phone",
                        target=e164,
                        platform="timezone",
                        status=INFO,
                        detail=", ".join(zones),
                    )
                )
            engine.add(
                Finding(
                    module="phone",
                    target=e164,
                    platform="line type",
                    status=INFO,
                    detail=str(phonenumbers.number_type(parsed)),
                )
            )
    except ImportError:
        pass
    except Exception:  # pragma: no cover - phonenumbers edge cases
        pass

    links = (
        ("WhatsApp", f"https://wa.me/{digits}", "open a chat if the number is on WhatsApp"),
        ("Truecaller", f"https://www.truecaller.com/search/global/{digits}", "caller identity lookup"),
        ("Sync.me", f"https://sync.me/search/?number=%2B{digits}", "social caller ID"),
        ("Numlookup", f"https://www.numlookup.com/?number=%2B{digits}", "carrier lookup"),
    )
    for platform, url, detail in links:
        engine.add(
            Finding(
                module="phone",
                target=e164,
                platform=platform,
                status=INFO,
                url=url,
                detail=detail,
            )
        )
