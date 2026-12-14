"""Ready-made search dorks for a target (no requests are made)."""
from __future__ import annotations

from typing import Iterable, Tuple

from ..core.engine import Engine
from ..core.http import quote
from ..models import INFO, Finding

DORKS: Tuple[Tuple[str, str], ...] = (
    ("Google | exact", 'https://www.google.com/search?q=%22{target}%22'),
    ("Google | social", 'https://www.google.com/search?q=site%3Atwitter.com+OR+site%3Ainstagram.com+OR+site%3Alinkedin.com+%22{target}%22'),
    ("Google | documents", 'https://www.google.com/search?q=%22{target}%22+(filetype%3Apdf+OR+filetype%3Adocx+OR+filetype%3Axlsx)'),
    ("Google | leaks", 'https://www.google.com/search?q=%22{target}%22+(password+OR+leak+OR+dump+OR+combo)'),
    ("Google | pastes", 'https://www.google.com/search?q=site%3Apastebin.com+%22{target}%22'),
    ("GitHub | code", "https://github.com/search?q={target}&type=code"),
    ("GitHub | users", "https://github.com/search?q={target}&type=users"),
    ("Bing", 'https://www.bing.com/search?q=%22{target}%22'),
    ("DuckDuckGo", 'https://duckduckgo.com/?q=%22{target}%22'),
    ("Yandex", 'https://yandex.com/search/?text=%22{target}%22'),
    ("Wayback Machine", "https://web.archive.org/web/*/{target}*"),
    ("Shodan", "https://www.shodan.io/search?query={target}"),
    ("Censys", "https://search.censys.io/search?resource=hosts&q={target}"),
    ("HaveIBeenPwned", "https://haveibeenpwned.com/account/{target}"),
    ("VirusTotal", "https://www.virustotal.com/gui/search/{target}"),
    ("urlscan.io", "https://urlscan.io/search/#{target}"),
    ("Intelligence X", "https://intelx.io/?s={target}"),
)


def add_dorks(target: str, engine: Engine, module: str = "dorks") -> None:
    encoded = quote(target)
    engine.add(
        Finding(
            module=module,
            target=target,
            platform="dorks",
            status=INFO,
            detail=f"{len(DORKS)} ready-made search links",
        )
    )
    for label, template in DORKS:
        engine.add(
            Finding(
                module=module,
                target=target,
                platform=label,
                status=INFO,
                url=template.format(target=encoded),
                detail="open in browser",
            )
        )
