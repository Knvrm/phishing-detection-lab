#!/usr/bin/env python3
"""Build the offline popularity allowlist from Tranco Top 5000 + NetAPI Russia Top 1000.

Run from the project root:
    python tools/build_trusted_domains.py

The resulting JSON is used locally by the browser; runtime analysis makes no external requests.
Popularity is not a safety certification. Shared hosting, URL shorteners, CDN/DNS and ad-tech domains
are excluded by the denylist below. Review the generated file before using it in production.
"""
from __future__ import annotations
import csv, io, json, re, sys, urllib.request, zipfile
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
OUT = ROOT / "static" / "data" / "trusted_domains.json"
TRANCO_URL = "https://tranco-list.eu/top-1m.csv.zip"
NETAPI_RU_URL = "https://netapi.com/top-websites/ru/download/"
USER_AGENT = "PhishingDetectionLab/1.0 (research allowlist builder)"

# Domains that are popular due to infrastructure, advertising, user-hosted content, dynamic DNS,
# URL redirection or shared hosting. They must not be trusted as ordinary destination websites.
DENY = set("""
 amazonaws.com cloudfront.net cloudflare.net cloudflare.com akamai.net akamaiedge.net akadns.net
 fastly.net edgesuite.net edgekey.net azureedge.net azurefd.net azurewebsites.net workers.dev pages.dev
 vercel.app netlify.app github.io blogspot.com wordpress.com appspot.com herokuapp.com
 digitaloceanspaces.com myshopify.com shopifysvc.com wixsite.com duckdns.org no-ip.com ddns.net
 dyndns.org dynu.com bit.ly tinyurl.com goo.gl t.co is.gd cutt.ly rebrand.ly rb.gy t.ly ow.ly
 buff.ly shorturl.at short.io tiny.cc linktr.ee
 googletagmanager.com google-analytics.com googleadservices.com googlesyndication.com doubleclick.net
 taboola.com criteo.com adnxs.com pubmatic.com outbrain.com scorecardresearch.com quantserve.com
 googletagservices.com adsrvr.org demdex.net casalemedia.com openx.net adform.net teads.tv
 appsflyersdk.com sentry.io crashlytics.com datadoghq.com browser-intake-datadoghq.com
 googlesusercontent.com googleusercontent.com gstatic.com googleapis.com googlevideo.com
 tiktokcdn.com tiktokcdn-us.com tiktokcdn-eu.com tiktokv.com fbcdn.net fbsbx.com twimg.com
 githubusercontent.com akamaihd.net cloudinary.com cdn77.org cdnjs.cloudflare.com jsdelivr.net unpkg.com
 cloudns.net dnsmadeeasy.com registrar-servers.com namebrightdns.com domaincontrol.com worldnic.com
 root-servers.net gtld-servers.net nominetdns.uk dnsowl.com dnspod.net alidns.com
 trafficmanager.net windows.net msedge.net t-msedge.net spo-msedge.net b-msedge.net
 app-measurement.com app-analytics-services.com appsflyer.com amplitude.com mixpanel.com
""".split())
# Explicit additions cover well-known services that may fall outside a top-N slice.
MANUAL = set("""
 youtube.com youtu.be vk.ru vk.com yandex.ru yandex.com ya.ru mail.ru dzen.ru rutube.ru vkvideo.ru
 ok.ru gosuslugi.ru nalog.ru mos.ru mosreg.ru sber.ru sberbank.ru tbank.ru tinkoff.ru alfabank.ru
 vtb.ru gazprombank.ru ozon.ru wildberries.ru wb.ru avito.ru hh.ru superjob.ru cian.ru domclick.ru
 drom.ru auto.ru 2gis.ru 2gis.com pochta.ru cdek.ru mts.ru megafon.ru beeline.ru tele2.ru
 kontur.ru consultant.ru garant.ru rbc.ru ria.ru lenta.ru kommersant.ru vedomosti.ru interfax.ru
 gazeta.ru kp.ru aif.ru forbes.ru habr.com vc.ru pikabu.ru sports.ru championat.com matchtv.ru
 kinopoisk.ru ivi.ru okko.tv start.ru premier.one tutu.ru aviasales.ru ostrovok.ru
 google.com bing.com duckduckgo.com yahoo.com baidu.com wikipedia.org wikimedia.org archive.org
 github.com gitlab.com bitbucket.org stackoverflow.com stackexchange.com npmjs.com pypi.org
 microsoft.com office.com outlook.com live.com apple.com icloud.com amazon.com ebay.com etsy.com
 paypal.com stripe.com spotify.com netflix.com twitch.tv vimeo.com facebook.com instagram.com
 threads.net x.com twitter.com tiktok.com reddit.com pinterest.com discord.com telegram.org t.me
 whatsapp.com wa.me signal.org snapchat.com linkedin.com shikimori.io shikimori.one
 steampowered.com steamcommunity.com epicgames.com playstation.com xbox.com nintendo.com roblox.com
 booking.com airbnb.com trip.com tripadvisor.com uber.com wise.com revolut.com
 bbc.com bbc.co.uk cnn.com nytimes.com theguardian.com reuters.com apnews.com washingtonpost.com
 arxiv.org doi.org pubmed.ncbi.nlm.nih.gov nih.gov who.int nature.com sciencedirect.com researchgate.net
 python.org mozilla.org w3.org developer.mozilla.org ubuntu.com debian.org docker.com jetbrains.com
 coursera.org edx.org khanacademy.org quizlet.com duolingo.com figma.com canva.com notion.so zoom.us
""".split())

def fetch(url: str) -> bytes:
    req = urllib.request.Request(url, headers={"User-Agent": USER_AGENT})
    with urllib.request.urlopen(req, timeout=60) as response:
        return response.read()

def normalize(domain: str) -> str:
    d = domain.strip().lower().rstrip(".")
    d = d.removeprefix("www.")
    if not d or len(d) > 253 or "/" in d or " " in d or ".." in d:
        return ""
    if not re.fullmatch(r"[a-z0-9.-]+", d) or "." not in d:
        return ""
    return d

def main() -> int:
    try:
        zdata = fetch(TRANCO_URL)
        with zipfile.ZipFile(io.BytesIO(zdata)) as zf:
            name = next((n for n in zf.namelist() if n.lower().endswith(".csv")), None)
            if not name:
                raise RuntimeError("В архиве Tranco не найден CSV")
            rows = list(csv.reader(io.TextIOWrapper(zf.open(name), encoding="utf-8")))
        tranco = []
        for row in rows:
            if len(row) >= 2:
                try: rank = int(row[0])
                except ValueError: continue
                if rank <= 5000:
                    d = normalize(row[1])
                    if d: tranco.append((d, "Tranco Top 5000", rank))
        if not tranco:
            raise RuntimeError("Не удалось прочитать первые 5000 доменов Tranco")

        ru_bytes = fetch(NETAPI_RU_URL)
        text = ru_bytes.decode("utf-8-sig", errors="replace")
        reader = csv.DictReader(io.StringIO(text))
        ru = []
        for row in reader:
            domain = normalize(row.get("Domain", row.get("domain", "")))
            rank_raw = row.get("NetAPI_Rank_RU", row.get("rank", ""))
            try: rank = int(rank_raw)
            except (TypeError, ValueError): rank = len(ru) + 1
            if domain and rank <= 1000:
                ru.append((domain, "NetAPI Russia Top 1000", rank))
        if not ru:
            raise RuntimeError("Не удалось прочитать CSV NetAPI Russia Top 1000")

        records: dict[str, dict] = {}
        for domain, source, rank in tranco + ru:
            if domain in DENY:
                continue
            current = records.get(domain)
            if current is None or rank < current["rank"]:
                records[domain] = {"domain": domain, "source": source, "rank": rank}
        for domain in MANUAL:
            domain = normalize(domain)
            if domain and domain not in DENY and domain not in records:
                records[domain] = {"domain": domain, "source": "manual curated addition", "rank": None}

        domains = sorted(records.values(), key=lambda x: (x["rank"] is None, x["rank"] or 10**9, x["domain"]))
        metadata = {
            "name": "Popularity-based trusted-domain allowlist",
            "generated_at": datetime.now(timezone.utc).isoformat(),
            "tranco_list": TRANCO_URL,
            "tranco_limit": 5000,
            "netapi_russia_list": NETAPI_RU_URL,
            "netapi_russia_limit": 1000,
            "license_note": "NetAPI Russia list is CC BY 4.0; attribute NetAPI. Tranco list should be cited using its published NDSS 2019 paper and list ID/date.",
            "policy": "Popularity is not a safety guarantee. All URLs on listed domains bypass URL ML and URL heuristics; message-text analysis still runs.",
            "domain_count": len(domains),
            "source_counts": {
                "tranco_or_netapi": sum(1 for x in domains if x["source"] != "manual curated addition"),
                "manual_additions": sum(1 for x in domains if x["source"] == "manual curated addition"),
                "tranco_top5000_rows": len(tranco),
                "netapi_russia_top1000_rows": len(ru),
                "excluded_exact_domains": len(DENY)
            }
        }
        OUT.parent.mkdir(parents=True, exist_ok=True)
        OUT.write_text(json.dumps({"metadata": metadata, "domains": domains}, ensure_ascii=False, indent=2), encoding="utf-8")
        print(f"Готово: {len(domains)} доменов записано в {OUT}")
        print(json.dumps(metadata["source_counts"], ensure_ascii=False, indent=2))
        return 0
    except Exception as exc:
        print(f"Ошибка обновления белого списка: {exc}", file=sys.stderr)
        print("Текущий static/data/trusted_domains.json не изменён.", file=sys.stderr)
        return 1

if __name__ == "__main__":
    raise SystemExit(main())
