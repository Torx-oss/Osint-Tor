import asyncio
from datetime import datetime
import ipaddress
import json
from pathlib import Path
import re
import threading
import tkinter as tk
from tkinter import filedialog, messagebox, scrolledtext, ttk
from urllib.parse import urljoin, urlparse

from bs4 import BeautifulSoup
import dns.resolver
import httpx
import pandas as pd
from PIL import ExifTags, Image

try:
    import phonenumbers
    from phonenumbers import carrier, geocoder, timezone as pn_timezone
except ImportError:
    phonenumbers = None

APP_TITLE = "OsintTor — OSINT, Digital Footprint & Link Security GUI"
PLACEHOLDER_DIR = Path("placeholder/reports")

DEFAULT_PLATFORMS = {
    "TikTok": "https://www.tiktok.com/@{username}",
    "Instagram": "https://www.instagram.com/{username}/",
    "Facebook": "https://www.facebook.com/{username}",
    "X": "https://x.com/{username}",
    "YouTube": "https://www.youtube.com/@{username}",
    "GitHub": "https://github.com/{username}",
    "GitLab": "https://gitlab.com/{username}",
    "Reddit": "https://www.reddit.com/user/{username}/",
    "Medium": "https://medium.com/@{username}",
}

NOT_FOUND_MARKERS = (
    "couldn't find this account",
    "page not found",
    "sorry, this page isn't available",
    "this account doesn't exist",
    "user not found",
    "this page isn't available",
)

SUSPICIOUS_KEYWORDS = (
    "login",
    "signin",
    "sign-in",
    "verify",
    "verification",
    "update",
    "secure",
    "account",
    "password",
    "confirm",
    "wallet",
    "suspend",
    "locked",
    "invoice",
    "billing",
)

SUSPICIOUS_TLDS = (".zip", ".mov", ".top", ".xyz", ".click", ".gq", ".tk", ".ml", ".cf")

HTTP_STATUS_MEANINGS = {
    200: "OK - Halaman/sumber daya tersedia",
    201: "Created - Sumber daya baru dibuat",
    204: "No Content - Respons berhasil tanpa isi",
    301: "Moved Permanently - Dialihkan permanen",
    302: "Found - Dialihkan sementara",
    307: "Temporary Redirect - Pengalihan sementara",
    308: "Permanent Redirect - Pengalihan permanen",
    400: "Bad Request - Permintaan tidak valid",
    401: "Unauthorized - Perlu autentikasi",
    403: "Forbidden - Akses ditolak / diblokir",
    404: "Not Found - Halaman atau link tidak ditemukan (404)",
    405: "Method Not Allowed - Metode HTTP tidak diizinkan",
    408: "Request Timeout - Waktu permintaan habis",
    410: "Gone - Sumber daya dihapus permanen",
    429: "Too Many Requests - Terkena rate limit",
    500: "Internal Server Error - Kesalahan pada server",
    502: "Bad Gateway - Gateway/proxy bermasalah",
    503: "Service Unavailable - Layanan tidak tersedia / overload",
    504: "Gateway Timeout - Waktu tunggu gateway habis",
}

COMMON_COUNTRY_PREFIXES = {
    "62": "Indonesia (+62)",
    "60": "Malaysia (+60)",
    "65": "Singapore (+65)",
    "66": "Thailand (+66)",
    "63": "Philippines (+63)",
    "84": "Vietnam (+84)",
    "81": "Japan (+81)",
    "82": "South Korea (+82)",
    "86": "China (+86)",
    "91": "India (+91)",
    "44": "United Kingdom (+44)",
    "1": "United States / Canada (+1)",
}

INDONESIA_CITIES_HINT = (
    "jakarta", "bandung", "surabaya", "medan", "bekasi", "tangerang", "depok",
    "semarang", "palembang", "makassar", "yogyakarta", "jogja", "denpasar",
    "bali", "malang", "bogor", "batam", "balikpapan", "samarinda", "pekanbaru",
)


def _is_ip_address(host: str) -> bool:
    clean_host = host.strip("[]")
    try:
        ipaddress.ip_address(clean_host)
        return True
    except ValueError:
        return False


def _describe_http_status(code: int) -> tuple[str, str]:
    desc = HTTP_STATUS_MEANINGS.get(code)
    if code == 404:
        return "NOT_FOUND_404", desc or "Not Found (404)"
    if code == 403:
        return "FORBIDDEN_403", desc or "Forbidden (403)"
    if code == 401:
        return "UNAUTHORIZED_401", desc or "Unauthorized (401)"
    if code == 429:
        return "RATE_LIMITED_429", desc or "Too Many Requests (429)"
    if 200 <= code < 300:
        return "OK_2XX", desc or f"Sukses (HTTP {code})"
    if 300 <= code < 400:
        return "REDIRECT_3XX", desc or f"Redirect (HTTP {code})"
    if 400 <= code < 500:
        return "CLIENT_ERROR_4XX", desc or f"Client Error (HTTP {code})"
    if 500 <= code < 600:
        return "SERVER_ERROR_5XX", desc or f"Server Error (HTTP {code})"
    return "OTHER", desc or f"Status HTTP {code}"


def scan_url_phishing(url: str) -> dict:
    raw_url = url.strip()
    candidate = raw_url if raw_url.startswith(("http://", "https://")) else "http://" + raw_url
    parsed = urlparse(candidate)
    host = (parsed.hostname or "").lower()
    path_and_query = f"{parsed.path}?{parsed.query}".lower()
    full_lower = candidate.lower()

    score = 0
    reasons: list[str] = []

    if parsed.scheme != "https":
        score += 15
        reasons.append("Tidak menggunakan HTTPS (koneksi tidak terenkripsi)")
    if not host:
        score += 40
        reasons.append("Hostname/domain tidak valid atau kosong")
    elif _is_ip_address(host):
        score += 35
        reasons.append("Menggunakan alamat IP langsung alih-alih nama domain")
    if "@" in raw_url:
        score += 35
        reasons.append("Mengandung karakter '@' (teknik penyamaran tujuan URL)")
    if "xn--" in host:
        score += 30
        reasons.append("Mengandung punycode 'xn--' (rawan homograph / typosquatting)")

    subdomains = [p for p in host.split(".") if p] if host and not _is_ip_address(host) else []
    if len(subdomains) >= 4:
        score += 20
        reasons.append(f"Jumlah subdomain banyak ({len(subdomains)} level)")
    if any(host.endswith(tld) for tld in SUSPICIOUS_TLDS):
        score += 15
        reasons.append("Menggunakan TLD yang sering muncul pada tautan berisiko")
    if len(raw_url) > 100:
        score += 15
        reasons.append(f"Panjang URL tidak biasa ({len(raw_url)} karakter)")
    if raw_url.count("-") >= 3:
        score += 15
        reasons.append("Mengandung banyak tanda hubung ('-') pada URL")

    matched_kw = [kw for kw in SUSPICIOUS_KEYWORDS if re.search(rf"\b{re.escape(kw)}\b", path_and_query) or kw in host]
    if matched_kw:
        score += min(30, 10 * len(matched_kw))
        reasons.append(f"Ditemukan kata kunci sensitif/umpan: {', '.join(sorted(set(matched_kw)))}")

    if re.search(r"https?://[^/]+/.*https?://", full_lower):
        score += 25
        reasons.append("Terdapat URL lain di dalam parameter/path tautan")

    score = min(score, 100)
    if score >= 50:
        risk_level, safe_to_open = "BERISIKO TINGGI", False
    elif score >= 25:
        risk_level, safe_to_open = "WASPADA (SEDANG)", False
    else:
        risk_level, safe_to_open = "RENDAH (INDIKATIF AMAN)", True

    return {
        "type": "phishing_scan",
        "target": raw_url,
        "normalized_url": candidate,
        "host": host or None,
        "risk_score": score,
        "risk_level": risk_level,
        "safe_to_open": safe_to_open,
        "reasons": reasons or ["Tidak ditemukan pola mencurigakan utama pada analisis statis URL"],
    }


def collect_web_page(url: str, timeout: float = 8.0, force_fetch: bool = False) -> dict:
    headers = {"User-Agent": "OsintTor-GUI/1.0 (+public-data-only)"}
    scan = scan_url_phishing(url)
    normalized_url = scan["normalized_url"]

    result = {
        "type": "web",
        "target": url,
        "phishing_risk_level": scan["risk_level"],
        "phishing_risk_score": scan["risk_score"],
        "phishing_reasons": scan["reasons"],
        "blocked_by_anticipation": False,
        "status_code": None,
        "final_url": None,
        "redirected_cross_domain": False,
        "title": None,
        "description": None,
        "links_count": 0,
        "sample_links": [],
        "error": None,
    }

    if not scan["safe_to_open"] and not force_fetch:
        result["blocked_by_anticipation"] = True
        result["error"] = "Link terdeteksi berisiko; centang 'Paksa koneksi jika berisiko' bila tetap ingin mengambil halaman"
        return result

    try:
        with httpx.Client(headers=headers, timeout=timeout, follow_redirects=True) as client:
            resp = client.get(normalized_url)
            result["status_code"] = resp.status_code
            result["final_url"] = str(resp.url)
            orig_host = (urlparse(normalized_url).hostname or "").lower()
            final_host = (resp.url.host or "").lower()
            if orig_host and final_host and orig_host != final_host:
                result["redirected_cross_domain"] = True
            resp.raise_for_status()

        soup = BeautifulSoup(resp.text, "html.parser")
        result["title"] = soup.title.string.strip() if soup.title and soup.title.string else None
        meta_desc = soup.find("meta", attrs={"name": "description"})
        if meta_desc and meta_desc.get("content"):
            result["description"] = meta_desc["content"].strip()

        links = []
        for a in soup.find_all("a", href=True):
            full_url = urljoin(str(resp.url), a["href"].strip())
            if full_url.startswith(("http://", "https://")):
                links.append(full_url)

        unique_links = list(dict.fromkeys(links))
        result["links_count"] = len(unique_links)
        result["sample_links"] = unique_links[:10]
    except Exception as exc:
        result["error"] = str(exc)

    return result


def _evaluate_presence(status_code: int, body_text: str) -> tuple[bool | None, str]:
    if status_code == 404:
        return False, "Tidak ditemukan (HTTP 404)"
    if status_code in (429, 999):
        return None, f"Dibatasi / Rate-limit (HTTP {status_code})"
    if status_code == 200:
        lowered = body_text.lower()
        if any(marker in lowered for marker in NOT_FOUND_MARKERS):
            return False, "Kemungkinan tidak ada (indikasi halaman tidak ditemukan)"
        return True, "Ada (HTTP 200 - verifikasi manual)"
    return None, f"Perlu cek manual (HTTP {status_code})"


async def _check_username(client: httpx.AsyncClient, username: str, platform: str, url_template: str, sem: asyncio.Semaphore) -> dict:
    clean_user = username.lstrip("@").strip()
    url = url_template.format(username=clean_user)
    async with sem:
        try:
            resp = await client.get(url)
            user_found, status_note = _evaluate_presence(resp.status_code, resp.text[:4000])
            return {
                "type": "username",
                "target": clean_user,
                "platform": platform,
                "url": url,
                "status_code": resp.status_code,
                "user_found": user_found,
                "presence_status": status_note,
                "error": None,
            }
        except Exception as exc:
            return {
                "type": "username",
                "target": clean_user,
                "platform": platform,
                "url": url,
                "status_code": None,
                "user_found": None,
                "presence_status": "Gagal diperiksa",
                "error": str(exc),
            }


async def _collect_usernames_async(username: str, concurrency: int = 5, timeout: float = 8.0) -> list[dict]:
    sem = asyncio.Semaphore(concurrency)
    headers = {
        "User-Agent": (
            "Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
            "AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0.0.0 Safari/537.36"
        ),
        "Accept-Language": "en-US,en;q=0.9,id;q=0.8",
    }
    async with httpx.AsyncClient(headers=headers, timeout=timeout, follow_redirects=True) as client:
        tasks = [_check_username(client, username, plat, tmpl, sem) for plat, tmpl in DEFAULT_PLATFORMS.items()]
        return await asyncio.gather(*tasks)


def collect_usernames(username: str) -> list[dict]:
    return asyncio.run(_collect_usernames_async(username))


def collect_domain_info(domain: str, timeout: float = 5.0) -> dict:
    record_types = ["A", "AAAA", "MX", "NS", "TXT"]
    dns_data: dict[str, list[str]] = {}
    resolver = dns.resolver.Resolver()
    resolver.lifetime = timeout

    for rtype in record_types:
        try:
            answers = resolver.resolve(domain, rtype)
            dns_data[rtype] = [rdata.to_text() for rdata in answers]
        except Exception as exc:
            dns_data[rtype] = [f"error: {exc}"]

    http_status, server_header, http_error = None, None, None
    try:
        with httpx.Client(timeout=timeout, follow_redirects=True) as client:
            resp = client.get(f"https://{domain}")
            http_status = resp.status_code
            server_header = resp.headers.get("server")
    except Exception as exc:
        http_error = str(exc)

    return {
        "type": "domain",
        "target": domain,
        "a_records": dns_data.get("A", []),
        "mx_records": dns_data.get("MX", []),
        "ns_records": dns_data.get("NS", []),
        "txt_records": dns_data.get("TXT", []),
        "http_status": http_status,
        "server": server_header,
        "error": http_error,
    }


def collect_image_metadata(file_path: str) -> dict:
    path = Path(file_path)
    result = {
        "type": "metadata",
        "target": str(path),
        "file_size_bytes": path.stat().st_size if path.exists() else None,
        "format": None,
        "size_px": None,
        "exif": {},
        "error": None,
    }
    try:
        with Image.open(path) as img:
            result["format"] = img.format
            result["size_px"] = f"{img.width}x{img.height}"
            raw_exif = img.getexif()
            if raw_exif:
                result["exif"] = {ExifTags.TAGS.get(tag_id, str(tag_id)): str(value) for tag_id, value in raw_exif.items()}
    except Exception as exc:
        result["error"] = str(exc)
    return result


def check_http_status(url: str, timeout: float = 8.0, force_fetch: bool = False) -> dict:
    headers = {"User-Agent": "OsintTor-StatusGUI/1.0 (+public-data-only)"}
    scan = scan_url_phishing(url)
    normalized_url = scan["normalized_url"]

    result = {
        "type": "http_status",
        "target": url,
        "normalized_url": normalized_url,
        "phishing_risk_level": scan["risk_level"],
        "phishing_risk_score": scan["risk_score"],
        "blocked_by_anticipation": False,
        "method_used": None,
        "status_code": None,
        "status_category": "BLOCKED",
        "status_meaning": "Diblokir oleh antisipasi link/phishing",
        "is_404": False,
        "is_broken_or_error": False,
        "redirect_chain": [],
        "final_url": None,
        "content_type": None,
        "error": None,
    }

    if not scan["safe_to_open"] and not force_fetch:
        result["blocked_by_anticipation"] = True
        result["error"] = "Link terdeteksi berisiko; centang 'Paksa koneksi jika berisiko' bila tetap ingin mengecek status"
        return result

    try:
        with httpx.Client(headers=headers, timeout=timeout, follow_redirects=True) as client:
            resp = client.head(normalized_url)
            method = "HEAD"
            if resp.status_code in (405, 501):
                resp = client.get(normalized_url)
                method = "GET"
            code = resp.status_code
            category, meaning = _describe_http_status(code)
            chain = [f"{r.status_code} -> {r.headers.get('location', r.url)}" for r in resp.history]
            result.update({
                "method_used": method,
                "status_code": code,
                "status_category": category,
                "status_meaning": meaning,
                "is_404": code == 404,
                "is_broken_or_error": code == 404 or code >= 400,
                "redirect_chain": chain,
                "final_url": str(resp.url),
                "content_type": resp.headers.get("content-type"),
            })
    except Exception as exc:
        result["status_category"] = "CONNECTION_ERROR"
        result["status_meaning"] = "Gagal terhubung ke server/host"
        result["is_broken_or_error"] = True
        result["error"] = str(exc)
    return result


def _normalize_phone_digits(raw_phone: str, default_cc: str = "62") -> str:
    digits = re.sub(r"\D+", "", raw_phone.strip())
    if not digits:
        return ""
    if digits.startswith("0") and default_cc:
        digits = default_cc.lstrip("+") + digits[1:]
    return digits


def _extract_location_and_business_hints(text: str) -> dict:
    clean_text = re.sub(r"\s+", " ", text or "").strip()
    lowered = clean_text.lower()
    location_hints: list[str] = []

    for m in re.findall(r"\b(?:jl\.?|jalan|komp\.?|komplek|blok|gedung|ged\.?|rt\s*\d+|rw\s*\d+|kec\.?|kel\.?|kab\.?|kota)\s+[^,;\n]{3,60}", clean_text, flags=re.IGNORECASE):
        location_hints.append(m.strip())
    for postal in re.findall(r"\b\d{5}\b", clean_text):
        location_hints.append(f"Kode pos: {postal}")
    for city in INDONESIA_CITIES_HINT:
        if re.search(rf"\b{re.escape(city)}\b", lowered):
            location_hints.append(f"Kota/Wilayah: {city.title()}")

    business_hints: list[str] = []
    for kw in ("pt", "cv", "ud", "toko", "store", "official", "klinik", "rs", "rumah sakit", "cafe", "kopi", "restoran", "resto", "bengkel", "salon", "agency"):
        if re.search(rf"\b{re.escape(kw)}\b", lowered):
            business_hints.append(f"Indikator entitas/bisnis: {kw}")
    for h_kw in ("jam buka", "buka", "tutup", "open", "hours", "senin", "minggu", "monday", "sunday"):
        if re.search(rf"\b{re.escape(h_kw)}\b", lowered):
            business_hints.append(f"Indikator jam operasional: {h_kw}")

    emails = sorted(set(re.findall(r"[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}", clean_text)))
    urls = sorted(set(re.findall(r"https?://[^\s\"'<>)]+", clean_text)))

    return {
        "location_hints": list(dict.fromkeys(location_hints)),
        "business_hints": list(dict.fromkeys(business_hints)),
        "extracted_emails": emails,
        "extracted_urls": urls[:10],
    }


def collect_whatsapp_osint(raw_phone: str, default_cc: str = "62", timeout: float = 8.0) -> dict:
    digits = _normalize_phone_digits(raw_phone, default_cc=default_cc)
    e164 = f"+{digits}" if digits else None
    local_zero = f"0{digits[len(default_cc.lstrip('+')):]}" if digits and digits.startswith(default_cc.lstrip("+")) else None
    wa_me_url = f"https://wa.me/{digits}" if digits else None
    wa_api_url = f"https://api.whatsapp.com/send/?phone={digits}&text&type=phone_number&app_absent=0" if digits else None

    country_guess = "Tidak terdeteksi"
    carrier_guess = None
    timezones_guess: list[str] = []
    valid_possible = None

    if phonenumbers is not None and e164:
        try:
            parsed_num = phonenumbers.parse(e164, None)
            valid_possible = phonenumbers.is_possible_number(parsed_num)
            country_guess = geocoder.description_for_number(parsed_num, "en") or "Tidak terdeteksi"
            carrier_name = carrier.name_for_number(parsed_num, "en")
            carrier_guess = carrier_name or None
            timezones_guess = list(pn_timezone.time_zones_for_number(parsed_num))
        except Exception:
            pass
    elif digits:
        for prefix, label in sorted(COMMON_COUNTRY_PREFIXES.items(), key=lambda x: -len(x[0])):
            if digits.startswith(prefix):
                country_guess = label
                break
        valid_possible = 8 <= len(digits) <= 15

    wa_me_status = wa_me_final_url = wa_me_title = og_title = og_description = og_url = public_text_snippet = wa_me_error = None
    combined_public_text = ""

    if wa_me_url:
        try:
            headers = {
                "User-Agent": (
                    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
                    "AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0.0.0 Safari/537.36"
                ),
                "Accept-Language": "id-ID,id;q=0.9,en-US;q=0.8,en;q=0.7",
            }
            with httpx.Client(headers=headers, timeout=timeout, follow_redirects=True) as client:
                resp = client.get(wa_me_url)
                wa_me_status = resp.status_code
                wa_me_final_url = str(resp.url)
                soup = BeautifulSoup(resp.text, "html.parser")
                wa_me_title = soup.title.string.strip() if soup.title and soup.title.string else None
                m_og_title = soup.find("meta", property="og:title")
                m_og_desc = soup.find("meta", property="og:description")
                m_og_url = soup.find("meta", property="og:url")
                og_title = m_og_title["content"].strip() if m_og_title and m_og_title.get("content") else None
                og_description = m_og_desc["content"].strip() if m_og_desc and m_og_desc.get("content") else None
                og_url = m_og_url["content"].strip() if m_og_url and m_og_url.get("content") else None
                body_txt = re.sub(r"\s+", " ", soup.get_text(" ", strip=True)).strip()
                public_text_snippet = body_txt[:400] if body_txt else None
                combined_public_text = " ".join(filter(None, [wa_me_title, og_title, og_description, body_txt[:2000]]))
        except Exception as exc:
            wa_me_error = str(exc)

    hints = _extract_location_and_business_hints(combined_public_text)
    dork_queries = []
    if digits:
        dork_queries = [
            f'"{digits}" OR "{e164}"',
            f'"{digits}" ("alamat" OR "lokasi" OR "jl." OR "kota" OR "cabang" OR "jam buka")',
            f'site:wa.me "{digits}"',
            f'"{digits}" (instagram OR tiktok OR facebook OR maps OR google)',
        ]
        if local_zero:
            dork_queries.insert(1, f'"{local_zero}" ("alamat" OR "lokasi" OR "jl." OR "kota")')

    return {
        "type": "whatsapp_osint",
        "target": raw_phone.strip(),
        "normalized_digits": digits or None,
        "e164_format": e164,
        "local_format_hint": local_zero,
        "is_possible_length": valid_possible,
        "country_or_region": country_guess,
        "carrier_hint": carrier_guess,
        "timezones": timezones_guess,
        "wa_me_url": wa_me_url,
        "wa_api_url": wa_api_url,
        "wa_me_http_status": wa_me_status,
        "wa_me_final_url": wa_me_final_url,
        "wa_me_page_title": wa_me_title,
        "og_title": og_title,
        "og_description": og_description,
        "og_url": og_url,
        "public_text_snippet": public_text_snippet,
        "location_hints": hints["location_hints"],
        "business_hints": hints["business_hints"],
        "extracted_emails": hints["extracted_emails"],
        "extracted_urls": hints["extracted_urls"],
        "osint_search_queries": dork_queries,
        "error": wa_me_error,
    }


def collect_digital_footprint(raw_target: str, default_cc: str = "62") -> dict:
    target = raw_target.strip()
    email_match = re.fullmatch(r"([a-zA-Z0-9._%+-]+)@([a-zA-Z0-9.-]+\.[a-zA-Z]{2,})", target)
    digits_only = re.sub(r"\D+", "", target)

    handle_candidate: str | None = None
    domain_candidate: str | None = None
    phone_candidate: str | None = None
    input_kind = "handle_or_alias"

    if email_match:
        input_kind = "email"
        handle_candidate = email_match.group(1)
        domain_candidate = email_match.group(2).lower()
    elif len(digits_only) >= 7 and len(re.sub(r"[0-9+\-\s()]", "", target)) == 0:
        input_kind = "phone_number"
        phone_candidate = target
    elif "." in target and " " not in target and not target.startswith("@"):
        parsed_host = urlparse(target if "://" in target else "http://" + target).hostname
        if parsed_host and "." in parsed_host:
            input_kind = "domain"
            domain_candidate = parsed_host.lower()
            handle_candidate = parsed_host.split(".")[0]
        else:
            handle_candidate = target.lstrip("@")
    else:
        handle_candidate = target.lstrip("@")

    username_results: list[dict] = []
    found_platforms: list[str] = []
    if handle_candidate:
        username_results = collect_usernames(handle_candidate)
        found_platforms = [
            f"{item['platform']} ({item['url']})"
            for item in username_results
            if item.get("user_found") is True
        ]

    domain_info = collect_domain_info(domain_candidate) if domain_candidate else None
    phone_info = collect_whatsapp_osint(phone_candidate, default_cc=default_cc) if phone_candidate else None

    search_queries = [
        f'"{target}"',
        f'"{target}" (profile OR profil OR bio OR about OR tentang)',
        f'"{target}" (linkedin OR github OR instagram OR tiktok OR facebook OR x.com)',
    ]
    if handle_candidate and handle_candidate != target:
        search_queries.append(f'"{handle_candidate}" ("{domain_candidate or target}")')
    if domain_candidate:
        search_queries.append(f'site:{domain_candidate}')

    return {
        "type": "digital_footprint",
        "target": target,
        "input_kind": input_kind,
        "handle_checked": handle_candidate,
        "domain_checked": domain_candidate,
        "phone_checked": phone_candidate,
        "found_platforms_count": len(found_platforms),
        "found_platforms": found_platforms,
        "username_checks": username_results,
        "domain_info": domain_info,
        "phone_info": phone_info,
        "osint_search_queries": search_queries,
    }


def _write_pair(records: list[dict], base_path: Path) -> tuple[Path, Path]:
    json_file = base_path.with_suffix(".json")
    csv_file = base_path.with_suffix(".csv")
    with json_file.open("w", encoding="utf-8") as f:
        json.dump(records, f, indent=2, ensure_ascii=False)
    df = pd.json_normalize(records)
    for col in df.columns:
        df[col] = df[col].apply(lambda v: json.dumps(v, ensure_ascii=False) if isinstance(v, (list, dict)) else v)
    df.to_csv(csv_file, index=False, encoding="utf-8")
    return json_file, csv_file


def save_report(records: list[dict], session_tag: str) -> dict:
    PLACEHOLDER_DIR.mkdir(parents=True, exist_ok=True)
    s_json, s_csv = _write_pair(records, PLACEHOLDER_DIR / f"osinttor_{session_tag}")
    l_json, l_csv = _write_pair(records, PLACEHOLDER_DIR / "osinttor_latest")
    return {
        "placeholder_dir": str(PLACEHOLDER_DIR),
        "session_json": str(s_json),
        "session_csv": str(s_csv),
        "latest_json": str(l_json),
        "latest_csv": str(l_csv),
        "total_records": len(records),
    }


class OsintTorGUI(tk.Tk):
    def __init__(self) -> None:
        super().__init__()
        self.title(APP_TITLE)
        self.geometry("1120x740")
        self.minsize(940, 620)

        self.bg_main = "#0b0f17"
        self.bg_side = "#101724"
        self.bg_card = "#151f30"
        self.fg_text = "#e6edf7"
        self.fg_muted = "#94a3b8"
        self.accent = "#38bdf8"

        self.configure(bg=self.bg_main)
        self.session_records: list[dict] = []
        self.session_tag = datetime.now().strftime("%Y%m%d_%H%M%S")
        self.nav_buttons: dict[str, tk.Button] = {}
        self.frames: dict[str, tk.Frame] = {}

        self._setup_styles()
        self._build_layout()
        self._build_pages()
        self.select_page("footprint")

    def _setup_styles(self) -> None:
        style = ttk.Style(self)
        style.theme_use("clam")
        style.configure("TFrame", background=self.bg_main)
        style.configure("Card.TFrame", background=self.bg_card)
        style.configure("TLabel", background=self.bg_card, foreground=self.fg_text, font=("Segoe UI", 10))
        style.configure("Muted.TLabel", background=self.bg_card, foreground=self.fg_muted, font=("Segoe UI", 9))
        style.configure("Title.TLabel", background=self.bg_card, foreground=self.fg_text, font=("Segoe UI", 13, "bold"))
        style.configure("TEntry", fieldbackground="#0d131f", foreground=self.fg_text, insertcolor=self.fg_text)
        style.configure("TCheckbutton", background=self.bg_card, foreground=self.fg_muted, font=("Segoe UI", 9))
        style.configure("Accent.TButton", background=self.accent, foreground="#061018", font=("Segoe UI", 9, "bold"), padding=7)
        style.map("Accent.TButton", background=[("active", "#7dd3fc")])

    def _build_layout(self) -> None:
        sidebar = tk.Frame(self, bg=self.bg_side, width=240)
        sidebar.pack(side=tk.LEFT, fill=tk.Y)
        sidebar.pack_propagate(False)

        tk.Label(
            sidebar,
            text="OSINT TOR",
            bg=self.bg_side,
            fg=self.accent,
            font=("Segoe UI", 16, "bold"),
            pady=16,
        ).pack(anchor="w", padx=18)

        self.status_lbl = tk.Label(
            sidebar,
            text=f"Placeholder: {PLACEHOLDER_DIR}/\nRekaman: 0",
            bg=self.bg_side,
            fg=self.fg_muted,
            font=("Segoe UI", 8),
            justify="left",
        )
        self.status_lbl.pack(anchor="w", padx=18, pady=(0, 14))

        menu_items = [
            ("footprint", "1. Jejak Digital"),
            ("web", "2. Web & Berita"),
            ("username", "3. Username Lookup"),
            ("domain", "4. Domain & DNS"),
            ("metadata", "5. Metadata Gambar"),
            ("phishing", "6. Phishing Scanner"),
            ("status", "7. Cek Status & 404"),
            ("whatsapp", "8. WhatsApp OSINT"),
            ("files", "9. Agregasi & File"),
        ]

        for key, label in menu_items:
            btn = tk.Button(
                sidebar,
                text=label,
                bg=self.bg_side,
                fg=self.fg_muted,
                activebackground="#1e293b",
                activeforeground=self.fg_text,
                relief="flat",
                anchor="w",
                padx=16,
                pady=8,
                font=("Segoe UI", 9, "bold"),
                cursor="hand2",
                command=lambda k=key: self.select_page(k),
            )
            btn.pack(fill=tk.X, padx=8, pady=2)
            self.nav_buttons[key] = btn

        right_area = tk.Frame(self, bg=self.bg_main)
        right_area.pack(side=tk.RIGHT, fill=tk.BOTH, expand=True, padx=14, pady=14)

        self.page_container = tk.Frame(right_area, bg=self.bg_main)
        self.page_container.pack(fill=tk.BOTH, expand=True)

        out_card = ttk.Frame(right_area, style="Card.TFrame", padding=12)
        out_card.pack(fill=tk.BOTH, expand=True, pady=(12, 0))

        top_out = ttk.Frame(out_card, style="Card.TFrame")
        top_out.pack(fill=tk.X)
        ttk.Label(top_out, text="Output / Hasil Analisis", style="Title.TLabel").pack(side=tk.LEFT)
        ttk.Button(top_out, text="Bersihkan Output", command=self.clear_output).pack(side=tk.RIGHT)

        self.output_box = scrolledtext.ScrolledText(
            out_card,
            bg="#090d14",
            fg="#cbd5e1",
            insertbackground=self.fg_text,
            font=("Consolas", 9),
            height=16,
            wrap=tk.WORD,
        )
        self.output_box.pack(fill=tk.BOTH, expand=True, pady=(8, 0))

    def select_page(self, key: str) -> None:
        for k, btn in self.nav_buttons.items():
            if k == key:
                btn.configure(bg="#1e293b", fg=self.accent)
            else:
                btn.configure(bg=self.bg_side, fg=self.fg_muted)
        for k, frame in self.frames.items():
            if k == key:
                frame.pack(fill=tk.BOTH, expand=True)
            else:
                frame.pack_forget()

    def clear_output(self) -> None:
        self.output_box.delete("1.0", tk.END)

    def append_output(self, text: str) -> None:
        self.output_box.insert(tk.END, text + "\n")
        self.output_box.see(tk.END)

    def _record_and_save(self, items: list[dict]) -> dict:
        self.session_records.extend(items)
        info = save_report(self.session_records, self.session_tag)
        self.after(
            0,
            lambda: self.status_lbl.configure(
                text=f"Placeholder: {PLACEHOLDER_DIR}/\nRekaman: {len(self.session_records)}"
            ),
        )
        return info

    def _run_async_task(self, worker_fn, on_done) -> None:
        def runner():
            try:
                res = worker_fn()
                self.after(0, lambda: on_done(res, None))
            except Exception as exc:
                self.after(0, lambda: on_done(None, exc))

        threading.Thread(target=runner, daemon=True).start()

    def _build_pages(self) -> None:
        # 1. Jejak Digital
        f_fp = ttk.Frame(self.page_container, style="Card.TFrame", padding=16)
        self.frames["footprint"] = f_fp
        ttk.Label(f_fp, text="Pencarian Jejak Digital Lengkap (Digital Footprint)", style="Title.TLabel").pack(anchor="w")
        ttk.Label(
            f_fp,
            text="Masukkan username, email, domain, atau nomor telepon untuk menggabungkan cek platform, DNS/HTTP, nomor publik & kueri OSINT.",
            style="Muted.TLabel",
        ).pack(anchor="w", pady=(2, 10))
        row_fp = ttk.Frame(f_fp, style="Card.TFrame")
        row_fp.pack(fill=tk.X)
        ent_fp = ttk.Entry(row_fp)
        ent_fp.pack(side=tk.LEFT, fill=tk.X, expand=True, padx=(0, 8))
        ttk.Label(row_fp, text="CC:").pack(side=tk.LEFT, padx=(0, 4))
        ent_fp_cc = ttk.Entry(row_fp, width=6)
        ent_fp_cc.insert(0, "62")
        ent_fp_cc.pack(side=tk.LEFT, padx=(0, 8))

        def do_fp():
            t = ent_fp.get().strip()
            cc = ent_fp_cc.get().strip().lstrip("+") or "62"
            if not t:
                messagebox.showwarning("Input Kosong", "Masukkan username, email, domain, atau nomor target.")
                return
            self.append_output(f"[*] Menelusuri jejak digital lengkap untuk: {t} ...")

            def done(res, err):
                if err:
                    self.append_output(f"[!] Error: {err}")
                    return
                info = self._record_and_save([res])
                self.append_output("=== Ringkasan Jejak Digital ===")
                self.append_output(f"Target         : {res['target']} (Jenis: {res['input_kind']})")
                self.append_output(f"Platform Ada   : {res['found_platforms_count']} -> {', '.join(res['found_platforms']) or '-'}")
                if res.get("domain_info"):
                    di = res["domain_info"]
                    self.append_output(f"Domain ({di['target']}): HTTP {di['http_status']} | A={di['a_records']}")
                if res.get("phone_info"):
                    pi = res["phone_info"]
                    self.append_output(f"Nomor ({pi['e164_format']}): {pi['country_or_region']} | Lokasi={pi['location_hints']}")
                self.append_output("Kueri Pencarian Terbuka:")
                for q in res["osint_search_queries"]:
                    self.append_output(f"  - {q}")
                self.append_output(f"[+] Tersimpan di {info['latest_json']}")

            self._run_async_task(lambda: collect_digital_footprint(t, default_cc=cc), done)

        ttk.Button(row_fp, text="Cari Jejak Digital", style="Accent.TButton", command=do_fp).pack(side=tk.LEFT)

        # 2. Web & Berita
        f_web = ttk.Frame(self.page_container, style="Card.TFrame", padding=16)
        self.frames["web"] = f_web
        ttk.Label(f_web, text="Pengumpulan Data Web & Berita (Antisipasi Link)", style="Title.TLabel").pack(anchor="w")
        ttk.Label(f_web, text="Cek risiko URL dulu sebelum mengambil judul, deskripsi meta, dan link.", style="Muted.TLabel").pack(anchor="w", pady=(2, 10))
        row_web = ttk.Frame(f_web, style="Card.TFrame")
        row_web.pack(fill=tk.X)
        ent_web = ttk.Entry(row_web)
        ent_web.insert(0, "https://example.com")
        ent_web.pack(side=tk.LEFT, fill=tk.X, expand=True, padx=(0, 8))
        var_force_web = tk.BooleanVar(value=False)
        ttk.Checkbutton(row_web, text="Paksa koneksi jika berisiko", variable=var_force_web).pack(side=tk.LEFT, padx=(0, 8))

        def do_web():
            u = ent_web.get().strip()
            if not u:
                messagebox.showwarning("Input Kosong", "Masukkan URL target.")
                return
            self.append_output(f"[*] Mengambil data web: {u} ...")
            self._run_async_task(
                lambda: collect_web_page(u, force_fetch=var_force_web.get()),
                lambda res, err: self._handle_single_result("Web & Berita", res, err),
            )

        ttk.Button(row_web, text="Ambil Data", style="Accent.TButton", command=do_web).pack(side=tk.LEFT)

        # 3. Username
        f_user = ttk.Frame(self.page_container, style="Card.TFrame", padding=16)
        self.frames["username"] = f_user
        ttk.Label(f_user, text="Pencarian Username & Profil Publik", style="Title.TLabel").pack(anchor="w")
        ttk.Label(f_user, text="Cek TikTok, Instagram, Facebook, X, YouTube, GitHub, GitLab, Reddit, Medium.", style="Muted.TLabel").pack(anchor="w", pady=(2, 10))
        row_user = ttk.Frame(f_user, style="Card.TFrame")
        row_user.pack(fill=tk.X)
        ent_user = ttk.Entry(row_user)
        ent_user.pack(side=tk.LEFT, fill=tk.X, expand=True, padx=(0, 8))

        def do_user():
            uname = ent_user.get().strip()
            if not uname:
                messagebox.showwarning("Input Kosong", "Masukkan username target.")
                return
            self.append_output(f"[*] Mengecek username: {uname} ...")

            def done(res_list, err):
                if err:
                    self.append_output(f"[!] Error: {err}")
                    return
                info = self._record_and_save(res_list)
                self.append_output("=== Ringkasan Keberadaan Username ===")
                for r in res_list:
                    st = "ADA" if r["user_found"] is True else ("TIDAK ADA" if r["user_found"] is False else "CEK MANUAL")
                    self.append_output(f"- {r['platform']:<10} [{st:<10}] {r['presence_status']} | {r['url']}")
                self.append_output(f"[+] Tersimpan di {info['latest_json']}")

            self._run_async_task(lambda: collect_usernames(uname), done)

        ttk.Button(row_user, text="Cek Username", style="Accent.TButton", command=do_user).pack(side=tk.LEFT)

        # 4. Domain & DNS
        f_dom = ttk.Frame(self.page_container, style="Card.TFrame", padding=16)
        self.frames["domain"] = f_dom
        ttk.Label(f_dom, text="Analisis Domain, DNS & HTTP Dasar", style="Title.TLabel").pack(anchor="w")
        ttk.Label(f_dom, text="Ambil record A, AAAA, MX, NS, TXT serta status HTTP domain.", style="Muted.TLabel").pack(anchor="w", pady=(2, 10))
        row_dom = ttk.Frame(f_dom, style="Card.TFrame")
        row_dom.pack(fill=tk.X)
        ent_dom = ttk.Entry(row_dom)
        ent_dom.insert(0, "example.com")
        ent_dom.pack(side=tk.LEFT, fill=tk.X, expand=True, padx=(0, 8))

        def do_dom():
            d = ent_dom.get().strip()
            if not d:
                messagebox.showwarning("Input Kosong", "Masukkan domain target.")
                return
            self.append_output(f"[*] Menganalisis domain: {d} ...")
            self._run_async_task(
                lambda: collect_domain_info(d),
                lambda res, err: self._handle_single_result("Domain & DNS", res, err),
            )

        ttk.Button(row_dom, text="Analisis Domain", style="Accent.TButton", command=do_dom).pack(side=tk.LEFT)

        # 5. Metadata Gambar
        f_meta = ttk.Frame(self.page_container, style="Card.TFrame", padding=16)
        self.frames["metadata"] = f_meta
        ttk.Label(f_meta, text="Metadata File Gambar (EXIF)", style="Title.TLabel").pack(anchor="w")
        ttk.Label(f_meta, text="Ekstrak format, ukuran piksel, ukuran file, dan tag EXIF gambar.", style="Muted.TLabel").pack(anchor="w", pady=(2, 10))
        row_meta = ttk.Frame(f_meta, style="Card.TFrame")
        row_meta.pack(fill=tk.X)
        ent_meta = ttk.Entry(row_meta)
        ent_meta.pack(side=tk.LEFT, fill=tk.X, expand=True, padx=(0, 8))

        def pick_img():
            p = filedialog.askopenfilename(filetypes=[("Image Files", "*.jpg *.jpeg *.png *.webp *.tif *.tiff"), ("All Files", "*.*")])
            if p:
                ent_meta.delete(0, tk.END)
                ent_meta.insert(0, p)

        def do_meta():
            p = ent_meta.get().strip().strip('"')
            if not p:
                messagebox.showwarning("Input Kosong", "Pilih atau masukkan path file gambar.")
                return
            res = collect_image_metadata(p)
            info = self._record_and_save([res])
            self.append_output("=== Metadata Gambar ===")
            self.append_output(json.dumps(res, indent=2, ensure_ascii=False))
            self.append_output(f"[+] Tersimpan di {info['latest_json']}")

        ttk.Button(row_meta, text="Pilih File...", command=pick_img).pack(side=tk.LEFT, padx=(0, 6))
        ttk.Button(row_meta, text="Ekstrak", style="Accent.TButton", command=do_meta).pack(side=tk.LEFT)

        # 6. Phishing Scanner
        f_phish = ttk.Frame(self.page_container, style="Card.TFrame", padding=16)
        self.frames["phishing"] = f_phish
        ttk.Label(f_phish, text="Phishing Scanner", style="Title.TLabel").pack(anchor="w")
        ttk.Label(f_phish, text="Analisis indikator risiko link: IP langsung, punycode, '@', subdomain berlebih, kata kunci umpan.", style="Muted.TLabel").pack(anchor="w", pady=(2, 10))
        row_phish = ttk.Frame(f_phish, style="Card.TFrame")
        row_phish.pack(fill=tk.X)
        ent_phish = ttk.Entry(row_phish)
        ent_phish.pack(side=tk.LEFT, fill=tk.X, expand=True, padx=(0, 8))

        def do_phish():
            u = ent_phish.get().strip()
            if not u:
                messagebox.showwarning("Input Kosong", "Masukkan URL/link untuk dipindai.")
                return
            res = scan_url_phishing(u)
            info = self._record_and_save([res])
            self.append_output("=== Phishing Scanner ===")
            self.append_output(f"URL    : {res['target']}")
            self.append_output(f"Risiko : {res['risk_level']} ({res['risk_score']}/100)")
            for r in res["reasons"]:
                self.append_output(f"  - {r}")
            self.append_output(f"[+] Tersimpan di {info['latest_json']}")

        ttk.Button(row_phish, text="Pindai Link", style="Accent.TButton", command=do_phish).pack(side=tk.LEFT)

        # 7. Cek Status & 404
        f_stat = ttk.Frame(self.page_container, style="Card.TFrame", padding=16)
        self.frames["status"] = f_stat
        ttk.Label(f_stat, text="HTTP Status Checker (Cek 404, 403, 301/302, 5xx, dll.)", style="Title.TLabel").pack(anchor="w")
        ttk.Label(f_stat, text="Masukkan satu atau beberapa URL (pisahkan dengan koma).", style="Muted.TLabel").pack(anchor="w", pady=(2, 10))
        row_stat = ttk.Frame(f_stat, style="Card.TFrame")
        row_stat.pack(fill=tk.X)
        ent_stat = ttk.Entry(row_stat)
        ent_stat.pack(side=tk.LEFT, fill=tk.X, expand=True, padx=(0, 8))
        var_force_stat = tk.BooleanVar(value=False)
        ttk.Checkbutton(row_stat, text="Paksa koneksi jika berisiko", variable=var_force_stat).pack(side=tk.LEFT, padx=(0, 8))

        def do_stat():
            raw = ent_stat.get().strip()
            urls = [x.strip() for x in raw.split(",") if x.strip()]
            if not urls:
                messagebox.showwarning("Input Kosong", "Masukkan minimal satu URL.")
                return
            self.append_output(f"[*] Mengecek status HTTP {len(urls)} URL...")

            def worker():
                return [check_http_status(u, force_fetch=var_force_stat.get()) for u in urls]

            def done(results, err):
                if err:
                    self.append_output(f"[!] Error: {err}")
                    return
                info = self._record_and_save(results)
                self.append_output("=== Hasil HTTP Status Checker ===")
                for r in results:
                    code_s = str(r["status_code"]) if r["status_code"] is not None else r["status_category"]
                    tag404 = " [404 NOT FOUND]" if r["is_404"] else ""
                    self.append_output(f"- {r['target']} -> [{code_s}]{tag404} {r['status_meaning']}")
                self.append_output(f"[+] Tersimpan di {info['latest_json']}")

            self._run_async_task(worker, done)

        ttk.Button(row_stat, text="Cek Status", style="Accent.TButton", command=do_stat).pack(side=tk.LEFT)

        # 8. WhatsApp OSINT
        f_wa = ttk.Frame(self.page_container, style="Card.TFrame", padding=16)
        self.frames["whatsapp"] = f_wa
        ttk.Label(f_wa, text="WhatsApp Open-Source Info (Lokasi, Bisnis & Tautan Publik)", style="Title.TLabel").pack(anchor="w")
        ttk.Label(f_wa, text="Format E.164, wilayah/operator, metadata publik wa.me, petunjuk lokasi/bisnis, dan kueri OSINT.", style="Muted.TLabel").pack(anchor="w", pady=(2, 10))
        row_wa = ttk.Frame(f_wa, style="Card.TFrame")
        row_wa.pack(fill=tk.X)
        ent_wa = ttk.Entry(row_wa)
        ent_wa.insert(0, "+6281234567890")
        ent_wa.pack(side=tk.LEFT, fill=tk.X, expand=True, padx=(0, 8))
        ttk.Label(row_wa, text="CC:").pack(side=tk.LEFT, padx=(0, 4))
        ent_cc = ttk.Entry(row_wa, width=6)
        ent_cc.insert(0, "62")
        ent_cc.pack(side=tk.LEFT, padx=(0, 8))

        def do_wa():
            ph = ent_wa.get().strip()
            cc = ent_cc.get().strip().lstrip("+") or "62"
            if not ph:
                messagebox.showwarning("Input Kosong", "Masukkan nomor WhatsApp.")
                return
            self.append_output(f"[*] Mengumpulkan info open-source WhatsApp: {ph} ...")
            self._run_async_task(
                lambda: collect_whatsapp_osint(ph, default_cc=cc),
                lambda res, err: self._handle_single_result("WhatsApp OSINT", res, err),
            )

        ttk.Button(row_wa, text="Analisis Nomor", style="Accent.TButton", command=do_wa).pack(side=tk.LEFT)

        # 9. Agregasi & File
        f_files = ttk.Frame(self.page_container, style="Card.TFrame", padding=16)
        self.frames["files"] = f_files
        ttk.Label(f_files, text="Agregasi Sesi & Folder Placeholder", style="Title.TLabel").pack(anchor="w")
        ttk.Label(f_files, text=f"Semua hasil tersimpan otomatis di {PLACEHOLDER_DIR}/ (JSON & CSV).", style="Muted.TLabel").pack(anchor="w", pady=(2, 10))

        def do_summary():
            info = save_report(self.session_records, self.session_tag)
            df = pd.json_normalize(self.session_records)
            summary = df["type"].value_counts().to_dict() if not df.empty and "type" in df.columns else {}
            self.append_output("=== Ringkasan Agregasi Sesi ===")
            self.append_output(json.dumps({"files": info, "summary_by_type": summary}, indent=2, ensure_ascii=False))

        ttk.Button(f_files, text="Simpan & Tampilkan Ringkasan", style="Accent.TButton", command=do_summary).pack(anchor="w")

    def _handle_single_result(self, title: str, res: dict | None, err: Exception | None) -> None:
        if err:
            self.append_output(f"[!] Error pada {title}: {err}")
            return
        info = self._record_and_save([res])
        self.append_output(f"=== {title} ===")
        self.append_output(json.dumps(res, indent=2, ensure_ascii=False))
        self.append_output(f"[+] Tersimpan di {info['latest_json']}")


if __name__ == "__main__":
    app = OsintTorGUI()
    app.mainloop()
