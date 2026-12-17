import asyncio
from datetime import datetime
import ipaddress
import json
import os
from pathlib import Path
import re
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

LOGO = r"""
   ___  ___ ___ _  _ _____   _____ ___  ___
  / _ \/ __|_ _| \| |_   _| |_   _/ _ \| _ \
 | (_) \__ \| || .` | | |     | || (_) |   /
  \___/|___/___|_|\_| |_|     |_| \___/|_|_\
          [ OsintTor - Interactive CLI ]
"""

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


def clear_terminal() -> None:
    os.system("cls" if os.name == "nt" else "clear")


def pause() -> None:
    input("\nTekan Enter untuk kembali ke menu OsintTor...")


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


# 0. Phishing Scanner & Antisipasi Link
def scan_url_phishing(url: str) -> dict:
    raw_url = url.strip()
    if not raw_url.startswith(("http://", "https://")):
        candidate = "http://" + raw_url
    else:
        candidate = raw_url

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
        risk_level = "BERISIKO TINGGI"
        safe_to_open = False
    elif score >= 25:
        risk_level = "WASPADA (SEDANG)"
        safe_to_open = False
    else:
        risk_level = "RENDAH (INDIKATIF AMAN)"
        safe_to_open = True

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


def anticipate_link_access(url: str, allow_prompt: bool = True) -> tuple[bool, dict]:
    scan = scan_url_phishing(url)
    if scan["safe_to_open"]:
        return True, scan

    print("\n[!] PERINGATAN ANTISIPASI LINK / PHISHING")
    print(f"    Target      : {scan['target']}")
    print(f"    Tingkat     : {scan['risk_level']} (Skor: {scan['risk_score']}/100)")
    for r in scan["reasons"]:
        print(f"    - {r}")

    if not allow_prompt:
        return False, scan

    ans = input("\nLanjutkan koneksi HTTP ke link ini? [y/N]: ").strip().lower()
    return ans in ("y", "yes"), scan


# 1. Pengumpulan Data Web & Berita (Dengan Antisipasi Link)
def collect_web_page(url: str, timeout: float = 8.0, skip_fetch: bool = False) -> dict:
    headers = {"User-Agent": "OsintTor-Bot/1.0 (+public-data-only)"}
    scan = scan_url_phishing(url)
    normalized_url = scan["normalized_url"]

    result = {
        "type": "web",
        "target": url,
        "phishing_risk_level": scan["risk_level"],
        "phishing_risk_score": scan["risk_score"],
        "phishing_reasons": scan["reasons"],
        "fetch_skipped": skip_fetch,
        "status_code": None,
        "final_url": None,
        "redirected_cross_domain": False,
        "title": None,
        "description": None,
        "links_count": 0,
        "sample_links": [],
        "error": None,
    }

    if skip_fetch:
        result["error"] = "Koneksi dibatalkan demi keamanan (antisipasi phishing)"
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


# 2. Pencarian Username Asinkron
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


async def _check_username(
    client: httpx.AsyncClient,
    username: str,
    platform: str,
    url_template: str,
    sem: asyncio.Semaphore,
) -> dict:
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
        tasks = [
            _check_username(client, username, plat, tmpl, sem)
            for plat, tmpl in DEFAULT_PLATFORMS.items()
        ]
        return await asyncio.gather(*tasks)


def collect_usernames(username: str) -> list[dict]:
    return asyncio.run(_collect_usernames_async(username))


def print_username_summary(results: list[dict]) -> None:
    print("\n=== Ringkasan Keberadaan Pengguna ===")
    for item in results:
        found = item.get("user_found")
        if found is True:
            badge = "[ADA]"
        elif found is False:
            badge = "[TIDAK ADA]"
        else:
            badge = "[CEK MANUAL]"
        print(f"- {item['platform']:<10} {badge:<13} -> {item['presence_status']} ({item['url']})")


# 3. Analisis Domain, DNS & HTTP Dasar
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

    http_status = None
    server_header = None
    http_error = None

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


# 4. Metadata File Gambar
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
                result["exif"] = {
                    ExifTags.TAGS.get(tag_id, str(tag_id)): str(value)
                    for tag_id, value in raw_exif.items()
                }
    except Exception as exc:
        result["error"] = str(exc)

    return result


# 5. Agregasi, Parsing & Ekspor (Placeholder Folder: JSON & CSV)
def _write_pair(records: list[dict], base_path: Path) -> tuple[Path, Path]:
    json_file = base_path.with_suffix(".json")
    csv_file = base_path.with_suffix(".csv")

    with json_file.open("w", encoding="utf-8") as f:
        json.dump(records, f, indent=2, ensure_ascii=False)

    df = pd.json_normalize(records)
    for col in df.columns:
        df[col] = df[col].apply(
            lambda v: json.dumps(v, ensure_ascii=False) if isinstance(v, (list, dict)) else v
        )
    df.to_csv(csv_file, index=False, encoding="utf-8")
    return json_file, csv_file


def save_report(
    records: list[dict],
    session_tag: str | None = None,
    placeholder_dir: Path = PLACEHOLDER_DIR,
) -> dict:
    placeholder_dir.mkdir(parents=True, exist_ok=True)
    tag = session_tag or datetime.now().strftime("%Y%m%d_%H%M%S")

    session_json, session_csv = _write_pair(records, placeholder_dir / f"osinttor_{tag}")
    latest_json, latest_csv = _write_pair(records, placeholder_dir / "osinttor_latest")

    return {
        "placeholder_dir": str(placeholder_dir),
        "session_json_path": str(session_json),
        "session_csv_path": str(session_csv),
        "latest_json_path": str(latest_json),
        "latest_csv_path": str(latest_csv),
        "total_records": len(records),
    }


def parse_saved_json(json_path: str) -> dict:
    path = Path(json_path)
    with path.open("r", encoding="utf-8") as f:
        data = json.load(f)

    df = pd.json_normalize(data)
    summary = df["type"].value_counts().to_dict() if not df.empty and "type" in df.columns else {}
    return {
        "file": str(path),
        "total_records": len(data) if isinstance(data, list) else 1,
        "summary_by_type": summary,
    }


# 7. HTTP Status & Link Checker (404, 403, 301/302, 5xx, dll.)
def check_http_status(url: str, timeout: float = 8.0, skip_fetch: bool = False) -> dict:
    headers = {"User-Agent": "OsintTor-StatusChecker/1.0 (+public-data-only)"}
    scan = scan_url_phishing(url)
    normalized_url = scan["normalized_url"]

    result = {
        "type": "http_status",
        "target": url,
        "normalized_url": normalized_url,
        "phishing_risk_level": scan["risk_level"],
        "phishing_risk_score": scan["risk_score"],
        "check_skipped": skip_fetch,
        "method_used": None,
        "status_code": None,
        "status_category": "SKIPPED",
        "status_meaning": "Pemeriksaan dibatalkan",
        "is_404": False,
        "is_broken_or_error": False,
        "redirect_chain": [],
        "final_url": None,
        "content_type": None,
        "error": None,
    }

    if skip_fetch:
        result["error"] = "Koneksi dibatalkan demi keamanan (antisipasi link/phishing)"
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


# 8. WhatsApp Open-Source Info (Maksimal Info Publik, Lokasi & Bisnis)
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
    # Deteksi pola jalan/alamat
    for m in re.findall(r"\b(?:jl\.?|jalan|komp\.?|komplek|blok|gedung|ged\.?|rt\s*\d+|rw\s*\d+|kec\.?|kel\.?|kab\.?|kota)\s+[^,;\n]{3,60}", clean_text, flags=re.IGNORECASE):
        location_hints.append(m.strip())

    # Deteksi kode pos 5 digit
    for postal in re.findall(r"\b\d{5}\b", clean_text):
        location_hints.append(f"Kode pos: {postal}")

    # Deteksi nama kota besar umum di Indonesia
    for city in INDONESIA_CITIES_HINT:
        if re.search(rf"\b{re.escape(city)}\b", lowered):
            location_hints.append(f"Kota/Wilayah: {city.title()}")

    business_hints: list[str] = []
    for kw in ("pt ", "cv ", "ud ", "toko ", "store ", "official", "klinik", "rs ", "rumah sakit", "cafe", "kopi", "restoran", "resto", "bengkel", "salon", "agency"):
        if re.search(rf"\b{re.escape(kw.strip())}\b", lowered):
            business_hints.append(f"Indikator entitas/bisnis: {kw.strip()}")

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

    wa_me_status = None
    wa_me_final_url = None
    wa_me_title = None
    og_title = None
    og_description = None
    og_url = None
    public_text_snippet = None
    wa_me_error = None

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
        "notes": [
            "Menggabungkan metadata format nomor, OpenGraph/teks publik wa.me, indikator lokasi/bisnis, dan kueri pencarian terbuka.",
            "Akun bisnis sering mencantumkan alamat/jam operasional pada profil atau halaman direktori publik; data privat yang tidak terekspos tidak diambil.",
        ],
        "error": wa_me_error,
    }


def show_menu() -> None:
    clear_terminal()
    print(LOGO)
    print(f"  Placeholder Hasil : {PLACEHOLDER_DIR}/")
    print("  [1] Pengumpulan Data Web & Berita (URL + Antisipasi Link)")
    print("  [2] Pencarian Username & Profil Publik")
    print("  [3] Analisis Domain, DNS & HTTP Dasar")
    print("  [4] Metadata File Gambar (EXIF)")
    print("  [5] Agregasi & Parsing File JSON Hasil")
    print("  [6] Phishing Scanner (Cek Keamanan Link/URL)")
    print("  [7] HTTP Status Checker (Cek 404, 403, 301/302, 5xx, dll.)")
    print("  [8] WhatsApp Open-Source Info (Lokasi, Bisnis & Tautan Publik)")
    print("  [0] Keluar")
    print("-" * 66)


def run_interactive_session() -> None:
    clear_terminal()
    session_records: list[dict] = []
    session_tag = datetime.now().strftime("%Y%m%d_%H%M%S")

    while True:
        show_menu()
        choice = input("Pilih menu [0-8]: ").strip()

        if choice == "1":
            target = input("Masukkan URL target (contoh: https://example.com): ").strip()
            if target:
                proceed, _ = anticipate_link_access(target, allow_prompt=True)
                res = collect_web_page(target, skip_fetch=not proceed)
                session_records.append(res)
                print("\nHasil Web & Berita:")
                print(json.dumps(res, indent=2, ensure_ascii=False))
                info = save_report(session_records, session_tag=session_tag)
                print(f"\nTersimpan di placeholder: {info['latest_json_path']} & {info['session_json_path']}")
            else:
                print("\nURL tidak boleh kosong.")
            pause()

        elif choice == "2":
            target = input("Masukkan username target: ").strip()
            if target:
                res_list = collect_usernames(target)
                session_records.extend(res_list)
                print_username_summary(res_list)
                print("\nDetail JSON:")
                print(json.dumps(res_list, indent=2, ensure_ascii=False))
                info = save_report(session_records, session_tag=session_tag)
                print(f"\nTersimpan di placeholder: {info['latest_json_path']} & {info['session_json_path']}")
            else:
                print("\nUsername tidak boleh kosong.")
            pause()

        elif choice == "3":
            target = input("Masukkan domain target (contoh: example.com): ").strip()
            if target:
                res = collect_domain_info(target)
                session_records.append(res)
                print("\nHasil Analisis Domain & DNS:")
                print(json.dumps(res, indent=2, ensure_ascii=False))
                info = save_report(session_records, session_tag=session_tag)
                print(f"\nTersimpan di placeholder: {info['latest_json_path']} & {info['session_json_path']}")
            else:
                print("\nDomain tidak boleh kosong.")
            pause()

        elif choice == "4":
            target = input("Masukkan path file gambar: ").strip().strip('"')
            if target:
                res = collect_image_metadata(target)
                session_records.append(res)
                print("\nHasil Metadata Gambar:")
                print(json.dumps(res, indent=2, ensure_ascii=False))
                info = save_report(session_records, session_tag=session_tag)
                print(f"\nTersimpan di placeholder: {info['latest_json_path']} & {info['session_json_path']}")
            else:
                print("\nPath file tidak boleh kosong.")
            pause()

        elif choice == "5":
            default_json = str(PLACEHOLDER_DIR / "osinttor_latest.json")
            target = input(f"Masukkan path file JSON [{default_json}]: ").strip().strip('"') or default_json
            try:
                summary = parse_saved_json(target)
                print("\nRingkasan Agregasi & Parsing:")
                print(json.dumps(summary, indent=2, ensure_ascii=False))
            except Exception as exc:
                print(f"\nGagal membaca file: {exc}")
            pause()

        elif choice == "6":
            target = input("Masukkan link/URL yang ingin dipindai: ").strip()
            if target:
                res = scan_url_phishing(target)
                session_records.append(res)
                print("\n=== Hasil Phishing Scanner ===")
                print(f"URL         : {res['target']}")
                print(f"Tingkat     : {res['risk_level']} (Skor: {res['risk_score']}/100)")
                print(f"Aman Dibuka : {'Ya' if res['safe_to_open'] else 'Tidak Disarankan'}")
                print("Indikator   :")
                for r in res["reasons"]:
                    print(f"  - {r}")
                print("\nDetail JSON:")
                print(json.dumps(res, indent=2, ensure_ascii=False))
                info = save_report(session_records, session_tag=session_tag)
                print(f"\nTersimpan di placeholder: {info['latest_json_path']} & {info['session_json_path']}")
            else:
                print("\nLink tidak boleh kosong.")
            pause()

        elif choice == "7":
            raw_input_urls = input("Masukkan URL (boleh lebih dari satu, pisahkan dengan koma): ").strip()
            urls = [u.strip() for u in raw_input_urls.split(",") if u.strip()]
            if urls:
                batch_results: list[dict] = []
                for u in urls:
                    proceed, _ = anticipate_link_access(u, allow_prompt=True)
                    res = check_http_status(u, skip_fetch=not proceed)
                    batch_results.append(res)
                    session_records.append(res)

                print("\n=== Hasil HTTP Status Checker ===")
                for r in batch_results:
                    code_str = str(r["status_code"]) if r["status_code"] is not None else "ERR"
                    flag_404 = " [404 NOT FOUND]" if r["is_404"] else ""
                    print(f"- {r['target']} -> [{code_str}]{flag_404} {r['status_meaning']}")
                    if r["final_url"]:
                        print(f"  Final URL : {r['final_url']}")
                    if r["error"]:
                        print(f"  Catatan   : {r['error']}")

                print("\nDetail JSON:")
                print(json.dumps(batch_results, indent=2, ensure_ascii=False))
                info = save_report(session_records, session_tag=session_tag)
                print(f"\nTersimpan di placeholder: {info['latest_json_path']} & {info['session_json_path']}")
            else:
                print("\nURL tidak boleh kosong.")
            pause()

        elif choice == "8":
            raw_phone = input("Masukkan nomor WhatsApp (contoh: +6281234567890 atau 081234567890): ").strip()
            cc = input("Kode negara default jika diawali 0 [62]: ").strip().lstrip("+") or "62"
            if raw_phone:
                res = collect_whatsapp_osint(raw_phone, default_cc=cc)
                session_records.append(res)
                print("\n=== Hasil WhatsApp Open-Source Info ===")
                print(f"Input Target   : {res['target']}")
                print(f"Format E.164   : {res['e164_format']} (Lokal: {res['local_format_hint'] or '-'})")
                print(f"Wilayah/Neg.   : {res['country_or_region']}")
                print(f"Operator       : {res['carrier_hint'] or 'Tidak tersedia dari metadata publik'}")
                print(f"Zona Waktu     : {', '.join(res['timezones']) if res['timezones'] else '-'}")
                print(f"Tautan wa.me   : {res['wa_me_url']} (HTTP {res['wa_me_http_status']})")
                print(f"OG / Page Title: {res['og_title'] or res['wa_me_page_title'] or '-'}")
                print(f"OG Description : {res['og_description'] or '-'}")
                print(f"Indikator Lok. : {', '.join(res['location_hints']) if res['location_hints'] else 'Tidak terdeteksi pada teks publik'}")
                print(f"Indikator Bisn.: {', '.join(res['business_hints']) if res['business_hints'] else 'Tidak terdeteksi pada teks publik'}")
                print("Kueri OSINT    :")
                for q in res["osint_search_queries"]:
                    print(f"  - {q}")
                print("\nDetail JSON:")
                print(json.dumps(res, indent=2, ensure_ascii=False))
                info = save_report(session_records, session_tag=session_tag)
                print(f"\nTersimpan di placeholder: {info['latest_json_path']} & {info['session_json_path']}")
            else:
                print("\nNomor WhatsApp tidak boleh kosong.")
            pause()

        elif choice == "0":
            clear_terminal()
            print("Keluar dari OsintTor. Sampai jumpa.")
            break

        else:
            print("\nPilihan tidak valid. Masukkan angka 0 sampai 8.")
            pause()


if __name__ == "__main__":
    run_interactive_session()
