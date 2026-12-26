import ipaddress
import json
import os
import re
import socket
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime
from html import unescape
from html.parser import HTMLParser
from pathlib import Path
from typing import Dict, List, Optional
from urllib.parse import urljoin, urlparse

import requests
from dotenv import load_dotenv
from fastapi import FastAPI, HTTPException
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse
from pydantic import BaseModel

load_dotenv()

app = FastAPI(title="Argus OSINT API", version="3.1")

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],  # Ganti dengan domain frontend saat sudah deploy ke publik
    allow_methods=["*"],
    allow_headers=["*"],
)

SERPER_API_KEY = os.getenv("SERPER_API_KEY")
BASE_DIR = Path(__file__).resolve().parent
QUOTA_FILE = Path.home() / ".argus_osint" / "quota.json"
DEFAULT_LIMIT = 2500


def load_quota() -> dict:
    if not QUOTA_FILE.exists():
        old = BASE_DIR / "quota.json"
        if old.exists():
            return json.loads(old.read_text(encoding="utf-8"))
        return {"limit": DEFAULT_LIMIT, "used": 0, "daily": {}}
    with open(QUOTA_FILE, "r", encoding="utf-8") as f:
        return json.load(f)


def save_quota_file(data: dict) -> None:
    QUOTA_FILE.parent.mkdir(parents=True, exist_ok=True)
    with open(QUOTA_FILE, "w", encoding="utf-8") as f:
        json.dump(data, f, indent=2)


def record_quota_usage(used_now: int) -> None:
    data = load_quota()
    today = datetime.now().strftime("%Y-%m-%d")
    data["used"] = data.get("used", 0) + used_now
    data.setdefault("daily", {})
    data["daily"][today] = data["daily"].get(today, 0) + used_now
    save_quota_file(data)


class TargetRequest(BaseModel):
    target: str
    dorks: Optional[Dict[str, str]] = None
    strict: bool = False
    deep_search: bool = True


class QuotaUpdateRequest(BaseModel):
    limit: Optional[int] = None
    reset: Optional[bool] = False


class SummarizeRequest(BaseModel):
    target: str
    results: dict


# ============== KONSTANTA & REGEX OSINT v3.0 ==============
INDO_REGIONS = [
    "Aceh", "Sumatera Utara", "Sumatera Barat", "Riau", "Kepulauan Riau", "Jambi",
    "Sumatera Selatan", "Bangka Belitung", "Bengkulu", "Lampung", "Banten",
    "DKI Jakarta", "Jakarta", "Jakarta Pusat", "Jakarta Utara", "Jakarta Barat",
    "Jakarta Selatan", "Jakarta Timur", "Jawa Barat", "Bandung", "Bekasi", "Bogor",
    "Depok", "Cirebon", "Tasikmalaya", "Sukabumi", "Cimahi", "Jawa Tengah",
    "Semarang", "Solo", "Surakarta", "Magelang", "Salatiga", "Tegal", "Pekalongan",
    "DI Yogyakarta", "Yogyakarta", "Jogja", "Sleman", "Bantul", "Jawa Timur",
    "Surabaya", "Malang", "Kota Malang", "Sidoarjo", "Gresik", "Kediri", "Blitar",
    "Madiun", "Pacitan", "Banyuwangi", "Genteng", "Jember", "Pasuruan",
    "Probolinggo", "Mojokerto", "Tulungagung", "Lamongan", "Nganjuk", "Tuban",
    "Ponorogo", "Trenggalek", "Lumajang", "Bondowoso", "Situbondo", "Bojonegoro",
    "Bali", "Denpasar", "Badung", "Nusa Tenggara Barat", "Mataram", "Lombok",
    "Nusa Tenggara Timur", "Kupang", "Kalimantan Barat", "Pontianak",
    "Kalimantan Tengah", "Palangka Raya", "Kalimantan Selatan", "Banjarmasin",
    "Kalimantan Timur", "Samarinda", "Balikpapan", "Kalimantan Utara", "Tarakan",
    "Sulawesi Utara", "Manado", "Sulawesi Tengah", "Palu", "Sulawesi Selatan",
    "Makassar", "Sulawesi Tenggara", "Kendari", "Gorontalo", "Sulawesi Barat",
    "Mamuju", "Maluku", "Ambon", "Maluku Utara", "Ternate", "Papua", "Jayapura",
    "Papua Barat", "Sorong", "Tangerang", "Tangerang Selatan", "Serang", "Cilegon",
    "Medan", "Padang", "Pekanbaru", "Batam", "Palembang", "Bandar Lampung",
]

SOCIAL_PATTERNS = [
    ("tiktok.com", r"https?://(?:www\.)?tiktok\.com/@([A-Za-z0-9._-]+)"),
    ("instagram.com", r"https?://(?:www\.)?instagram\.com/([A-Za-z0-9._-]+)/?(?:[?#]|$)"),
    ("linkedin.com", r"https?://(?:[a-z]{2,3}\.)?linkedin\.com/in/([A-Za-z0-9._%-]+)"),
    ("github.com", r"https?://(?:www\.)?github\.com/([A-Za-z0-9-]+)(?:[/?#]|$)"),
    ("x.com", r"https?://(?:www\.)?(?:x|twitter)\.com/([A-Za-z0-9_]+)(?:[/?#]|$)"),
    ("facebook.com", r"https?://(?:www\.|m\.)?facebook\.com/([A-Za-z0-9._-]+)(?:[/?#]|$)"),
    ("youtube.com", r"https?://(?:www\.)?youtube\.com/@([A-Za-z0-9._-]+)"),
    ("youtube.com", r"https?://(?:www\.)?youtube\.com/c/([A-Za-z0-9._%-]+)"),
    ("youtube.com", r"https?://(?:www\.)?youtube\.com/user/([A-Za-z0-9._%-]+)"),
    ("youtube.com", r"https?://(?:www\.)?youtube\.com/channel/(UC[A-Za-z0-9_-]+)"),
]

INVALID_SOCIAL_SLUGS = {
    "p", "reel", "reels", "explore", "stories", "share", "sharer", "hashtag",
    "search", "watch", "channel", "home", "login", "signup", "about", "help",
    "privacy", "terms", "settings", "notifications", "messages", "status", "i",
    "intent", "profile.php", "pages", "groups", "events", "marketplace", "video",
    "videos", "photo", "photos", "orgs", "features", "topics", "pricing",
}

SCHOOL_REGEX = re.compile(
    r"\b("
    r"(?:SD\s+Negeri|SMP\s+Negeri|SMA\s+Negeri|SMK\s+Negeri|MTs\s+Negeri|MA\s+Negeri|"
    r"SD\s+Swasta|SMP\s+Swasta|SMA\s+Swasta|SMK\s+Swasta|"
    r"SDN|SMPN|SMAN|SMKN|MTsN|MAN|SD|SMP|SMA|SMK|MTs|MI|MA|SMU|"
    r"Politeknik\s+Negeri|Politeknik\s+Elektronika|Politeknik\s+Manufaktur|Politeknik|"
    r"Universitas\s+Negeri|Universitas|Institut\s+Teknologi|Institut\s+Pertanian|Institut|"
    r"Sekolah\s+Tinggi|Akademi|"
    r"STMIK|STIE|STKIP|STIKES|UIN|IAIN|BINUS|ITB|ITS|UI|UGM|UNPAD|UNDIP|UNAIR|UB|IPB|"
    r"UNESA|UNS|UNY|UPI|UNHAS|USU|UNAND|UNSRI|UNLAM|UNMUL|UNUD|UM|"
    r"Polinema|Polban|Polines|PENS|PPNS|Telkom\s+University)(?!\/UX)"
    r"(?:\s+[A-Za-z0-9.&'-]+){0,6})",
    re.IGNORECASE,
)

SCHOOL_CANON_MAP = {
    r"^sman\b": "SMA Negeri",
    r"^smkn\b": "SMK Negeri",
    r"^smpn\b": "SMP Negeri",
    r"^sdn\b": "SD Negeri",
    r"^mtsn\b": "MTs Negeri",
    r"^man\b": "MA Negeri",
    r"^polinema\b": "Politeknik Negeri Malang",
    r"^polban\b": "Politeknik Negeri Bandung",
    r"^polines\b": "Politeknik Negeri Semarang",
    r"^pens\b": "Politeknik Elektronika Negeri Surabaya",
    r"^ppns\b": "Politeknik Perkapalan Negeri Surabaya",
}

# Daftar kata yang TIDAK PERNAH menjadi lanjutan nama sekolah/kampus (dipotong di sini)
SCHOOL_STOPWORDS = {
    # Preposisi & konjungsi
    "di", "ke", "dari", "dan", "atau", "yang", "untuk", "dengan", "pada", "oleh", "sebagai",
    "hingga", "sampai", "dalam", "antar", "tanpa", "serta", "maupun", "agar", "supaya",
    "karena", "sebab", "namun", "tetapi", "tapi", "melalui", "tentang", "mengenai",
    "terhadap", "menuju", "bersama", "antara", "sejak", "selama", "saat", "ketika",
    "if", "in", "at", "to", "for", "with", "and", "or", "by", "from", "on", "as", "who", "is", "are", "was",
    # Verba / kata sifat umum di bio LinkedIn / artikel / berita
    "siap", "berkarya", "berhasil", "meraih", "mengikuti", "menjadi", "pernah", "memenangkan",
    "adalah", "merupakan", "memiliki", "menempuh", "melanjutkan", "belajar", "berkuliah",
    "kuliah", "berasal", "tinggal", "aktif", "ikut", "terlibat", "menjabat", "bekerja",
    "mencari", "mengembangkan", "membangun", "membuka", "resmi", "dibuka", "menggelar",
    "mengadakan", "mengumumkan", "menerima", "lulus", "lulusan", "tamatan", "alumni",
    "terdaftar", "tercatat", "diterima", "berada", "terletak", "berlokasi", "hadir",
    "sekarang", "kini", "akan", "sudah", "telah", "sedang", "masih", "bisa", "dapat",
    "harus", "ingin", "mau", "suka", "gemar", "hobi", "berminat", "tertarik", "fokus",
    "berfokus", "berdedikasi", "berkomitmen", "bersemangat", "berprestasi", "unggul",
    "terbaik", "favorit", "berkualitas", "akreditasi", "terakreditasi", "berdiri", "juga",
    "tidak", "bukan", "hanya", "sangat", "cukup", "lebih", "paling", "baru", "lama",
    "saya", "aku", "kami", "kita", "mereka", "ia", "dia", "nya", "ini", "itu", "tersebut",
    "sebuah", "seorang", "para", "semua", "seluruh", "setiap", "beberapa", "banyak",
    # Kata akademik/dokumen yang sering menempel
    "jurusan", "program", "prodi", "studi", "fakultas", "departemen", "angkatan", "tahun",
    "kelas", "semester", "mahasiswa", "mahasiswi", "siswa", "siswi", "pelajar", "guru",
    "dosen", "kepala", "wakil", "ketua", "anggota", "peserta", "juara", "pemenang",
    "prestasi", "lomba", "olimpiade", "kompetisi", "ekstrakurikuler", "organisasi",
    "kab", "kabupaten", "kec", "kecamatan", "kel", "kelurahan", "prov", "provinsi",
    "pdf", "doc", "docx", "scribd", "slideshare", "repository", "jurnal", "skripsi",
    "tugas", "laporan", "hasil", "nilai", "daftar", "pengumuman", "peserta", "seleksi",
    "tka", "utbk", "snbt", "snbp", "ppdb", "fls3n", "fls2n", "osn", "o2sn", "lks", "pkm",
}

SCHOOL_ALLOWED_LOWER_CONNECTORS = {"of", "and", "&", "de", "la", "al", "bin", "binti"}

SCHOOL_KNOWN_SHORT = {
    "itb", "its", "ui", "ugm", "unpad", "undip", "unair", "ub", "ipb",
    "unesa", "uns", "uny", "upi", "unhas", "usu", "unand", "unsri",
    "unlam", "unmul", "unud", "polinema", "polban", "polines", "pens",
    "ppns", "binus",
}

# Panjang kata dasar untuk prefix sekolah
SCHOOL_PREFIX_WORDS = {
    "sma negeri", "smk negeri", "smp negeri", "sd negeri", "mts negeri", "ma negeri",
    "sma swasta", "smk swasta", "smp swasta", "sd swasta",
    "politeknik negeri", "politeknik elektronika", "politeknik manufaktur",
    "universitas negeri", "institut teknologi", "institut pertanian",
    "sekolah tinggi", "telkom university",
}

YEAR_RANGE_REGEX = re.compile(
    r"\b((?:19|20)\d{2})\s*(?:-|–|—|s\.d\.?|sd|hingga|sampai|to)\s*"
    r"((?:19|20)\d{2}|sekarang|saat\s+ini|present|now)\b",
    re.IGNORECASE,
)

SINGLE_YEAR_REGEX = re.compile(r"\b((?:19|20)\d{2})\b")

PHONE_REGEX = re.compile(
    r"(?:wa\.me/|\+62[\s-]?|62[\s-]?|0)(8[1-9][0-9][\s-]?[0-9]{3,4}[\s-]?[0-9]{3,5})\b"
)

URL_EXTRACT_REGEX = re.compile(r"""https?://[^\s\)\]>"']+""")

ACHIEVEMENT_TRIGGER = (
    r"(?:"
    r"juara(?:\s+(?:1|2|3|i{1,3}|satu|dua|tiga|harapan(?:\s+\d+)?|umum|favorit|terbaik|nasional|internasional|provinsi|kota|kabupaten))?"
    r"|medali\s+(?:emas|perak|perunggu)"
    r"|pemenang"
    r"|peraih\s+(?:medali|penghargaan|beasiswa|juara)"
    r"|finalis"
    r"|best\s+(?:paper|speaker|presenter|design|project|student|team|award)"
    r"|penghargaan"
    r"|award"
    r"|beasiswa"
    r"|(?:1st|2nd|3rd)\s+place"
    r")"
)

ACHIEVEMENT_REGEX = re.compile(
    r"\b(" + ACHIEVEMENT_TRIGGER + r")([^.;|\n]{0,110})",
    re.IGNORECASE,
)

LIST_SPLIT_REGEX = re.compile(
    r"(?=\b\d{1,3}\s*[\.\)-]?\s*" + ACHIEVEMENT_TRIGGER + r"\b)|[\n;|•]+",
    re.IGNORECASE,
)

YT_VIDEO_REGEX = re.compile(
    r"https?://(?:(?:www|m)\.)?(?:youtube\.com/(?:watch\?v=|shorts/)|youtu\.be/)([A-Za-z0-9_-]{6,})",
    re.IGNORECASE,
)

EVENT_CONTEXT_REGEX = re.compile(
    r"\b(FLS3N|FLS2N|OSN|KSN|O2SN|LKS|PKM|GEMASTIK|PIMNAS|KOMINFO|Olimpiade|Festival\s+dan\s+Lomba\s+Seni)\b[^.;|\n]{0,60}",
    re.IGNORECASE,
)


def _normalize(text: str) -> str:
    return re.sub(r"\s+", " ", (text or "").lower()).strip()


def _is_target_match(text: str, target: str) -> bool:
    norm_text = _normalize(text)
    norm_target = _normalize(target)
    if not norm_target:
        return False
    pattern = r"(?<![a-z0-9])" + re.escape(norm_target) + r"(?![a-z0-9])"
    return re.search(pattern, norm_text) is not None


def _school_dedupe_key(name: str) -> str:
    n = _normalize(name)
    for pat, repl in SCHOOL_CANON_MAP.items():
        if re.search(pat, n, re.IGNORECASE):
            n = re.sub(pat, repl.lower(), n, flags=re.IGNORECASE)
            break
    n = re.sub(r"[^a-z0-9\s]", " ", n)
    return re.sub(r"\s+", " ", n).strip()


def _prettify_school_name(name: str) -> str:
    n = re.sub(r"\s+", " ", name).strip(" .,:;|()[]{}-")
    for pat, repl in SCHOOL_CANON_MAP.items():
        if re.search(pat, n, re.IGNORECASE):
            return re.sub(pat, repl, n, flags=re.IGNORECASE)
    return n


def _clean_school_name(raw: str) -> str:
    # Potong di tanda baca pemisah klausa
    raw = re.split(r"[.;|\n,()\[\]{}]|\s[-–—]\s", raw)[0]
    raw = re.sub(r"\s+", " ", raw).strip(" .,:;|()[]{}-")
    if not raw:
        return ""

    tokens = raw.split()
    if not tokens:
        return ""

    # Tentukan berapa token milik prefix (mis. "Politeknik Negeri" = 2, "SMAN" = 1)
    first_two = " ".join(tokens[:2]).lower() if len(tokens) >= 2 else ""
    prefix_len = 2 if first_two in SCHOOL_PREFIX_WORDS else 1

    # Singkatan kampus standalone seperti "Polinema", "ITB", "UGM", "ITS"
    first_low = tokens[0].lower()
    kept = tokens[:prefix_len]

    for idx, tok in enumerate(tokens[prefix_len:]):
        tok_clean = tok.strip(" .,:;|()[]{}-'\"")
        tok_low = tok_clean.lower()

        if not tok_clean:
            break

        # Berhenti pada tahun (1990-2099) atau angka 4 digit+
        if re.fullmatch(r"(?:19|20)\d{2}", tok_clean):
            break

        # Berhenti pada stopword (mis. "siap", "untuk", "berkarya", "di", "dan", dll.)
        if tok_low in SCHOOL_STOPWORDS:
            break

        # Untuk kata biasa setelah prefix (bukan angka nomor sekolah seperti "1", "2", "IV"):
        # jika huruf awalnya kecil (mis. "siap", "berkarya", "yang", "di", "menjadi"),
        # itu kalimat biasa, bukan nama sekolah/kampus!
        is_number_or_roman = bool(re.fullmatch(r"\d{1,3}|[IVX]{1,4}", tok_clean))
        if not is_number_or_roman and tok_clean[0].islower() and tok_low not in SCHOOL_ALLOWED_LOWER_CONNECTORS:
            break

        # Khusus singkatan pendek seperti "Polinema"/"ITB"/"UI", jika sudah bukan "Universitas" dll., berhenti
        if first_low in SCHOOL_KNOWN_SHORT and idx >= 0:
            # Misalnya "Polinema Teknik Informatika" -> cukup "Polinema" (akan jadi Politeknik Negeri Malang)
            break

        kept.append(tok_clean)

        # Batas wajar nama sekolah/kampus: maks 5 token total (mis. "SMA Negeri 1 Genteng Banyuwangi" = 5)
        if len(kept) >= 5:
            break

    # Bersihkan kata sambung menggantung di akhir
    while kept and kept[-1].lower() in (SCHOOL_ALLOWED_LOWER_CONNECTORS | {"negeri", "swasta"}):
        if len(kept) <= prefix_len:
            break
        kept.pop()

    cleaned = " ".join(kept).strip(" .,:;-")
    if len(cleaned.split()) < 2 and cleaned.lower() not in SCHOOL_KNOWN_SHORT:
        return ""
    return _prettify_school_name(cleaned)


def _dedupe_schools(schools_map: dict) -> list:
    """
    Deduplikasi tingkat lanjut untuk mencegah entri duplikat / substring kotor:
    - "Politeknik Negeri Malang" dan "Politeknik Negeri Malang siap..." -> 1 entri bersih
    - "SMAN 1 Genteng" dan "SMA Negeri 1 Genteng" -> 1 entri bersih
    - Jika dua nama saling menjadi prefix (beda kata tambahan non-angka), pilih yang paling ringkas & bersih
    """
    items = list(schools_map.values())
    # Urutkan dari yang paling pendek (nama inti biasanya lebih pendek dari kalimat bocor)
    items.sort(key=lambda x: (len(_school_dedupe_key(x["name"]).split()), len(x["name"])))

    final = []
    for item in items:
        key = _school_dedupe_key(item["name"])
        key_words = key.split()
        merged = False

        for existing in final:
            ex_key = _school_dedupe_key(existing["name"])
            ex_words = ex_key.split()

            if key == ex_key:
                if not existing["period"] and item["period"]:
                    existing["period"] = item["period"]
                merged = True
                break

            # Jika existing adalah prefix utuh dari item (mis. "politeknik negeri malang" vs "politeknik negeri malang campus")
            # hanya gabung bila kata tambahannya bukan angka sekolah/kota spesifik (khusus SMA/SMK/SMP/SD yang sudah punya nomor)
            if len(ex_words) >= 3 and key_words[:len(ex_words)] == ex_words:
                has_school_num = any(re.fullmatch(r"\d{1,3}", w) for w in ex_words)
                is_univ = ex_words[0] in {"politeknik", "universitas", "institut", "akademi", "uin", "iain", "stmik", "stie"}
                if has_school_num or is_univ:
                    if not existing["period"] and item["period"]:
                        existing["period"] = item["period"]
                    merged = True
                    break

        if not merged:
            final.append(item)

    return final


def _extract_schools(text: str, url: str) -> list:
    found = []
    for m in SCHOOL_REGEX.finditer(text):
        first = m.group(1).split()[0]
        if first.lower() in {"sd", "mi", "ma", "man", "ui", "its", "ub", "um", "sma", "smk", "smp"} and len(first) <= 3 and first.islower():
            continue
        school = _clean_school_name(m.group(1))
        if not school:
            continue

        after_window = text[m.end():min(len(text), m.end() + 45)]
        before_window = text[max(0, m.start() - 25):m.start()]
        window = (
            after_window
            if (
                YEAR_RANGE_REGEX.search(after_window)
                or re.search(r"\b(saat\s+ini|mahasiswa|kuliah|aktif|sekarang|siswa|pelajar)\b", after_window, re.IGNORECASE)
            )
            else before_window
        )

        period = ""
        yr = YEAR_RANGE_REGEX.search(window)
        if yr:
            y2 = yr.group(2)
            if y2.lower() in {"sekarang", "present", "now"}:
                y2 = "saat ini"
            period = f"{yr.group(1)}-{y2}"
        elif re.search(r"\b(saat\s+ini|mahasiswa|kuliah|aktif|sekarang)\b", window, re.IGNORECASE):
            sy = SINGLE_YEAR_REGEX.search(window)
            period = f"{sy.group(1)}-saat ini" if sy else "saat ini"

        found.append({
            "name": school,
            "period": period,
            "source_url": url,
        })
    return found


def _extract_locations(text: str) -> list:
    found = []
    for m in re.finditer(r"\b((?:Kota|Kabupaten|Kab\.|Provinsi)\s+[A-Z][a-z]+(?:\s+[A-Z][a-z]+)?)\b", text):
        val = re.sub(r"\s+", " ", m.group(1)).strip()
        if val not in found:
            found.append(val)

    for region in sorted(INDO_REGIONS, key=len, reverse=True):
        pat = r"(?<![a-zA-Z])" + re.escape(region) + r"(?![a-zA-Z])"
        if re.search(pat, text, re.IGNORECASE):
            if not any(region.lower() in f.lower() for f in found):
                found.append(region)
    return found


def _extract_achievements_attributed(text: str, url: str, target: str, event_context: str = "") -> list:
    found = []
    seen_local = set()

    segments = [s.strip() for s in LIST_SPLIT_REGEX.split(text) if s and s.strip()]
    target_segments = [s for s in segments if _is_target_match(s, target)]

    for seg in target_segments:
        for m in ACHIEVEMENT_REGEX.finditer(seg):
            raw_phrase = (m.group(1) + m.group(2)).strip()
            raw_phrase = re.sub(
                r"\([^)]*" + re.escape(target.split()[0]) + r"[^)]*\)",
                "",
                raw_phrase,
                flags=re.IGNORECASE,
            )
            phrase = re.sub(r"\s+", " ", raw_phrase).strip(" .,:;-|()[]{}\"'")
            phrase = re.sub(
                r"\s+(?:dan|di|pada|yang|dengan|dalam|serta|untuk|dari|in|at|of|for|and)$",
                "",
                phrase,
                flags=re.IGNORECASE,
            ).strip(" .,:;-")
            phrase = re.sub(r"^\d{1,3}\s+", "", phrase).strip()
            if len(phrase.split()) < 2:
                continue

            if event_context and event_context.split()[0].lower() not in phrase.lower():
                if not re.search(r"\b(fls3n|fls2n|osn|lks|pkm|gemastik|o2sn)\b", phrase, re.IGNORECASE):
                    phrase = f"{phrase} ({event_context})"

            key = phrase.lower()
            if key in seen_local:
                continue
            seen_local.add(key)

            year_match = SINGLE_YEAR_REGEX.search(phrase)
            found.append({
                "title": phrase[0].upper() + phrase[1:],
                "year": year_match.group(1) if year_match else "",
                "source_url": url,
            })
    return found


def _social_handle_matches_target(username: str, target: str) -> bool:
    norm_user = re.sub(r"[^a-z0-9]", "", username.lower())
    norm_target = re.sub(r"[^a-z0-9]", "", _normalize(target))
    tokens = [t for t in re.split(r"\s+", _normalize(target)) if len(t) >= 3]

    if not norm_user or not norm_target:
        return False

    if norm_target in norm_user:
        return True

    # Wajib cocok ketat:
    # - Nama >= 3 kata: minimal 3 token cocok, ATAU token pertama/terakhir (nama unik) + 1 token lain
    # - Nama 2 kata: kedua token harus cocok
    # - Nama 1 kata: harus sama persis
    if len(tokens) >= 3:
        matched = [t for t in tokens if t in norm_user]
        anchor_hit = (tokens[0] in norm_user) or (tokens[-1] in norm_user)
        return len(matched) >= 3 or (anchor_hit and len(matched) >= 2)
    if len(tokens) == 2:
        return all(t in norm_user for t in tokens)

    return norm_user == norm_target


def _extract_socials(url: str, title: str, text: str, target: str) -> list:
    found = []
    combined_urls = [url] + URL_EXTRACT_REGEX.findall(text)
    name_matched = _is_target_match(text, target)

    for candidate in combined_urls:
        clean_url = candidate.split("&")[0]
        matched_account = False
        for platform, pattern in SOCIAL_PATTERNS:
            m = re.search(pattern, clean_url, re.IGNORECASE)
            if m:
                username = m.group(1).strip("./").lower()
                if not username or username in INVALID_SOCIAL_SLUGS or len(username) < 2:
                    continue
                if name_matched or _social_handle_matches_target(username, target):
                    found.append({
                        "username": username,
                        "platform": platform,
                        "url": clean_url.split("?")[0],
                        "kind": "akun",
                    })
                    matched_account = True
                    break

        if not matched_account and name_matched and YT_VIDEO_REGEX.search(clean_url):
            short_title = re.sub(r"\s*[-|•]\s*YouTube\s*$", "", (title or "").strip(), flags=re.IGNORECASE)
            if len(short_title) > 55:
                short_title = short_title[:52].rstrip() + "..."
            label = f"Video: {short_title}" if short_title else "Terkait di video"
            found.append({
                "username": label,
                "platform": "youtube.com",
                "url": clean_url,
                "kind": "video",
            })
    return found


def _extract_phones(text: str, url: str) -> list:
    found = []
    combined = f"{text}\n{url}"
    for m in PHONE_REGEX.finditer(combined):
        digits = re.sub(r"\D", "", m.group(1))
        if len(digits) < 9 or len(digits) > 13:
            continue
        number = "0" + digits
        win_start = max(0, m.start() - 35)
        win_end = min(len(combined), m.end() + 35)
        window = combined[win_start:win_end].lower()
        is_wa = any(k in window for k in ["wa.me", "whatsapp", " wa ", "wa:", "chat wa", "hubungi wa"])
        found.append({
            "number": number,
            "channel": "whatsapp" if is_wa else "telepon",
            "source_url": url,
        })
    return found


# ============== BACA ISI HALAMAN & DESKRIPSI YOUTUBE ==============
class _PageText(HTMLParser):
    BLOCK = {"p", "div", "li", "tr", "br", "h1", "h2", "h3", "h4", "h5", "table", "ul", "ol"}

    def __init__(self):
        super().__init__()
        self.parts, self.skip = [], 0

    def handle_starttag(self, tag, attrs):
        if tag in ("script", "style"):
            self.skip += 1
        self.parts.append("\n" if tag in self.BLOCK else " ")

    def handle_endtag(self, tag):
        if tag in ("script", "style"):
            self.skip = max(0, self.skip - 1)
        self.parts.append("\n" if tag in self.BLOCK else " ")

    def handle_data(self, data):
        if not self.skip:
            self.parts.append(data.replace("\n", " "))


def _is_public_url(url: str) -> bool:
    try:
        u = urlparse(url)
        if u.scheme not in ("http", "https"):
            return False
        return all(ipaddress.ip_address(a[4][0]).is_global for a in socket.getaddrinfo(u.hostname, None))
    except (OSError, ValueError, TypeError):
        return False


def _extract_youtube_meta(html: str) -> dict:
    title = ""
    desc = ""

    m_desc = re.search(r'"shortDescription":"((?:\\.|[^"\\])*)"', html)
    if m_desc:
        try:
            desc = json.loads(f'"{m_desc.group(1)}"')
        except Exception:
            desc = m_desc.group(1)

    if not desc:
        m_meta = re.search(r'<meta[^>]+(?:name="description"|property="og:description")[^>]+content="([^"]*)"', html, re.IGNORECASE)
        if m_meta:
            desc = unescape(m_meta.group(1))

    m_title = re.search(r'<meta[^>]+property="og:title"[^>]+content="([^"]*)"', html, re.IGNORECASE)
    if m_title:
        title = unescape(m_title.group(1))

    return {"title": title, "description": desc}


def _excerpt(html: str, target: str, url: str = "") -> str:
    if YT_VIDEO_REGEX.search(url or ""):
        yt = _extract_youtube_meta(html)
        full_yt = f"{yt['title']}\n{yt['description']}".strip()
        if full_yt and _is_target_match(full_yt, target):
            return full_yt[:2500]

    parser = _PageText()
    parser.feed(html)
    lines = [" ".join(x.split()) for x in "".join(parser.parts).split("\n")]
    lines = [x for x in lines if x]
    picked = []
    for i, line in enumerate(lines):
        if not _is_target_match(line, target):
            continue
        if i and not ACHIEVEMENT_REGEX.search(line) and ACHIEVEMENT_REGEX.search(lines[i - 1]):
            picked.append(lines[i - 1][:220])
        picked.append(line[:320])
    return " | ".join(picked[:8])


def fetch_excerpt(url: str, target: str) -> str:
    try:
        for _ in range(4):
            if not _is_public_url(url):
                return ""
            res = requests.get(
                url,
                timeout=8,
                allow_redirects=False,
                stream=True,
                headers={"User-Agent": "Mozilla/5.0 (compatible; ArgusOSINT/3.0)"},
            )
            if res.is_redirect:
                url = urljoin(url, res.headers["location"])
                continue
            if not res.ok or "html" not in res.headers.get("content-type", ""):
                return ""
            raw = res.raw.read(1_800_000, decode_content=True)
            return _excerpt(raw.decode(res.encoding or "utf-8", "replace"), target, url)
    except Exception:
        return ""
    return ""


def add_page_excerpts(target: str, results: dict) -> None:
    items = [i for group in results.values() for i in group]
    priority = [
        i["link"]
        for i in items
        if i.get("link") and (YT_VIDEO_REGEX.search(i["link"]) or _is_target_match(f"{i.get('title','')} {i.get('snippet','')}", target))
    ]
    others = [i["link"] for i in items if i.get("link") and i["link"] not in priority]
    links = list(dict.fromkeys(priority + others))[:14]

    with ThreadPoolExecutor(max_workers=6) as pool:
        texts = dict(zip(links, pool.map(lambda u: fetch_excerpt(u, target), links)))
    for i in items:
        i["page_text"] = texts.get(i.get("link"), "")


def _build_narrative(target: str, schools: list, locations: list, achievements: list, socials: list) -> str:
    parts = []
    if schools:
        school_names = ", ".join(s["name"] for s in schools[:2])
        parts.append(f"{target} tercatat terkait dengan {school_names}")
    else:
        parts.append(f"Profil publik untuk {target}")

    if locations:
        loc_str = ", ".join(l["name"] for l in locations[:2])
        parts[0] += f" ({loc_str})"

    if achievements:
        parts.append(f"memiliki catatan prestasi: {achievements[0]['title']}")

    if socials:
        platforms = sorted(set(s["platform"] for s in socials))
        parts.append(f"dan terdeteksi pada {', '.join(platforms[:3])}")

    return " — ".join(parts) + "."


def summarize_osint_results(target: str, results: dict) -> dict:
    total_items = 0
    verified_items = 0
    schools_map = {}
    locations_map = {}
    socials_map = {}
    achievements_map = {}
    phones_map = {}

    for category, items in (results or {}).items():
        for item in items:
            total_items += 1
            title = item.get("title", "") or ""
            snippet = item.get("snippet", "") or ""
            link = item.get("link", "") or ""
            page = item.get("page_text", "") or ""
            text = f"{title}. {snippet}"

            matched_name = bool(page) or _is_target_match(text, target)
            socials = _extract_socials(link, title, f"{text} {page}", target)

            if not matched_name and not socials:
                continue

            verified_items += 1

            if matched_name:
                full = f"{text}\n{page}" if page else text

                ev_match = EVENT_CONTEXT_REGEX.search(full)
                event_ctx = ev_match.group(0).strip(" .,:;-|") if ev_match else ""
                if event_ctx:
                    ev_yr = SINGLE_YEAR_REGEX.search(full)
                    if ev_yr and ev_yr.group(1) not in event_ctx:
                        event_ctx = f"{event_ctx} {ev_yr.group(1)}"

                for s in _extract_schools(full, link):
                    key = _school_dedupe_key(s["name"])
                    existing = schools_map.get(key)
                    if not existing:
                        schools_map[key] = s
                    else:
                        if len(s["name"]) > len(existing["name"]):
                            existing["name"] = s["name"]
                        if not existing["period"] and s["period"]:
                            existing["period"] = s["period"]

                for loc in _extract_locations(full):
                    lkey = loc.lower()
                    if lkey not in locations_map:
                        locations_map[lkey] = {"name": loc, "count": 0, "source_url": link}
                    locations_map[lkey]["count"] += 1

                for ach in _extract_achievements_attributed(full, link, target, event_ctx):
                    akey = re.sub(r"[^a-z0-9]", "", ach["title"].lower())[:45]
                    if akey not in achievements_map:
                        achievements_map[akey] = ach

                for p in _extract_phones(full, link):
                    pkey = p["number"]
                    existing = phones_map.get(pkey)
                    if not existing or (existing["channel"] != "whatsapp" and p["channel"] == "whatsapp"):
                        phones_map[pkey] = p

            for soc in socials:
                skey = f"{soc['platform']}:{soc['username'].lower()}"
                if skey not in socials_map:
                    socials_map[skey] = soc

    sorted_locations = sorted(locations_map.values(), key=lambda x: x["count"], reverse=True)[:4]
    schools_list = _dedupe_schools(schools_map)
    socials_list = list(socials_map.values())
    achievements_list = list(achievements_map.values())
    phones_list = list(phones_map.values())

    ringkasan_singkat = (
        _build_narrative(target, schools_list, sorted_locations, achievements_list, socials_list)
        if verified_items > 0
        else f'Belum ditemukan cukup bukti terverifikasi di sumber publik untuk nama persis "{target}".'
    )

    return {
        "nama": target,
        "ringkasan_singkat": ringkasan_singkat,
        "status": "terverifikasi" if verified_items > 0 else "tidak_cukup_bukti",
        "total_sumber": total_items,
        "sumber_terverifikasi": verified_items,
        "sekolah": schools_list,
        "alamat": sorted_locations,
        "media_sosial": socials_list,
        "pencapaian": achievements_list,
        "nomor_telepon": phones_list,
        "metode": "Argus AI Summarizer v3.1 (Anti-Bug Sekolah + Atribusi Ketat)",
    }


def search_serper(query: str, strict: bool = False) -> list:
    url = "https://google.serper.dev/search"
    headers = {
        "X-API-KEY": SERPER_API_KEY,
        "Content-Type": "application/json",
    }
    payload = {"q": query, "num": 10 if strict else 7}
    if strict:
        payload["autocorrect"] = False
    res = requests.post(url, headers=headers, json=payload, timeout=15)
    if res.status_code != 200:
        return []
    return res.json().get("organic", [])


@app.get("/")
def root():
    return {"status": "ok", "service": "Argus OSINT API v3.1"}


@app.get("/app")
def dashboard():
    return FileResponse(BASE_DIR / "index.html")


@app.get("/api/quota")
def get_quota():
    data = load_quota()
    limit = data.get("limit", DEFAULT_LIMIT)
    used = data.get("used", 0)
    return {
        "limit": limit,
        "used": used,
        "remaining": max(0, limit - used),
        "daily": data.get("daily", {}),
    }


@app.post("/api/quota/update")
def update_quota(req: QuotaUpdateRequest):
    data = load_quota()
    if req.reset:
        data["used"] = 0
        data["daily"] = {}
    if req.limit is not None:
        if req.limit < 1:
            raise HTTPException(status_code=400, detail="Limit kuota harus lebih dari 0.")
        data["limit"] = req.limit
    save_quota_file(data)
    return get_quota()


@app.post("/api/osint")
def run_osint(req: TargetRequest):
    if not SERPER_API_KEY:
        raise HTTPException(
            status_code=500,
            detail="SERPER_API_KEY belum diisi. Buat file .env dengan SERPER_API_KEY=api_key_kamu",
        )

    target = req.target.strip()
    if not target:
        raise HTTPException(status_code=400, detail="Nama target tidak boleh kosong.")

    if req.dorks and len(req.dorks) > 0:
        dorks = dict(req.dorks)
    else:
        slug = target.lower().replace(" ", "-")
        compact = target.lower().replace(" ", "")
        dorks = {
            "Dokumen Publik": f'filetype:pdf OR filetype:docx "{target}"',
            "Mention / Intext": f'intext:"{target}"',
            "Profil & URL": f'inurl:"{slug}" OR inurl:"{compact}"',
            "LinkedIn": f'site:linkedin.com/in/ "{target}"',
            "Akademik & Riset": f'site:.ac.id OR site:.edu "{target}"',
            "Berita & Artikel": f'intitle:"{target}" (berita OR wawancara OR profil)',
            "YouTube": f'site:youtube.com "{target}"',
        }

    if req.deep_search:
        dorks.setdefault("Pencarian Umum (Exact)", f'"{target}"')
        dorks.setdefault(
            "Prestasi & Sekolah (Auto)",
            f'"{target}" (juara OR prestasi OR fls3n OR fls2n OR osn OR lomba OR sman OR smkn OR sma OR smk OR politeknik OR universitas)',
        )

    results = {}
    used_credits = 0
    for category, query in dorks.items():
        raw = search_serper(query, req.strict)
        used_credits += 1
        results[category] = [
            {
                "title": item.get("title", ""),
                "link": item.get("link", ""),
                "snippet": item.get("snippet", ""),
            }
            for item in raw
        ]

    record_quota_usage(used_credits)

    add_page_excerpts(target, results)
    summary = summarize_osint_results(target, results)

    return {
        "target": target,
        "used_this_scan": used_credits,
        "results": results,
        "summary": summary,
    }


@app.post("/api/summarize")
def run_summarize(req: SummarizeRequest):
    target = req.target.strip()
    if not target:
        raise HTTPException(status_code=400, detail="Nama target tidak boleh kosong.")
    return summarize_osint_results(target, req.results)
