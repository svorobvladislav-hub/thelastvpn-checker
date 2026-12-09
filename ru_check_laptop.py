#!/usr/bin/env python3
"""
RU-ЧЕКЕР ДЛЯ НОУТБУКА (v3.1 — МАКСИМУМ ИСТОЧНИКОВ + ПРИОРИТЕТ ПРОВЕРЕННЫХ + ЖИВОЙ PROBE):
1. По 2 лучших сервера на каждую страну мира (#1 — проверенный долгожитель, #2 — быстрый резерв) + Авто.
2. Приоритетная очередь:
   - Тир 1: Пре-проверенные и RU-оптимизированные репозитории (igareck, kort0881, 0xRadikal/verified, Au1rxx/all-verified,
     Diversan313/alive, FastNodes/verified, SVM/alive-stable, MahanKenway/reachable, OpenRay/top100, FLAT447 и др.)
   - Тир 2: 55+ прямых страновых веток + автопарсинг свежих подписок с GitHub
3. Исправлен провал probe на Windows:
   - Встроенный DNS в Xray-конфиг (1.1.1.1 / 8.8.8.8), allowInsecure для TLS-нод, 150 TCP-потоков -> 28 Xray-потоков
4. Реальный отбор RU-трамплинов для белых списков (без лишней обрезки по регулярке SNI).
"""

import base64
import concurrent.futures
import hashlib
import copy
import json
import gzip
import gc
import os
import platform
import random
import re
import html
import shutil
import socket
import ipaddress
import subprocess
import sys
try:
    sys.stdout.reconfigure(line_buffering=True)
except Exception:
    pass
import tempfile
import threading
import time
import zipfile
from urllib.parse import parse_qs, quote, unquote, urlparse

try:
    import requests
except ImportError:
    print("Устанавливаю requests и pysocks...")
    subprocess.check_call([sys.executable, "-m", "pip", "install", "-q", "requests[socks]", "pysocks"])
    import requests

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
IS_WIN = platform.system().lower().startswith("win")
if ("\\temp\\" in BASE_DIR.lower()) or ("/temp/" in BASE_DIR.lower()) or (".zip" in BASE_DIR.lower()):
    DATA_DIR = os.path.join(os.path.expanduser("~"), "TheLastVPN_Checker")
else:
    DATA_DIR = BASE_DIR
os.makedirs(DATA_DIR, exist_ok=True)

XRAY_DIR = os.path.join(DATA_DIR, "xray_bin")
XRAY_BIN = os.path.join(XRAY_DIR, "xray.exe" if IS_WIN else "xray")
SINGBOX_BIN = os.path.join(XRAY_DIR, "sing-box.exe" if IS_WIN else "sing-box")

OUT_SUB = os.path.join(DATA_DIR, "ru_working_sub.txt")
OUT_JSON = os.path.join(DATA_DIR, "verified_pools.json")
OUT_BACKUP = os.path.join(DATA_DIR, "verified_pools.bak.json")
OUT_RESERVE = os.path.join(DATA_DIR, "verified_pools_reserve.json")
GDRIVE_DIR = os.environ.get("GDRIVE_POOLS_DIR", "")

CF_UPLOAD_URL = os.environ.get("TLV_CF_UPLOAD_URL", "https://thelastvpn.svorob-4vladislav.workers.dev/api/admin/upload-ru-pools")
CF_LOG_URL = os.environ.get("TLV_CF_LOG_URL", "https://thelastvpn.svorob-4vladislav.workers.dev/api/admin/ru-checker-log")
CF_SECRET = os.environ.get("TLV_CF_SECRET", "")
CLOUD_RU_MODE = ("--cloud-ru" in sys.argv) or (os.environ.get("TLV_CLOUD_RU") == "1")

MASS_COUNTRIES = {"DE", "NL", "US", "FR", "GB"}
GAMING_COUNTRIES = {"FI", "PL", "SE", "LV", "EE", "LT", "DE", "NL", "KZ", "CZ", "AT", "NO", "DK"}
YT_NOADS_COUNTRIES = {"AL", "AM", "MD", "MN", "MM", "UZ", "KG", "TJ", "BS", "AD", "MC"}
AI_CLEAN_COUNTRIES = {
    "NL", "DE", "FI", "SE", "GB", "PL", "US", "CA", "JP", "SG", "CH",
    "FR", "AT", "CZ", "NO", "IT", "ES", "IE", "AU", "KR", "EE", "LV", "LT", "RO", "BG",
}

NODES_PER_COUNTRY = 20
MAX_RTT_MS = 2200

TCP_WORKERS = 320
XRAY_WORKERS = 52
XRAY_BATCH_CONCURRENCY = 2
if not IS_WIN:
    try:
        with open("/proc/meminfo", "r", encoding="utf-8") as _mf:
            for _ml in _mf:
                if _ml.startswith("MemTotal:"):
                    _kb = int(_ml.split()[1])
                    if _kb <= 2_600_000:
                        TCP_WORKERS = 220
                        XRAY_WORKERS = 28
                        XRAY_BATCH_CONCURRENCY = 1
                    break
    except Exception:
        pass
for _i, _arg in enumerate(sys.argv):
    if _arg == "--workers" and _i + 1 < len(sys.argv):
        try:
            XRAY_WORKERS = max(8, min(96, int(sys.argv[_i + 1])))
        except ValueError:
            pass

LAST_UPLOADED_HASH = None
UPLOAD_LOCK = threading.Lock()
LAST_INCREMENTAL_UPLOAD_TS = 0.0
LOCAL_PUBLIC_IP = None

OUT_SRC_STATS = os.path.join(DATA_DIR, "source_stats.json")
OUT_COUNTRY_MISS = os.path.join(DATA_DIR, "country_miss.json")
TARGET_HUNT_COUNTRIES = {
    "GL": "Greenland", "DK": "Denmark", "LT": "Lithuania", "NO": "Norway", "FI": "Finland", "SE": "Sweden", "EE": "Estonia",
    "AT": "Austria", "BE": "Belgium", "GB": "United Kingdom", "DE": "Germany", "IE": "Ireland", "LU": "Luxembourg", "NL": "Netherlands", "FR": "France", "CH": "Switzerland",
    "BG": "Bulgaria", "HU": "Hungary", "MD": "Moldova", "PL": "Poland", "RO": "Romania", "SK": "Slovakia", "UA": "Ukraine", "CZ": "Czech",
    "AL": "Albania", "GR": "Greece", "ES": "Spain", "IT": "Italy", "CY": "Cyprus", "PT": "Portugal", "MK": "Macedonia", "RS": "Serbia", "SI": "Slovenia", "HR": "Croatia",
    "AZ": "Azerbaijan", "GE": "Georgia", "AE": "UAE", "TR": "Turkey", "KZ": "Kazakhstan", "UZ": "Uzbekistan", "IN": "India", "HK": "Hong Kong", "KR": "Korea", "JP": "Japan",
    "VN": "Vietnam", "ID": "Indonesia", "MY": "Malaysia", "SG": "Singapore", "TH": "Thailand", "PH": "Philippines",
    "AR": "Argentina", "BR": "Brazil", "CA": "Canada", "CO": "Colombia", "MX": "Mexico", "PE": "Peru", "US": "United States", "CL": "Chile",
    "EG": "Egypt", "NG": "Nigeria", "ZA": "South Africa", "AU": "Australia", "NZ": "New Zealand",
}

def load_country_miss() -> dict:
    if not os.path.exists(OUT_COUNTRY_MISS):
        return {}
    try:
        with open(OUT_COUNTRY_MISS, "r", encoding="utf-8") as f:
            d = json.load(f)
        return d if isinstance(d, dict) else {}
    except Exception:
        return {}

def save_country_miss(d: dict):
    try:
        tmp = OUT_COUNTRY_MISS + ".tmp"
        with open(tmp, "w", encoding="utf-8") as f:
            json.dump(d, f, ensure_ascii=False)
        os.replace(tmp, OUT_COUNTRY_MISS)
    except Exception:
        pass

SOURCE_STATS = {}
SOURCE_STATS_LOCK = threading.Lock()


def load_source_stats():
    if not os.path.exists(OUT_SRC_STATS):
        return
    try:
        with open(OUT_SRC_STATS, "r", encoding="utf-8") as f:
            data = json.load(f)
        if isinstance(data, dict):
            with SOURCE_STATS_LOCK:
                SOURCE_STATS.update(data)
    except Exception:
        pass


def save_source_stats():
    try:
        with SOURCE_STATS_LOCK:
            snap = dict(SOURCE_STATS)
        tmp = OUT_SRC_STATS + ".tmp"
        with open(tmp, "w", encoding="utf-8") as f:
            json.dump(snap, f, ensure_ascii=False)
        os.replace(tmp, OUT_SRC_STATS)
    except Exception:
        pass


def record_source_outcome(src_name: str, ok: bool):
    if not src_name:
        return
    with SOURCE_STATS_LOCK:
        st = SOURCE_STATS.setdefault(src_name, {"ok": 0, "fail": 0, "lastTs": 0})
        st["ok" if ok else "fail"] += 1
        st["lastTs"] = int(time.time())


def get_source_priority(src_name: str) -> float:
    with SOURCE_STATS_LOCK:
        st = SOURCE_STATS.get(src_name)
    if not st:
        return 0.5  # Новый источник — средний приоритет для разведки
    ok = st.get("ok", 0)
    fail = st.get("fail", 0)
    total = ok + fail
    if total < 10:
        return 0.5 + (ok * 0.05)
    return (ok + 1.0) / (total + 5.0)


COOLDOWN_CACHE = {}
UPTIME_HITS = {}
COOLDOWN_LOCK = threading.Lock()
DISCOVERED_URLS_CACHE = set()

RU_WHITELIST_SOURCES = [
    ("tgproxypink_keys", "https://tgproxy.pink/keys/", 250),
    ("freevpnkeys_ru", "https://freevpnkeys.com/api/v1/keys?protocol=vless,hysteria2,trojan&for_russia=1&max_ping=600&min_reputation=0.7&min_uptime=0.75&sort=reputation&limit=250&format=plain", 300),
    ("freevpnkeys_hy2", "https://freevpnkeys.com/api/v1/keys?protocol=hysteria2&for_russia=1&min_reputation=0.5&sort=reputation&limit=150&format=plain", 200),
    ("vpnkeys_me_ru", "https://vpnkeys.me/api/v1/keys?protocol=vless,hysteria2,trojan&for_russia=1&min_reputation=0.6&sort=reputation&limit=250&format=plain", 300),
    ("telegavpn_pages", "https://telegavpn.github.io/", 250),
    ("myapp_mobile_wl", "https://cdn.jsdelivr.net/gh/indelingDanil/MyAppVPN-subs@output/mobile.txt", 400),
    ("myapp_ru_wl", "https://cdn.jsdelivr.net/gh/indelingDanil/MyAppVPN-subs@output/by-country/RU.txt", 350),
    ("rom5n_wl_ru", "https://cdn.jsdelivr.net/gh/rom5n/whitelist-download@main/whitelist.txt", 350),
    ("solovyov_wl_ru", "https://cdn.jsdelivr.net/gh/solovyov-jenya2004/all_subs@main/sub.txt", 350),
    ("ru_zieng2_univ", "https://cdn.jsdelivr.net/gh/zieng2/wl@main/vless_universal.txt", 600),
    ("ru_igareck_cidr_chk", "https://raw.githack.com/igareck/vpn-configs-for-russia/main/WHITE-CIDR-RU-checked.txt", 450),
    ("ru_igareck_cidr_all", "https://raw.githack.com/igareck/vpn-configs-for-russia/main/WHITE-CIDR-RU-all.txt", 450),
    ("ru_igareck_mob1", "https://raw.githack.com/igareck/vpn-configs-for-russia/main/Vless-Reality-White-Lists-Rus-Mobile.txt", 300),
    ("ru_igareck_mob2", "https://bitbucket.org/igareck/vpn-configs-for-russia/raw/main/Vless-Reality-White-Lists-Rus-Mobile.txt", 300),
    ("ru_igareck_sni", "https://raw.githack.com/igareck/vpn-configs-for-russia/main/WHITE-SNI-RU-all.txt", 400),
    ("ru_zieng2_vless", "https://cdn.jsdelivr.net/gh/zieng2/wl@main/vless.txt", 350),
    ("ru_zieng2_lite", "https://cdn.jsdelivr.net/gh/zieng2/wl@main/vless_lite.txt", 300),
    ("ru_diversan_bs", "https://cdn.jsdelivr.net/gh/Diversan313/apex-parser@main/subs/main/alive_bs.txt", 400),
    ("ru_tiagorrg_cidr", "https://cdn.jsdelivr.net/gh/tiagorrg/vless-checker@main/WHITE-CIDR-RU-checked.txt", 350),
    ("ru_solovyov_subs", "https://cdn.jsdelivr.net/gh/solovyov-jenya2004/all_subs@main/sub.txt", 350),
    ("ru_vsvavan_cidr", "https://cdn.jsdelivr.net/gh/vsvavan2/vpn-config-rkn@main/output/WHITE-CIDR-RU-checked.txt", 350),
    ("ru_kort_best1", "https://cdn.jsdelivr.net/gh/kort0881/vpn-checker-backend@main/checked/RU_Best/ru_white_part1.txt", 350),
    ("ru_kort_best2", "https://cdn.jsdelivr.net/gh/kort0881/vpn-checker-backend@main/checked/RU_Best/ru_white_part2.txt", 350),
    ("ru_kort_best3", "https://cdn.jsdelivr.net/gh/kort0881/vpn-checker-backend@main/checked/RU_Best/ru_white_part3.txt", 350),
    ("ru_kort_sni", "https://cdn.jsdelivr.net/gh/kort0881/vpn-vless-configs-russia@main/data/githubmirror/ru-sni/vless.txt", 350),
    ("ru_kort_sni_loc", "https://cdn.jsdelivr.net/gh/kort0881/vpn-vless-configs-russia@main/data/githubmirror/ru-sni-local/vless.txt", 300),
    ("ru_shatak", "https://cdn.jsdelivr.net/gh/ShatakVPN/ConfigForge-V2Ray@main/configs/ru/all.txt", 300),
    ("ru_delta", "https://cdn.jsdelivr.net/gh/Delta-Kronecker/V2ray-Config@main/config/countries/ru.txt", 300),
    ("ru_aviamasters", "https://raw.githack.com/aviamastersgh/vpn-free-russia/main/ru_configs.txt", 300),
    ("ru_avencores_24", "https://cdn.jsdelivr.net/gh/AvenCores/goida-vpn-configs@main/githubmirror/24.txt", 300),
    ("ru_avencores_25", "https://cdn.jsdelivr.net/gh/AvenCores/goida-vpn-configs@main/githubmirror/25.txt", 300),
    ("ru_avencores_26", "https://cdn.jsdelivr.net/gh/AvenCores/goida-vpn-configs@main/githubmirror/26.txt", 300),
    ("ru_myappvpn_rel", "https://cdn.jsdelivr.net/gh/indelingDanil/MyAppVPN-subs@output/reality.txt", 400),
    ("ru_kort_best4", "https://cdn.jsdelivr.net/gh/kort0881/vpn-checker-backend@main/checked/RU_Best/ru_white_part4.txt", 350),
    ("ru_hidashimora_32", "https://cdn.jsdelivr.net/gh/Hidashimora/free-vpn-anti-rkn@main/subs/32.txt", 350),
    ("ru_hidashimora_33", "https://cdn.jsdelivr.net/gh/Hidashimora/free-vpn-anti-rkn@main/subs/33.txt", 350),
    ("ru_hidashimora_34", "https://cdn.jsdelivr.net/gh/Hidashimora/free-vpn-anti-rkn@main/subs/34.txt", 350),
    ("ru_vsvavan_sni", "https://cdn.jsdelivr.net/gh/vsvavan2/vpn-config-rkn@main/output/WHITE-SNI-RU-all.txt", 350),
    ("ru_flat_bs", "https://cdn.jsdelivr.net/gh/FLAT447/v2ray-lists@main/sources/output/WHITE_FULL.txt", 350),
]

COUNTRY_CODES_SHATAK = [
    "ae", "al", "am", "ar", "at", "au", "az", "be", "bg", "br", "ca", "ch", "cl", "co", "cy", "cz",
    "de", "dk", "ee", "eg", "es", "fi", "fr", "gb", "ge", "gr", "hk", "hr", "hu", "id", "ie", "il",
    "in", "it", "jp", "kr", "kz", "lt", "lu", "lv", "md", "mk", "mx", "my", "ng", "nl", "no", "nz",
    "pe", "ph", "pl", "pt", "ro", "rs", "se", "sg", "si", "sk", "th", "tr", "ua", "us", "uz", "vn", "za",
]
COUNTRY_CODES_DELTA = [
    "ae", "al", "am", "ar", "at", "au", "az", "be", "bg", "br", "ca", "ch", "cl", "co", "cy", "cz",
    "de", "dk", "ee", "eg", "es", "fi", "fr", "gb", "ge", "gr", "hk", "hr", "hu", "id", "ie", "il",
    "in", "it", "jp", "kr", "kz", "lt", "lu", "lv", "md", "mk", "mn", "mx", "my", "ng", "nl", "no",
    "nz", "pe", "ph", "pl", "pt", "ro", "rs", "se", "sg", "si", "sk", "th", "tr", "tw", "ua", "us",
    "uz", "vn", "za",
]
COUNTRY_CODES_FASTNODES = [
    "AE", "AL", "AM", "AR", "AT", "AU", "AZ", "BE", "BG", "BR", "CA", "CH", "CL", "CO", "CY", "CZ",
    "DE", "DK", "EE", "EG", "ES", "FI", "FR", "GB", "GE", "GR", "HK", "HR", "HU", "ID", "IE", "IL",
    "IN", "IS", "IT", "JP", "KR", "KZ", "LT", "LU", "LV", "MD", "MK", "MT", "MX", "MY", "NG", "NL",
    "NO", "NZ", "PE", "PH", "PL", "PT", "RO", "RS", "SE", "SG", "SI", "SK", "TH", "TR", "UA", "US",
    "UZ", "VN", "ZA",
]

# ТИР 1: Проверенные живые и RU-оптимизированные репозитории (проверяются первыми!)
TIER1_NAMES = {
    "tgproxypink_keys",
    "freevpnkeys_ru",
    "freevpnkeys_hy2",
    "vpnkeys_me_ru",
    "telegavpn_pages",
    "myappvpn_reality", "myappvpn_vless", "igareck_mob", "igareck_all", "igareck_trojan",
    "zieng2_wl", "kort_clean", "kort_ru_best", "aviamasters", "aviamasters_all",
    "avencores_26", "avencores_25", "avencores_24", "0xRadikal_google", "0xRadikal_fast",
    "0xRadikal_verified", "0xRadikal_secure", "0xRadikal_top100",
    "au1rxx_v1", "au1rxx_v2", "au1rxx_v3", "au1rxx_s1", "au1rxx_s2",
    "diversan_full", "diversan_bl", "diversan_bs", "fn_verified", "fn_verified_tls",
    "fn_curated", "fn_top", "svm_alive", "luxxuria_ping", "pusheen_fast",
    "svinakraft_fast", "svinakraft_top", "sakha_top100", "sakha_valid",
    "flat_black_full", "flat_black_lte", "telegavpn_all", "noah_fast", "noah_top100",
}

SOURCES = [
    # --- Тир 1: Проверенные живые и RU-оптимизированные ---
    ("myappvpn_reality", "https://cdn.jsdelivr.net/gh/indelingDanil/MyAppVPN-subs@output/reality.txt", 600),
    ("myappvpn_vless", "https://cdn.jsdelivr.net/gh/indelingDanil/MyAppVPN-subs@output/vless.txt", 400),
    ("igareck_mob", "https://raw.githack.com/igareck/vpn-configs-for-russia/main/BLACK_VLESS_RUS_mobile.txt", 500),
    ("igareck_all", "https://raw.githack.com/igareck/vpn-configs-for-russia/main/BLACK_VLESS_RUS.txt", 500),
    ("igareck_trojan", "https://raw.githack.com/igareck/vpn-configs-for-russia/main/BLACK_SS+All_RUS.txt", 350),
    ("zieng2_wl", "https://cdn.jsdelivr.net/gh/zieng2/wl@main/vless_universal.txt", 300),
    ("kort_clean", "https://cdn.jsdelivr.net/gh/kort0881/vpn-vless-configs-russia@main/githubmirror/clean/vless.txt", 450),
    ("kort_ru_best", "https://cdn.jsdelivr.net/gh/kort0881/vpn-checker-backend@main/checked/RU_Best/ru_white_part3.txt", 450),
    ("aviamasters", "https://raw.githack.com/aviamastersgh/vpn-free-russia/main/verified_configs.txt", 350),
    ("aviamasters_all", "https://cdn.jsdelivr.net/gh/aviamastersgh/vpn-free-russia@main/all_configs.txt", 450),
    ("avencores_26", "https://cdn.jsdelivr.net/gh/AvenCores/goida-vpn-configs@main/githubmirror/26.txt", 400),
    ("avencores_25", "https://cdn.jsdelivr.net/gh/AvenCores/goida-vpn-configs@main/githubmirror/25.txt", 450),
    ("avencores_24", "https://cdn.jsdelivr.net/gh/AvenCores/goida-vpn-configs@main/githubmirror/24.txt", 400),
    ("0xRadikal_verified", "https://cdn.jsdelivr.net/gh/0xRadikal/Free-v2ray-Configs@main/verified/configs.txt", 500),
    ("0xRadikal_fast", "https://cdn.jsdelivr.net/gh/0xRadikal/Free-v2ray-Configs@main/fast/configs.txt", 500),
    ("0xRadikal_google", "https://cdn.jsdelivr.net/gh/0xRadikal/Free-v2ray-Configs@main/google/configs.txt", 450),
    ("0xRadikal_secure", "https://cdn.jsdelivr.net/gh/0xRadikal/Free-v2ray-Configs@main/secure/configs.txt", 450),
    ("0xRadikal_top100", "https://cdn.jsdelivr.net/gh/0xRadikal/Free-v2ray-Configs@main/top100.txt", 200),
    ("au1rxx_v1", "https://cdn.jsdelivr.net/gh/Au1rxx/free-vpn-subscriptions@main/output/all-verified/v2ray-base64-0001.txt", 400),
    ("au1rxx_v2", "https://cdn.jsdelivr.net/gh/Au1rxx/free-vpn-subscriptions@main/output/all-verified/v2ray-base64-0002.txt", 400),
    ("au1rxx_v3", "https://cdn.jsdelivr.net/gh/Au1rxx/free-vpn-subscriptions@main/output/all-verified/v2ray-base64-0003.txt", 400),
    ("au1rxx_s1", "https://cdn.jsdelivr.net/gh/Au1rxx/free-vpn-subscriptions@main/output/stable/v2ray-base64-0001.txt", 400),
    ("au1rxx_s2", "https://cdn.jsdelivr.net/gh/Au1rxx/free-vpn-subscriptions@main/output/stable/v2ray-base64-0002.txt", 400),
    ("diversan_full", "https://cdn.jsdelivr.net/gh/Diversan313/apex-parser@main/subs/main/alive_full.txt", 500),
    ("diversan_bl", "https://cdn.jsdelivr.net/gh/Diversan313/apex-parser@main/subs/main/alive_bl.txt", 400),
    ("diversan_bs", "https://cdn.jsdelivr.net/gh/Diversan313/apex-parser@main/subs/main/alive_bs.txt", 400),
    ("fn_verified", "https://cdn.jsdelivr.net/gh/rtwo2/FastNodes@main/sub/verified.txt", 400),
    ("fn_verified_tls", "https://cdn.jsdelivr.net/gh/rtwo2/FastNodes@main/sub/verified_tls.txt", 400),
    ("fn_curated", "https://cdn.jsdelivr.net/gh/rtwo2/FastNodes@main/sub/curated.txt", 300),
    ("fn_top", "https://cdn.jsdelivr.net/gh/rtwo2/FastNodes@main/sub/top.txt", 300),
    ("svm_alive", "https://cdn.jsdelivr.net/gh/sinavm/SVM@main/docs/subscriptions/alive-stable", 400),
    ("barry_far_vless", "https://cdn.jsdelivr.net/gh/barry-far/V2ray-Configs@main/All_Configs_Sub.txt", 450),
    ("barry_far_s1", "https://cdn.jsdelivr.net/gh/barry-far/V2ray-Configs@main/Sub1.txt", 350),
    ("barry_far_s2", "https://cdn.jsdelivr.net/gh/barry-far/V2ray-Configs@main/Sub2.txt", 350),
    ("ebrasha_mix", "https://cdn.jsdelivr.net/gh/ebrasha/free-v2ray-public-list@main/all_extracted_configs.txt", 450),
    ("mahdibland_ss", "https://cdn.jsdelivr.net/gh/mahdibland/ShadowsocksAggregator@master/Eternity", 450),
    ("epodonios_all", "https://cdn.jsdelivr.net/gh/Epodonios/v2ray-configs@main/All_Configs_Sub.txt", 450),
    ("yebekhe_mix", "https://cdn.jsdelivr.net/gh/yebekhe/TVC@main/subscriptions/xray/normal/mix", 450),
    ("yebekhe_reality", "https://cdn.jsdelivr.net/gh/yebekhe/TVC@main/subscriptions/xray/normal/reality", 450),
    ("lalatina_sub", "https://cdn.jsdelivr.net/gh/LalatinaHub/Mineral@master/result/nodes", 450),

    ("luxxuria_ping", "https://cdn.jsdelivr.net/gh/luxxuria/harvester@main/ping_tested.txt", 400),
    ("pusheen_fast", "https://cdn.jsdelivr.net/gh/MahanKenway/Pusheen-V2Ray@main/subscriptions/reachable-fast.txt", 400),
    ("svinakraft_fast", "https://cdn.jsdelivr.net/gh/svinakraft-maker/FlareFeed@main/public/fastest.txt", 400),
    ("svinakraft_top", "https://cdn.jsdelivr.net/gh/svinakraft-maker/FlareFeed@main/public/Top500.txt", 500),
    ("sakha_top100", "https://cdn.jsdelivr.net/gh/sakha1370/OpenRay@main/output/main_top100_checked.txt", 200),
    ("sakha_valid", "https://cdn.jsdelivr.net/gh/sakha1370/OpenRay@main/output/all_valid_proxies.txt", 600),
    ("flat_black_full", "https://cdn.jsdelivr.net/gh/FLAT447/v2ray-lists@main/sources/output/BLACK_FULL.txt", 450),
    ("flat_black_lte", "https://cdn.jsdelivr.net/gh/FLAT447/v2ray-lists@main/sources/output/BLACK_LTE.txt", 400),
    ("telegavpn_all", "https://cdn.jsdelivr.net/gh/TelegaVPN/free-vpn-keys@main/sub/base64/all.txt", 400),
    ("noah_fast", "https://cdn.jsdelivr.net/gh/noahclanman/free-xray-gcp@main/output/fast/configs.txt", 400),
    ("noah_top100", "https://cdn.jsdelivr.net/gh/noahclanman/free-xray-gcp@main/output/top100.txt", 200),

    # --- Тир 2: Крупные агрегаторы и зеркала ---
    ("0xRadikal_vless", "https://cdn.jsdelivr.net/gh/0xRadikal/Free-v2ray-Configs@main/protocols/vless.txt", 500),
    ("delta_reality", "https://cdn.jsdelivr.net/gh/Delta-Kronecker/V2ray-Config@main/config/tcp-pass/reality.txt", 500),
    ("hamedcode_vless", "https://cdn.jsdelivr.net/gh/hamedcode/port-based-v2ray-configs@main/sub/vless.txt", 550),
    ("hamedcode_trojan", "https://cdn.jsdelivr.net/gh/hamedcode/port-based-v2ray-configs@main/sub/trojan.txt", 400),
    ("soli_vless", "https://cdn.jsdelivr.net/gh/SoliSpirit/v2ray-configs@main/Protocols/vless.txt", 550),
    ("soli_trojan", "https://cdn.jsdelivr.net/gh/SoliSpirit/v2ray-configs@main/Protocols/trojan.txt", 400),
    ("soli_vmess", "https://cdn.jsdelivr.net/gh/SoliSpirit/v2ray-configs@main/Protocols/vmess.txt", 450),
    ("soli_ss", "https://cdn.jsdelivr.net/gh/SoliSpirit/v2ray-configs@main/Protocols/ss.txt", 450),
    ("barry_sub", "https://cdn.jsdelivr.net/gh/barry-far/V2ray-Config@main/All_Configs_Sub.txt", 600),
    ("matin_vless", "https://cdn.jsdelivr.net/gh/MatinGhanbari/v2ray-configs@main/subscriptions/filtered/subs/vless.txt", 500),
    ("lalatina_nodes", "https://cdn.jsdelivr.net/gh/LalatinaHub/Mineral@master/result/nodes", 500),
    ("mahdibland_sub", "https://cdn.jsdelivr.net/gh/mahdibland/V2RayAggregator@master/sub/sub_merge.txt", 600),
    ("epodonios_all", "https://cdn.jsdelivr.net/gh/Epodonios/v2ray-configs@main/All_Configs_Sub.txt", 800),
    ("nirevil_vless", "https://cdn.jsdelivr.net/gh/NiREvil/vless@main/sub/SSTime", 500),
    ("ebrasha_all", "https://cdn.jsdelivr.net/gh/ebrasha/free-v2ray-public-list@main/all_extracted_configs.txt", 550),
    ("yebekhe_tvc", "https://cdn.jsdelivr.net/gh/yebekhe/TVC@main/subscriptions/xray/normal/mix", 550),
    ("peasoft_nomorewalls", "https://cdn.jsdelivr.net/gh/peasoft/NoMoreWalls@master/list_raw.txt", 550),
    ("mehdirzfx_sub", "https://cdn.jsdelivr.net/gh/mehdirzfx/v2ray-sub@main/sub/vless.txt", 500),
    ("romaxa_megav", "https://cdn.jsdelivr.net/gh/romaxa55/MegaV_Public@main/vless.txt", 450),
    ("vorz1k_v2box", "https://cdn.jsdelivr.net/gh/vorz1k/v2box@main/sub.txt", 450),
    ("mosifree_reality", "https://cdn.jsdelivr.net/gh/Mosifree/-FREE2CONFIG@main/Reality", 450),
    ("mosifree_vless", "https://cdn.jsdelivr.net/gh/Mosifree/-FREE2CONFIG@main/Vless", 450),
    ("hidashimora_1", "https://cdn.jsdelivr.net/gh/Hidashimora/free-vpn-anti-rkn@main/subs/1.txt", 300),
    ("hidashimora_2", "https://cdn.jsdelivr.net/gh/Hidashimora/free-vpn-anti-rkn@main/subs/27.txt", 300),
    ("tiagorrg_main", "https://cdn.jsdelivr.net/gh/tiagorrg/vless-checker@main/BLACK_VLESS_RUS_mobile.txt", 400),
    ("tiagorrg_all", "https://cdn.jsdelivr.net/gh/tiagorrg/vless-checker@main/BLACK_VLESS_RUS.txt", 450),
    ("solovyov_all", "https://cdn.jsdelivr.net/gh/solovyov-jenya2004/all_subs@main/sub.txt", 400),
    ("vsvavan_black", "https://cdn.jsdelivr.net/gh/vsvavan2/vpn-config-rkn@main/output/BLACK_VLESS_RUS.txt", 450),
    ("lagom_mirror", "https://cdn.jsdelivr.net/gh/kort0881/vpn-vless-configs-russia@main/githubmirror/new/all.txt", 450),
    ("podpiska_mix", "https://cdn.jsdelivr.net/gh/AvenCores/goida-vpn-configs@main/githubmirror/1.txt", 400),
    ("podpiska_mix2", "https://cdn.jsdelivr.net/gh/AvenCores/goida-vpn-configs@main/githubmirror/2.txt", 400),
    ("podpiska_mix3", "https://cdn.jsdelivr.net/gh/AvenCores/goida-vpn-configs@main/githubmirror/3.txt", 400),
    ("f0rc3run_sub", "https://cdn.jsdelivr.net/gh/F0rc3Run/F0rc3Run@main/splitted-by-protocol/vless.txt", 550),
    ("10dream_reality", "https://cdn.jsdelivr.net/gh/10Dream/sub-mod@main/sub/split/reality.txt", 450),
    ("10dream_xhttp", "https://cdn.jsdelivr.net/gh/10Dream/sub-mod@main/sub/split/xhttp.txt", 350),
    ("whoahaow_bypass", "https://cdn.jsdelivr.net/gh/whoahaow/rjsxrd@main/githubmirror/bypass/bypass-all.txt", 450),
    ("mahan_freedom", "https://cdn.jsdelivr.net/gh/MahanKenway/Freedom-V2Ray@main/configs/mix.txt", 500),
    ("nikita_1", "https://cdn.jsdelivr.net/gh/nikita29a/FreeProxyList@main/mirror/1.txt", 300),
    ("nikita_2", "https://cdn.jsdelivr.net/gh/nikita29a/FreeProxyList@main/mirror/2.txt", 300),
    ("nikita_3", "https://cdn.jsdelivr.net/gh/nikita29a/FreeProxyList@main/mirror/3.txt", 300),
    ("nikita_4", "https://cdn.jsdelivr.net/gh/nikita29a/FreeProxyList@main/mirror/4.txt", 300),
    ("nikita_5", "https://cdn.jsdelivr.net/gh/nikita29a/FreeProxyList@main/mirror/5.txt", 300),
    ("pulse_1", "https://cdn.jsdelivr.net/gh/pie-with-jam/PulseProxy@main/githubmirror/1.txt", 300),
    ("pulse_3", "https://cdn.jsdelivr.net/gh/pie-with-jam/PulseProxy@main/githubmirror/3.txt", 300),
    ("pulse_5", "https://cdn.jsdelivr.net/gh/pie-with-jam/PulseProxy@main/githubmirror/5.txt", 300),
    ("pulse_10", "https://cdn.jsdelivr.net/gh/pie-with-jam/PulseProxy@main/githubmirror/10.txt", 300),
    ("pulse_14", "https://cdn.jsdelivr.net/gh/pie-with-jam/PulseProxy@main/githubmirror/14.txt", 300),
    ("pulse_21", "https://cdn.jsdelivr.net/gh/pie-with-jam/PulseProxy@main/githubmirror/21.txt", 300),
]

for _cc in COUNTRY_CODES_SHATAK:
    SOURCES.append((f"shatak_{_cc}", f"https://cdn.jsdelivr.net/gh/ShatakVPN/ConfigForge-V2Ray@main/configs/{_cc}/all.txt", 160))
for _cc in COUNTRY_CODES_DELTA:
    SOURCES.append((f"delta_{_cc}", f"https://cdn.jsdelivr.net/gh/Delta-Kronecker/V2ray-Config@main/config/countries/{_cc}.txt", 160))
for _cc in COUNTRY_CODES_FASTNODES:
    SOURCES.append((f"fn_{_cc.lower()}", f"https://cdn.jsdelivr.net/gh/rtwo2/FastNodes@main/sub/countries/{_cc}.txt", 150))


# --- Дополнительные качественные страновые репозитории (без мусорных свалок) ---
EXTRA_COUNTRY_FEEDS = [
    # --- Свежие авто-обновляемые (каждые 1-2ч) агрегаторы VLESS Reality / Trojan / VMess (без лимитов GitHub API!) ---
    ("avencores_goida", "https://cdn.jsdelivr.net/gh/AvenCores/goida-vpn-configs@main/githubmirror/26.txt", 400),
    ("avencores_goida2", "https://cdn.jsdelivr.net/gh/AvenCores/goida-vpn-configs@main/githubmirror/22.txt", 400),
    ("avencores_goida3", "https://cdn.jsdelivr.net/gh/AvenCores/goida-vpn-configs@main/githubmirror/23.txt", 400),
    ("avencores_goida4", "https://cdn.jsdelivr.net/gh/AvenCores/goida-vpn-configs@main/githubmirror/24.txt", 400),
    ("avencores_goida5", "https://cdn.jsdelivr.net/gh/AvenCores/goida-vpn-configs@main/githubmirror/25.txt", 400),
    ("zieng_wl_vless", "https://cdn.jsdelivr.net/gh/zieng2/wl@main/vless.txt", 400),
    ("zieng_wl_lite", "https://cdn.jsdelivr.net/gh/zieng2/wl@main/vless_lite.txt", 400),
    ("epod_vless", "https://cdn.jsdelivr.net/gh/Epodonios/v2ray-configs@main/Splitted-By-Protocol/vless.txt", 450),
    ("epod_trojan", "https://cdn.jsdelivr.net/gh/Epodonios/v2ray-configs@main/Splitted-By-Protocol/trojan.txt", 300),
    ("barry_vless", "https://cdn.jsdelivr.net/gh/barry-far/V2ray-Config@main/Splitted-By-Protocol/vless.txt", 450),
    ("barry_trojan", "https://cdn.jsdelivr.net/gh/barry-far/V2ray-Config@main/Splitted-By-Protocol/trojan.txt", 300),
    ("mahdi_vless", "https://cdn.jsdelivr.net/gh/mahdibland/V2RayAggregator@master/sub/splitted/vless.txt", 400),
    ("mahdi_trojan", "https://cdn.jsdelivr.net/gh/mahdibland/V2RayAggregator@master/sub/splitted/trojan.txt", 300),
    ("matin_vless", "https://cdn.jsdelivr.net/gh/MatinGhanbari/v2ray-configs@main/subscriptions/filtered/subs/vless.txt", 400),
    ("matin_trojan", "https://cdn.jsdelivr.net/gh/MatinGhanbari/v2ray-configs@main/subscriptions/filtered/subs/trojan.txt", 300),
    ("soli_vless", "https://cdn.jsdelivr.net/gh/SoliSpirit/v2ray-configs@main/Protocols/vless.txt", 400),
    ("soli_trojan", "https://cdn.jsdelivr.net/gh/SoliSpirit/v2ray-configs@main/Protocols/trojan.txt", 300),
    ("v2root_vless", "https://cdn.jsdelivr.net/gh/V2RayRoot/V2RayConfig@main/Config/vless.txt", 400),
    ("v2root_trojan", "https://cdn.jsdelivr.net/gh/V2RayRoot/V2RayConfig@main/Config/trojan.txt", 300),
    ("firmfox_vless", "https://cdn.jsdelivr.net/gh/Firmfox/Proxify@main/v2ray_configs/seperated_by_protocol/vless.txt", 400),
    ("firmfox_trojan", "https://cdn.jsdelivr.net/gh/Firmfox/Proxify@main/v2ray_configs/seperated_by_protocol/trojan.txt", 300),
    ("mrmohebi_vless", "https://cdn.jsdelivr.net/gh/MrMohebi/xray-proxy-grabber-telegram@master/collected-proxies/row-url/actives.txt", 450),
    ("nirevil_vless", "https://cdn.jsdelivr.net/gh/NiREvil/vless@main/sub/SSTime", 350),
    ("f0rc3run_best", "https://cdn.jsdelivr.net/gh/F0rc3Run/F0rc3Run@main/Best-Results/proxies.txt", 400),
    ("peasoft_sub", "https://cdn.jsdelivr.net/gh/peasoft/NoMoreWalls@master/list_raw.txt", 350),
    ("pawdroid_sub", "https://cdn.jsdelivr.net/gh/Pawdroid/Free-servers@main/sub", 350),
    ("aiboboxx_sub", "https://cdn.jsdelivr.net/gh/aiboboxx/v2rayfree@main/v2", 350),
    ("mfuu_v2ray", "https://cdn.jsdelivr.net/gh/mfuu/v2ray@master/v2ray", 350),
    ("lalatina_sub", "https://cdn.jsdelivr.net/gh/LalatinaHub/Mineral@master/result/nodes", 350),
    ("rooster_v2ray", "https://cdn.jsdelivr.net/gh/roosterkid/openproxylist@main/V2RAY_RAW.txt", 350),
    ("danial_v2go", "https://cdn.jsdelivr.net/gh/danialsamadi/v2go@main/Splitted-By-Protocol/vless.txt", 350),
    ("hamed_vless", "https://cdn.jsdelivr.net/gh/hamedcode/port-based-v2ray-configs@main/sub/vless.txt", 350),
    ("yebekhe_lite", "https://cdn.jsdelivr.net/gh/yebekhe/TVC@main/subscriptions/xray/normal/vless", 400),
    ("yebekhe_mix", "https://cdn.jsdelivr.net/gh/yebekhe/TVC@main/subscriptions/xray/normal/mix", 400),
    ("igareck_raw_mob", "https://raw.githubusercontent.com/igareck/vpn-configs-for-russia/main/BLACK_VLESS_RUS_mobile.txt", 500),
    ("igareck_raw_all", "https://raw.githubusercontent.com/igareck/vpn-configs-for-russia/main/Vless-Reality-White-Lists-Rus-Mobile.txt", 500),

    ("or_de", "https://cdn.jsdelivr.net/gh/sakha1370/OpenRay@main/output/country/DE.txt", 180),
    ("or_gb", "https://cdn.jsdelivr.net/gh/sakha1370/OpenRay@main/output/country/GB.txt", 180),
    ("or_ca", "https://cdn.jsdelivr.net/gh/sakha1370/OpenRay@main/output/country/CA.txt", 180),
    ("or_jp", "https://cdn.jsdelivr.net/gh/sakha1370/OpenRay@main/output/country/JP.txt", 180),
    ("or_fi", "https://cdn.jsdelivr.net/gh/sakha1370/OpenRay@main/output/country/FI.txt", 180),
    ("or_hk", "https://cdn.jsdelivr.net/gh/sakha1370/OpenRay@main/output/country/HK.txt", 180),
    ("or_fr", "https://cdn.jsdelivr.net/gh/sakha1370/OpenRay@main/output/country/FR.txt", 180),
    ("or_ae", "https://cdn.jsdelivr.net/gh/sakha1370/OpenRay@main/output/country/AE.txt", 180),
    ("or_bg", "https://cdn.jsdelivr.net/gh/sakha1370/OpenRay@main/output/country/BG.txt", 180),
    ("or_br", "https://cdn.jsdelivr.net/gh/sakha1370/OpenRay@main/output/country/BR.txt", 180),
    ("au_jp", "https://cdn.jsdelivr.net/gh/Au1rxx/free-vpn-subscriptions@main/output/by-country/v2ray-base64-JP.txt", 180),
    ("au_us", "https://cdn.jsdelivr.net/gh/Au1rxx/free-vpn-subscriptions@main/output/by-country/v2ray-base64-US.txt", 180),
    ("au_sg", "https://cdn.jsdelivr.net/gh/Au1rxx/free-vpn-subscriptions@main/output/by-country/v2ray-base64-SG.txt", 180),
    ("au_hk", "https://cdn.jsdelivr.net/gh/Au1rxx/free-vpn-subscriptions@main/output/by-country/v2ray-base64-HK.txt", 180),
    ("au_kr", "https://cdn.jsdelivr.net/gh/Au1rxx/free-vpn-subscriptions@main/output/by-country/v2ray-base64-KR.txt", 180),
    ("au_nl", "https://cdn.jsdelivr.net/gh/Au1rxx/free-vpn-subscriptions@main/output/by-country/v2ray-base64-NL.txt", 180),
    ("au_de", "https://cdn.jsdelivr.net/gh/Au1rxx/free-vpn-subscriptions@main/output/by-country/v2ray-base64-DE.txt", 180),
    ("div_us", "https://cdn.jsdelivr.net/gh/Diversan313/apex-parser@main/subs/other/countries/US/alive_US.txt", 180),
    ("div_de", "https://cdn.jsdelivr.net/gh/Diversan313/apex-parser@main/subs/other/countries/DE/alive_DE.txt", 180),
    ("div_nl", "https://cdn.jsdelivr.net/gh/Diversan313/apex-parser@main/subs/other/countries/NL/alive_NL.txt", 180),
    ("noah_ca", "https://cdn.jsdelivr.net/gh/noahclanman/free-xray-gcp@main/output/Countries/Canada.txt", 180),
    ("noah_nl", "https://cdn.jsdelivr.net/gh/noahclanman/free-xray-gcp@main/output/Countries/The_Netherlands.txt", 180),
    ("noah_us", "https://cdn.jsdelivr.net/gh/noahclanman/free-xray-gcp@main/output/Countries/United_States.txt", 180),
    ("noah_de", "https://cdn.jsdelivr.net/gh/noahclanman/free-xray-gcp@main/output/Countries/Germany.txt", 180),
    ("rad_ca", "https://cdn.jsdelivr.net/gh/0xRadikal/Free-v2ray-Configs@main/Countries/Canada.txt", 180),
    ("rad_de", "https://cdn.jsdelivr.net/gh/0xRadikal/Free-v2ray-Configs@main/Countries/Germany.txt", 180),
    ("sol_de", "https://cdn.jsdelivr.net/gh/SoliSpirit/SolVPN@main/Countrys/Germany.txt", 180),
    ("sol_ca", "https://cdn.jsdelivr.net/gh/SoliSpirit/SolVPN@main/Countrys/Canada.txt", 180),
    ("argh_de", "https://cdn.jsdelivr.net/gh/Argh94/V2RayAutoConfig@main/configs/Germany.txt", 180),
    ("r3z_uk", "https://cdn.jsdelivr.net/gh/R3ZARAHIMI/tg-v2ray-configs-every2h@main/regions/conf-UK.txt", 180),
    ("r3z_de", "https://cdn.jsdelivr.net/gh/R3ZARAHIMI/tg-v2ray-configs-every2h@main/regions/conf-DE.txt", 180),
    ("r3z_us", "https://cdn.jsdelivr.net/gh/R3ZARAHIMI/tg-v2ray-configs-every2h@main/regions/conf-US.txt", 180),
    ("r3z_nl", "https://cdn.jsdelivr.net/gh/R3ZARAHIMI/tg-v2ray-configs-every2h@main/regions/conf-NL.txt", 180),
    ("r3z_fi", "https://cdn.jsdelivr.net/gh/R3ZARAHIMI/tg-v2ray-configs-every2h@main/regions/conf-FI.txt", 180),
    ("r3z_fr", "https://cdn.jsdelivr.net/gh/R3ZARAHIMI/tg-v2ray-configs-every2h@main/regions/conf-FR.txt", 180),
    ("r3z_tr", "https://cdn.jsdelivr.net/gh/R3ZARAHIMI/tg-v2ray-configs-every2h@main/regions/conf-TR.txt", 180),
    ("r3z_sg", "https://cdn.jsdelivr.net/gh/R3ZARAHIMI/tg-v2ray-configs-every2h@main/regions/conf-SG.txt", 180),
    ("r3z_jp", "https://cdn.jsdelivr.net/gh/R3ZARAHIMI/tg-v2ray-configs-every2h@main/regions/conf-JP.txt", 180),
    ("r3z_ca", "https://cdn.jsdelivr.net/gh/R3ZARAHIMI/tg-v2ray-configs-every2h@main/regions/conf-CA.txt", 180),
    ("argh_nl", "https://cdn.jsdelivr.net/gh/Argh94/V2RayAutoConfig@main/configs/Netherlands.txt", 180),
    ("argh_us", "https://cdn.jsdelivr.net/gh/Argh94/V2RayAutoConfig@main/configs/United_States.txt", 180),
    ("argh_fi", "https://cdn.jsdelivr.net/gh/Argh94/V2RayAutoConfig@main/configs/Finland.txt", 180),
    ("argh_gb", "https://cdn.jsdelivr.net/gh/Argh94/V2RayAutoConfig@main/configs/United_Kingdom.txt", 180),
    ("argh_fr", "https://cdn.jsdelivr.net/gh/Argh94/V2RayAutoConfig@main/configs/France.txt", 180),
    ("argh_pl", "https://cdn.jsdelivr.net/gh/Argh94/V2RayAutoConfig@main/configs/Poland.txt", 180),
    ("argh_jp", "https://cdn.jsdelivr.net/gh/Argh94/V2RayAutoConfig@main/configs/Japan.txt", 180),
    ("argh_sg", "https://cdn.jsdelivr.net/gh/Argh94/V2RayAutoConfig@main/configs/Singapore.txt", 180),
    ("argh_tr", "https://cdn.jsdelivr.net/gh/Argh94/V2RayAutoConfig@main/configs/Turkey.txt", 180),
    ("argh_ca", "https://cdn.jsdelivr.net/gh/Argh94/V2RayAutoConfig@main/configs/Canada.txt", 180),
    ("argh_se", "https://cdn.jsdelivr.net/gh/Argh94/V2RayAutoConfig@main/configs/Sweden.txt", 180),
    ("argh_ch", "https://cdn.jsdelivr.net/gh/Argh94/V2RayAutoConfig@main/configs/Switzerland.txt", 180),
    ("argh_au", "https://cdn.jsdelivr.net/gh/Argh94/V2RayAutoConfig@main/configs/Australia.txt", 180),
    ("argh_ae", "https://cdn.jsdelivr.net/gh/Argh94/V2RayAutoConfig@main/configs/United_Arab_Emirates.txt", 180),
    ("sol_nl", "https://cdn.jsdelivr.net/gh/SoliSpirit/SolVPN@main/Countrys/Netherlands.txt", 180),
    ("sol_us", "https://cdn.jsdelivr.net/gh/SoliSpirit/SolVPN@main/Countrys/United_States.txt", 180),
    ("sol_gb", "https://cdn.jsdelivr.net/gh/SoliSpirit/SolVPN@main/Countrys/United_Kingdom.txt", 180),
    ("sol_fi", "https://cdn.jsdelivr.net/gh/SoliSpirit/SolVPN@main/Countrys/Finland.txt", 180),
    ("sol_fr", "https://cdn.jsdelivr.net/gh/SoliSpirit/SolVPN@main/Countrys/France.txt", 180),
    ("sol_jp", "https://cdn.jsdelivr.net/gh/SoliSpirit/SolVPN@main/Countrys/Japan.txt", 180),
    ("sol_sg", "https://cdn.jsdelivr.net/gh/SoliSpirit/SolVPN@main/Countrys/Singapore.txt", 180),
    ("sol_tr", "https://cdn.jsdelivr.net/gh/SoliSpirit/SolVPN@main/Countrys/Turkey.txt", 180),
    ("rad_us", "https://cdn.jsdelivr.net/gh/0xRadikal/Free-v2ray-Configs@main/Countries/United_States.txt", 180),
    ("rad_nl", "https://cdn.jsdelivr.net/gh/0xRadikal/Free-v2ray-Configs@main/Countries/Netherlands.txt", 180),
    ("rad_gb", "https://cdn.jsdelivr.net/gh/0xRadikal/Free-v2ray-Configs@main/Countries/United_Kingdom.txt", 180),
    ("rad_fi", "https://cdn.jsdelivr.net/gh/0xRadikal/Free-v2ray-Configs@main/Countries/Finland.txt", 180),
    ("rad_fr", "https://cdn.jsdelivr.net/gh/0xRadikal/Free-v2ray-Configs@main/Countries/France.txt", 180),
    ("rad_pl", "https://cdn.jsdelivr.net/gh/0xRadikal/Free-v2ray-Configs@main/Countries/Poland.txt", 180),
    ("rad_jp", "https://cdn.jsdelivr.net/gh/0xRadikal/Free-v2ray-Configs@main/Countries/Japan.txt", 180),
    ("rad_sg", "https://cdn.jsdelivr.net/gh/0xRadikal/Free-v2ray-Configs@main/Countries/Singapore.txt", 180),
    ("rad_se", "https://cdn.jsdelivr.net/gh/0xRadikal/Free-v2ray-Configs@main/Countries/Sweden.txt", 180),
    ("rad_ch", "https://cdn.jsdelivr.net/gh/0xRadikal/Free-v2ray-Configs@main/Countries/Switzerland.txt", 180),
    ("rad_au", "https://cdn.jsdelivr.net/gh/0xRadikal/Free-v2ray-Configs@main/Countries/Australia.txt", 180),
    ("rad_tr", "https://cdn.jsdelivr.net/gh/0xRadikal/Free-v2ray-Configs@main/Countries/Turkey.txt", 180),
    ("rad_es", "https://cdn.jsdelivr.net/gh/0xRadikal/Free-v2ray-Configs@main/Countries/Spain.txt", 180),
    ("rad_it", "https://cdn.jsdelivr.net/gh/0xRadikal/Free-v2ray-Configs@main/Countries/Italy.txt", 180),
    ("rad_br", "https://cdn.jsdelivr.net/gh/0xRadikal/Free-v2ray-Configs@main/Countries/Brazil.txt", 180),
    ("rad_hk", "https://cdn.jsdelivr.net/gh/0xRadikal/Free-v2ray-Configs@main/Countries/Hong_Kong.txt", 180),
    ("rad_kr", "https://cdn.jsdelivr.net/gh/0xRadikal/Free-v2ray-Configs@main/Countries/South_Korea.txt", 180),
    ("rad_in", "https://cdn.jsdelivr.net/gh/0xRadikal/Free-v2ray-Configs@main/Countries/India.txt", 180),
    ("or_us", "https://cdn.jsdelivr.net/gh/sakha1370/OpenRay@main/output/country/US.txt", 180),
    ("or_nl", "https://cdn.jsdelivr.net/gh/sakha1370/OpenRay@main/output/country/NL.txt", 180),
    ("or_pl", "https://cdn.jsdelivr.net/gh/sakha1370/OpenRay@main/output/country/PL.txt", 180),
    ("or_se", "https://cdn.jsdelivr.net/gh/sakha1370/OpenRay@main/output/country/SE.txt", 180),
    ("or_ch", "https://cdn.jsdelivr.net/gh/sakha1370/OpenRay@main/output/country/CH.txt", 180),
    ("or_sg", "https://cdn.jsdelivr.net/gh/sakha1370/OpenRay@main/output/country/SG.txt", 180),
    ("or_tr", "https://cdn.jsdelivr.net/gh/sakha1370/OpenRay@main/output/country/TR.txt", 180),
    ("or_es", "https://cdn.jsdelivr.net/gh/sakha1370/OpenRay@main/output/country/ES.txt", 180),
    ("or_it", "https://cdn.jsdelivr.net/gh/sakha1370/OpenRay@main/output/country/IT.txt", 180),
    ("or_at", "https://cdn.jsdelivr.net/gh/sakha1370/OpenRay@main/output/country/AT.txt", 180),
    ("or_cz", "https://cdn.jsdelivr.net/gh/sakha1370/OpenRay@main/output/country/CZ.txt", 180),
    ("or_ro", "https://cdn.jsdelivr.net/gh/sakha1370/OpenRay@main/output/country/RO.txt", 180),
    ("or_md", "https://cdn.jsdelivr.net/gh/sakha1370/OpenRay@main/output/country/MD.txt", 180),
    ("or_al", "https://cdn.jsdelivr.net/gh/sakha1370/OpenRay@main/output/country/AL.txt", 180),
    ("or_am", "https://cdn.jsdelivr.net/gh/sakha1370/OpenRay@main/output/country/AM.txt", 180),
    ("or_kz", "https://cdn.jsdelivr.net/gh/sakha1370/OpenRay@main/output/country/KZ.txt", 180),
    ("or_ge", "https://cdn.jsdelivr.net/gh/sakha1370/OpenRay@main/output/country/GE.txt", 180),
    ("or_kr", "https://cdn.jsdelivr.net/gh/sakha1370/OpenRay@main/output/country/KR.txt", 180),
    ("or_in", "https://cdn.jsdelivr.net/gh/sakha1370/OpenRay@main/output/country/IN.txt", 180),
    ("or_au", "https://cdn.jsdelivr.net/gh/sakha1370/OpenRay@main/output/country/AU.txt", 180),
    ("or_il", "https://cdn.jsdelivr.net/gh/sakha1370/OpenRay@main/output/country/IL.txt", 180),
    ("or_id", "https://cdn.jsdelivr.net/gh/sakha1370/OpenRay@main/output/country/ID.txt", 180),
    ("or_th", "https://cdn.jsdelivr.net/gh/sakha1370/OpenRay@main/output/country/TH.txt", 180),
    ("or_vn", "https://cdn.jsdelivr.net/gh/sakha1370/OpenRay@main/output/country/VN.txt", 180),
    ("or_my", "https://cdn.jsdelivr.net/gh/sakha1370/OpenRay@main/output/country/MY.txt", 180),
    ("or_ph", "https://cdn.jsdelivr.net/gh/sakha1370/OpenRay@main/output/country/PH.txt", 180),
    ("or_ar", "https://cdn.jsdelivr.net/gh/sakha1370/OpenRay@main/output/country/AR.txt", 180),
    ("or_cl", "https://cdn.jsdelivr.net/gh/sakha1370/OpenRay@main/output/country/CL.txt", 180),
    ("or_co", "https://cdn.jsdelivr.net/gh/sakha1370/OpenRay@main/output/country/CO.txt", 180),
    ("or_mx", "https://cdn.jsdelivr.net/gh/sakha1370/OpenRay@main/output/country/MX.txt", 180),
    ("or_pe", "https://cdn.jsdelivr.net/gh/sakha1370/OpenRay@main/output/country/PE.txt", 180),
    ("or_za", "https://cdn.jsdelivr.net/gh/sakha1370/OpenRay@main/output/country/ZA.txt", 180),
    ("or_eg", "https://cdn.jsdelivr.net/gh/sakha1370/OpenRay@main/output/country/EG.txt", 180),
    ("or_ng", "https://cdn.jsdelivr.net/gh/sakha1370/OpenRay@main/output/country/NG.txt", 180),
    ("or_nz", "https://cdn.jsdelivr.net/gh/sakha1370/OpenRay@main/output/country/NZ.txt", 180),
    ("or_pt", "https://cdn.jsdelivr.net/gh/sakha1370/OpenRay@main/output/country/PT.txt", 180),
    ("or_gr", "https://cdn.jsdelivr.net/gh/sakha1370/OpenRay@main/output/country/GR.txt", 180),
    ("or_dk", "https://cdn.jsdelivr.net/gh/sakha1370/OpenRay@main/output/country/DK.txt", 180),
    ("or_no", "https://cdn.jsdelivr.net/gh/sakha1370/OpenRay@main/output/country/NO.txt", 180),
    ("or_be", "https://cdn.jsdelivr.net/gh/sakha1370/OpenRay@main/output/country/BE.txt", 180),
    ("or_ie", "https://cdn.jsdelivr.net/gh/sakha1370/OpenRay@main/output/country/IE.txt", 180),
    ("or_lu", "https://cdn.jsdelivr.net/gh/sakha1370/OpenRay@main/output/country/LU.txt", 180),
    ("or_ee", "https://cdn.jsdelivr.net/gh/sakha1370/OpenRay@main/output/country/EE.txt", 180),
    ("or_lv", "https://cdn.jsdelivr.net/gh/sakha1370/OpenRay@main/output/country/LV.txt", 180),
    ("or_lt", "https://cdn.jsdelivr.net/gh/sakha1370/OpenRay@main/output/country/LT.txt", 180),
    ("or_hu", "https://cdn.jsdelivr.net/gh/sakha1370/OpenRay@main/output/country/HU.txt", 180),
    ("or_sk", "https://cdn.jsdelivr.net/gh/sakha1370/OpenRay@main/output/country/SK.txt", 180),
    ("or_ua", "https://cdn.jsdelivr.net/gh/sakha1370/OpenRay@main/output/country/UA.txt", 180),
    ("or_rs", "https://cdn.jsdelivr.net/gh/sakha1370/OpenRay@main/output/country/RS.txt", 180),
    ("or_hr", "https://cdn.jsdelivr.net/gh/sakha1370/OpenRay@main/output/country/HR.txt", 180),
    ("or_si", "https://cdn.jsdelivr.net/gh/sakha1370/OpenRay@main/output/country/SI.txt", 180),
    ("or_cy", "https://cdn.jsdelivr.net/gh/sakha1370/OpenRay@main/output/country/CY.txt", 180),
    ("or_az", "https://cdn.jsdelivr.net/gh/sakha1370/OpenRay@main/output/country/AZ.txt", 180),
    ("or_uz", "https://cdn.jsdelivr.net/gh/sakha1370/OpenRay@main/output/country/UZ.txt", 180),
    ("au_gb", "https://cdn.jsdelivr.net/gh/Au1rxx/free-vpn-subscriptions@main/output/by-country/v2ray-base64-GB.txt", 180),
    ("au_fr", "https://cdn.jsdelivr.net/gh/Au1rxx/free-vpn-subscriptions@main/output/by-country/v2ray-base64-FR.txt", 180),
    ("au_fi", "https://cdn.jsdelivr.net/gh/Au1rxx/free-vpn-subscriptions@main/output/by-country/v2ray-base64-FI.txt", 180),
    ("au_pl", "https://cdn.jsdelivr.net/gh/Au1rxx/free-vpn-subscriptions@main/output/by-country/v2ray-base64-PL.txt", 180),
    ("au_se", "https://cdn.jsdelivr.net/gh/Au1rxx/free-vpn-subscriptions@main/output/by-country/v2ray-base64-SE.txt", 180),
    ("au_ch", "https://cdn.jsdelivr.net/gh/Au1rxx/free-vpn-subscriptions@main/output/by-country/v2ray-base64-CH.txt", 180),
    ("au_ca", "https://cdn.jsdelivr.net/gh/Au1rxx/free-vpn-subscriptions@main/output/by-country/v2ray-base64-CA.txt", 180),
    ("au_tr", "https://cdn.jsdelivr.net/gh/Au1rxx/free-vpn-subscriptions@main/output/by-country/v2ray-base64-TR.txt", 180),
    ("au_au", "https://cdn.jsdelivr.net/gh/Au1rxx/free-vpn-subscriptions@main/output/by-country/v2ray-base64-AU.txt", 180),
    ("au_ae", "https://cdn.jsdelivr.net/gh/Au1rxx/free-vpn-subscriptions@main/output/by-country/v2ray-base64-AE.txt", 180),
    ("au_br", "https://cdn.jsdelivr.net/gh/Au1rxx/free-vpn-subscriptions@main/output/by-country/v2ray-base64-BR.txt", 180),
    ("au_in", "https://cdn.jsdelivr.net/gh/Au1rxx/free-vpn-subscriptions@main/output/by-country/v2ray-base64-IN.txt", 180),
    ("au_id", "https://cdn.jsdelivr.net/gh/Au1rxx/free-vpn-subscriptions@main/output/by-country/v2ray-base64-ID.txt", 180),
    ("au_al", "https://cdn.jsdelivr.net/gh/Au1rxx/free-vpn-subscriptions@main/output/by-country/v2ray-base64-AL.txt", 180),
    ("au_md", "https://cdn.jsdelivr.net/gh/Au1rxx/free-vpn-subscriptions@main/output/by-country/v2ray-base64-MD.txt", 180),
    ("au_am", "https://cdn.jsdelivr.net/gh/Au1rxx/free-vpn-subscriptions@main/output/by-country/v2ray-base64-AM.txt", 180),
    ("aliilapro_sub", "https://cdn.jsdelivr.net/gh/ALIILAPRO/v2rayNG-Config@main/sub.txt", 450),
    ("danial_sub", "https://cdn.jsdelivr.net/gh/Danialsamadi/v2go@main/Splitted-By-Protocol/vless.txt", 450),
    ("soroush_vless", "https://cdn.jsdelivr.net/gh/soroushmirzaei/telegram-configs-collector@main/protocols/vless", 450),
    ("soroush_reality", "https://cdn.jsdelivr.net/gh/soroushmirzaei/telegram-configs-collector@main/protocols/reality", 450),
    ("aiboboxx_sub", "https://cdn.jsdelivr.net/gh/aiboboxx/v2rayfree@main/v2", 400),
    ("freefq_sub", "https://cdn.jsdelivr.net/gh/freefq/free@master/v2", 400),
    ("leon406_sub", "https://cdn.jsdelivr.net/gh/Leon406/SubCrawler@main/sub/share/vless", 400),
    ("barry_trojan", "https://cdn.jsdelivr.net/gh/barry-far/V2ray-Config@main/Splitted-By-Protocol/trojan.txt", 350),
    ("barry_vless_sp", "https://cdn.jsdelivr.net/gh/barry-far/V2ray-Config@main/Splitted-By-Protocol/vless.txt", 450),
    ("yebekhe_trojan", "https://cdn.jsdelivr.net/gh/yebekhe/TVC@main/subscriptions/xray/normal/trojan", 350),
    ("yebekhe_vless", "https://cdn.jsdelivr.net/gh/yebekhe/TVC@main/subscriptions/xray/normal/vless", 450),
    ("epodonios_vless", "https://cdn.jsdelivr.net/gh/Epodonios/v2ray-configs@main/Splitted-By-Protocol/vless.txt", 450),
    ("epodonios_trojan", "https://cdn.jsdelivr.net/gh/Epodonios/v2ray-configs@main/Splitted-By-Protocol/trojan.txt", 350),
    ("mahdibland_sub", "https://cdn.jsdelivr.net/gh/mahdibland/V2RayAggregator@master/sub/sub_merge.txt", 500),
    ("mahdibland_vless", "https://cdn.jsdelivr.net/gh/mahdibland/V2RayAggregator@master/sub/splitted/vless.txt", 450),
    ("mahdibland_trojan", "https://cdn.jsdelivr.net/gh/mahdibland/V2RayAggregator@master/sub/splitted/trojan.txt", 350),
    ("mfuu_v2ray", "https://cdn.jsdelivr.net/gh/mfuu/v2ray@master/v2ray", 400),
    ("pawdroid_sub", "https://cdn.jsdelivr.net/gh/Pawdroid/Free-servers@main/sub", 400),
    ("peasoft_sub", "https://cdn.jsdelivr.net/gh/peasoft/NoMoreWalls@master/list.txt", 450),
    ("v2rayroot_vless", "https://cdn.jsdelivr.net/gh/V2RayRoot/V2RayConfig@main/Config/vless.txt", 450),
    ("v2rayroot_trojan", "https://cdn.jsdelivr.net/gh/V2RayRoot/V2RayConfig@main/Config/trojan.txt", 350),
    ("solispirit_vless", "https://cdn.jsdelivr.net/gh/SoliSpirit/v2ray-configs@main/Protocols/vless.txt", 450),
    ("solispirit_all", "https://cdn.jsdelivr.net/gh/SoliSpirit/v2ray-configs@main/all_configs.txt", 450),
    ("mrvcoder_vless", "https://cdn.jsdelivr.net/gh/MrMohebi/xray-proxy-grabber-telegram@master/collected-proxies/row-url/actives.txt", 450),
    ("mheidari_vless", "https://cdn.jsdelivr.net/gh/mheidari98/.proxy@main/vless", 450),
    ("mheidari_trojan", "https://cdn.jsdelivr.net/gh/mheidari98/.proxy@main/trojan", 350),
    ("milad_v2ray", "https://cdn.jsdelivr.net/gh/miladtahanian/V2RayCFGDumper@main/config.txt", 450),
    ("sevcator_sub", "https://cdn.jsdelivr.net/gh/sevcator/5ubscrpt10n@main/protocols/vl.txt", 450),
    ("sevcator_tr", "https://cdn.jsdelivr.net/gh/sevcator/5ubscrpt10n@main/protocols/tr.txt", 350),
    ("nirevil_vless", "https://cdn.jsdelivr.net/gh/NiREvil/vless@main/sub/SSTime", 400),
    ("igareck_vless", "https://cdn.jsdelivr.net/gh/igareck/vpn-configs-for-russia@main/BLACK_VLESS_RUS.txt", 500),
    ("igareck_mobile", "https://cdn.jsdelivr.net/gh/igareck/vpn-configs-for-russia@main/BLACK_VLESS_RUS_mobile.txt", 500),
    ("igareck_sni", "https://cdn.jsdelivr.net/gh/igareck/vpn-configs-for-russia@main/Vless-Reality-White-Lists-Rus-Mobile.txt", 500),
    ("strbypass_vless", "https://cdn.jsdelivr.net/gh/STR97/STRUGOV@main/STR.BYPASS", 450),
    ("strbypass_vless2", "https://cdn.jsdelivr.net/gh/STR97/STRUGOV@main/Vless", 450),
    ("zieng2_vless", "https://cdn.jsdelivr.net/gh/zieng2/wl@main/vless.txt", 450),
    ("matinalt_vless", "https://cdn.jsdelivr.net/gh/MatinGhanbari/v2ray-configs@main/subscriptions/filtered/subs/vless.txt", 450),
    ("matinalt_trojan", "https://cdn.jsdelivr.net/gh/MatinGhanbari/v2ray-configs@main/subscriptions/filtered/subs/trojan.txt", 350),
    ("ts_sf_sub", "https://cdn.jsdelivr.net/gh/ts-sf/fly@main/v2", 400),
    ("ermaozi_sub", "https://cdn.jsdelivr.net/gh/ermaozi/get_subscribe@main/subscribe/v2ray.txt", 400),
    ("roosterkid_sub", "https://cdn.jsdelivr.net/gh/roosterkid/openproxylist@main/V2RAY_RAW.txt", 450),
    ("acymz_sub", "https://cdn.jsdelivr.net/gh/acymz/AutoVPN@main/data/V2.txt", 400),
    ("anaer_sub", "https://cdn.jsdelivr.net/gh/anaer/Sub@main/clash.yaml", 200),
]
SOURCES.extend(EXTRA_COUNTRY_FEEDS)

# --- Гарантированные 17 персональных источников ДЛЯ КАЖДОЙ из 75 стран + 25 глобальных зеркал ---
ALL_TARGET_COUNTRIES_EN = {
    "AT": "Austria", "AL": "Albania", "AR": "Argentina", "AM": "Armenia",
    "GB": "United_Kingdom", "VN": "Vietnam", "DE": "Germany", "HK": "Hong_Kong",
    "EG": "Egypt", "IL": "Israel", "IN": "India", "ES": "Spain",
    "IT": "Italy", "KZ": "Kazakhstan", "CA": "Canada", "CY": "Cyprus",
    "LV": "Latvia", "MD": "Moldova", "NG": "Nigeria", "NL": "Netherlands",
    "AE": "United_Arab_Emirates", "PL": "Poland", "RO": "Romania", "RS": "Serbia",
    "SG": "Singapore", "SI": "Slovenia", "US": "United_States", "TR": "Turkey",
    "FI": "Finland", "FR": "France", "CZ": "Czechia", "CH": "Switzerland",
    "SE": "Sweden", "EE": "Estonia", "JP": "Japan",
    # Доп. YT-NoAds страны
    "MN": "Mongolia", "UZ": "Uzbekistan", "KG": "Kyrgyzstan", "TJ": "Tajikistan", "MM": "Myanmar",
}
_existing_src_urls = {it[1] for it in SOURCES}
for _cc, _en in ALL_TARGET_COUNTRIES_EN.items():
    _ccl = _cc.lower()
    _r3z_cc = "UK" if _cc == "GB" else _cc
    _noah_en = "The_Netherlands" if _cc == "NL" else _en
    _per_cc_urls = [
        (f"or_{_ccl}", f"https://cdn.jsdelivr.net/gh/sakha1370/OpenRay@main/output/country/{_cc}.txt", 220),
        (f"shatak_{_ccl}", f"https://cdn.jsdelivr.net/gh/ShatakVPN/ConfigForge-V2Ray@main/configs/{_ccl}/all.txt", 180),
        (f"delta_{_ccl}", f"https://cdn.jsdelivr.net/gh/Delta-Kronecker/V2ray-Config@main/config/countries/{_cc}.txt", 180),
        (f"fn_{_ccl}", f"https://cdn.jsdelivr.net/gh/rtwo2/FastNodes@main/sub/countries/{_cc}.txt", 180),
        (f"au_{_ccl}", f"https://cdn.jsdelivr.net/gh/Au1rxx/free-vpn-subscriptions@main/output/by-country/v2ray-base64-{_cc}.txt", 200),
        (f"div_{_ccl}", f"https://cdn.jsdelivr.net/gh/Diversan313/apex-parser@main/subs/other/countries/{_cc}/alive_{_cc}.txt", 200),
        (f"r3z_{_ccl}", f"https://cdn.jsdelivr.net/gh/R3ZARAHIMI/tg-v2ray-configs-every2h@main/regions/conf-{_r3z_cc}.txt", 200),
        (f"argh_{_ccl}", f"https://cdn.jsdelivr.net/gh/Argh94/V2RayAutoConfig@main/configs/{_en}.txt", 200),
        (f"rad_{_ccl}", f"https://cdn.jsdelivr.net/gh/0xRadikal/Free-v2ray-Configs@main/Countries/{_en}.txt", 200),
        (f"sol_{_ccl}", f"https://cdn.jsdelivr.net/gh/SoliSpirit/SolVPN@main/Countrys/{_en}.txt", 200),
        (f"noah_{_ccl}", f"https://cdn.jsdelivr.net/gh/noahclanman/free-xray-gcp@main/output/Countries/{_noah_en}.txt", 200),
        (f"matin_{_ccl}", f"https://cdn.jsdelivr.net/gh/MatinGhanbari/v2ray-configs@main/subscriptions/filtered/subs/countries/{_cc}.txt", 200),
        (f"epod_{_ccl}", f"https://cdn.jsdelivr.net/gh/Epodonios/v2ray-configs@main/Splitted-By-Country/{_cc}.txt", 200),
        (f"mahdi_{_ccl}", f"https://cdn.jsdelivr.net/gh/mahdibland/V2RayAggregator@master/sub/splitted/countries/{_cc}.txt", 200),
        (f"v2root_{_ccl}", f"https://cdn.jsdelivr.net/gh/V2RayRoot/V2RayConfig@main/Countries/{_en}.txt", 200),
        (f"barry_{_ccl}", f"https://cdn.jsdelivr.net/gh/barry-far/V2ray-Config@main/Splitted-By-Country/{_cc}.txt", 200),
        (f"firmfox_{_ccl}", f"https://cdn.jsdelivr.net/gh/Firmfox/Proxify@main/v2ray_configs/seperated_by_country/{_cc}.txt", 200),
        (f"ebrasha_{_ccl}", f"https://cdn.jsdelivr.net/gh/ebrasha/free-v2ray-public-list@main/countries/{_cc}.txt", 200),
        (f"myapp_{_ccl}", f"https://cdn.jsdelivr.net/gh/indelingDanil/MyAppVPN-subs@output/by-country/{_cc}.txt", 250),
    ]
    for _sname, _surl, _slim in _per_cc_urls:
        if _surl not in _existing_src_urls:
            _existing_src_urls.add(_surl)
            SOURCES.append((_sname, _surl, _slim))

for _n, _u, _c in EXTRA_COUNTRY_FEEDS:
    TIER1_NAMES.add(_n)

GITHUB_QUERIES = [
    "vless reality subscription",
    "v2ray free configs vless",
    "xray reality russia",
    "free vless sub txt",
    "v2ray-configs splitted by country",
    "vless githubmirror configs",
    "free xray verified sub",
    "v2rayNG free subscription vless",
    "clash.yaml hysteria2 proxies",
    "singbox.json hysteria2 tuic",
    "tuic.txt hysteria2.txt subscription",
]

SPEED_URLS = (
    ("https://speed.cloudflare.com/__down?bytes=500000", None),
    ("https://hel1-speed.hetzner.com/100MB.bin", {"Range": "bytes=0-524287"}),
    ("https://nbg1-speed.hetzner.com/100MB.bin", {"Range": "bytes=0-524287"}),
    ("https://cdn.jsdelivr.net/npm/typescript@5.3.3/lib/typescript.js", None),
    ("https://ajax.googleapis.com/ajax/libs/threejs/r84/three.min.js", None),
)
TURBO_SPEED_URLS = (
    ("https://speed.cloudflare.com/__down?bytes=3145728", None),
    ("https://hel1-speed.hetzner.com/100MB.bin", {"Range": "bytes=0-3145727"}),
    ("https://nbg1-speed.hetzner.com/100MB.bin", {"Range": "bytes=0-3145727"}),
)
SOLO_CHUNK_URLS = (
    ("https://speed.cloudflare.com/__down?bytes=2097152", None),
    ("https://hel1-speed.hetzner.com/100MB.bin", {"Range": "bytes=0-2097151"}),
    ("https://nbg1-speed.hetzner.com/100MB.bin", {"Range": "bytes=0-2097151"}),
)
GIGABIT_CHUNK_URLS = (
    ("https://speed.cloudflare.com/__down?bytes=4194304", None),
    ("https://hel1-speed.hetzner.com/100MB.bin", {"Range": "bytes=0-4194303"}),
    ("https://nbg1-speed.hetzner.com/100MB.bin", {"Range": "bytes=0-4194303"}),
    ("https://fsn1-speed.hetzner.com/100MB.bin", {"Range": "bytes=0-4194303"}),
)

DL_SEM = threading.Semaphore(16)
UP_SEM = threading.Semaphore(14)
UPLOAD_URLS = (
    "https://speed.cloudflare.com/__up",
    "https://httpbin.org/post",
    "https://postman-echo.com/post",
)
STATE_LOCK = threading.Lock()
CHECKED_COUNT = 0
LIVE_BY_COUNTRY = {}
WHITELIST_RU_POOL = []
STATS = {"tcp_fail": 0, "port_fail": 0, "gstatic_fail": 0, "trace_fail": 0, "speed_fail": 0, "site_fail": 0, "ok": 0}

UUID_RE = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$", re.I)
PBK_RE = re.compile(r"^[A-Za-z0-9_+/=-]{40,46}$")
GOOD_FPS = {"chrome", "firefox", "safari", "ios", "edge", "randomized"}
BANNED_SNI_RE = re.compile(
    r"(\s|cloudflare\.com|fuck\.rkn|localhost|youtube\.com|youtu\.be|discord\.com|instagram\.com|facebook\.com|chatgpt\.com|openai\.com|tiktok\.com|telegram\.org|t\.me)",
    re.I,
)
MASS_HINT_RE = re.compile(r"(🇩🇪|🇳🇱|🇺🇸|🇫🇷|🇬🇧|\b(de|germany|frankfurt|nl|netherlands|amsterdam|us|usa|fr|france|paris|gb|uk|london)\b)", re.I)


COUNTRY_NAMES_RU = {
    "AE": "ОАЭ", "AL": "Албания", "AM": "Армения", "AR": "Аргентина", "AT": "Австрия",
    "AU": "Австралия", "AZ": "Азербайджан", "BE": "Бельгия", "BG": "Болгария", "BR": "Бразилия",
    "CA": "Канада", "CH": "Швейцария", "CL": "Чили", "CO": "Колумбия", "CY": "Кипр",
    "CZ": "Чехия", "DE": "Германия", "DK": "Дания", "EE": "Эстония", "ES": "Испания",
    "FI": "Финляндия", "FR": "Франция", "GB": "Великобритания", "UK": "Великобритания",
    "GE": "Грузия", "GR": "Греция", "HK": "Гонконг", "HR": "Хорватия", "HU": "Венгрия",
    "ID": "Индонезия", "IE": "Ирландия", "IL": "Израиль", "IN": "Индия", "IS": "Исландия",
    "IT": "Италия", "JP": "Япония", "KR": "Южная Корея", "KZ": "Казахстан", "LT": "Литва",
    "LU": "Люксембург", "LV": "Латвия", "MD": "Молдова", "MN": "Монголия", "MT": "Мальта",
    "MX": "Мексика", "MY": "Малайзия", "NG": "Нигерия", "NL": "Нидерланды", "NO": "Норвегия",
    "PE": "Перу", "PH": "Филиппины", "PL": "Польша", "PT": "Португалия", "RO": "Румыния",
    "RS": "Сербия", "RU": "Россия", "SE": "Швеция", "SG": "Сингапур", "SI": "Словения",
    "SK": "Словакия", "TH": "Таиланд", "TR": "Турция", "TW": "Тайвань", "UA": "Украина",
    "US": "США", "UZ": "Узбекистан", "VN": "Вьетнам", "ZA": "ЮАР",
    "MK": "Северная Македония", "EG": "Египет", "NZ": "Новая Зеландия", "GL": "Гренландия",
    "BA": "Босния и Герцеговина", "ME": "Черногория", "BY": "Беларусь", "QA": "Катар",
    "SA": "Саудовская Аравия", "OM": "Оман", "KW": "Кувейт", "BH": "Бахрейн", "JO": "Иордания",
    "PK": "Пакистан", "BD": "Бангладеш", "LK": "Шри-Ланка", "NP": "Непал", "KH": "Камбоджа",
    "EC": "Эквадор", "UY": "Уругвай", "PY": "Парагвай", "BO": "Боливия", "VE": "Венесуэла",
    "CR": "Коста-Рика", "PA": "Панама", "DO": "Доминикана", "PR": "Пуэрто-Рико",
    "KG": "Кыргызстан", "TJ": "Таджикистан", "TM": "Туркменистан",
}


def cflag(cc: str) -> str:
    code = str(cc or "").strip().upper()
    if len(code) == 2 and code.isalpha():
        return chr(0x1F1E6 + ord(code[0]) - 65) + chr(0x1F1E6 + ord(code[1]) - 65)
    return "🌐"


def cname(cc: str) -> str:
    c = str(cc or "UN").upper()
    return f"{COUNTRY_NAMES_RU.get(c, c)} ({c})" if c in COUNTRY_NAMES_RU else c


def make_session():
    s = requests.Session()
    s.trust_env = False
    s.headers.update({"User-Agent": BROWSER_UA})
    return s


def detect_local_public_ip():
    global LOCAL_PUBLIC_IP
    s = make_session()
    try:
        r = s.get("https://1.1.1.1/cdn-cgi/trace", timeout=4.0)
        if r.ok:
            m = re.search(r"^ip=([^\s]+)$", r.text, re.M)
            if m:
                LOCAL_PUBLIC_IP = m.group(1).strip()
    except Exception:
        pass
    finally:
        s.close()


def ensure_xray():
    if os.path.exists(XRAY_BIN):
        return
    os.makedirs(XRAY_DIR, exist_ok=True)
    arch = platform.machine().lower()
    if IS_WIN:
        asset = "Xray-windows-64.zip"
    elif platform.system().lower() == "darwin":
        asset = "Xray-macos-arm64-v8a.zip" if "arm" in arch else "Xray-macos-64.zip"
    else:
        asset = "Xray-linux-64.zip" if "x86" in arch or "amd64" in arch else "Xray-linux-arm64-v8a.zip"
    url = f"https://github.com/XTLS/Xray-core/releases/latest/download/{asset}"
    print(f"Скачиваю Xray-core ({asset})...")
    s = make_session()
    r = s.get(url, timeout=60)
    r.raise_for_status()
    zpath = os.path.join(XRAY_DIR, asset)
    with open(zpath, "wb") as f:
        f.write(r.content)
    with zipfile.ZipFile(zpath, "r") as zf:
        zf.extractall(XRAY_DIR)
    os.remove(zpath)
    if not IS_WIN:
        os.chmod(XRAY_BIN, 0o755)
    print("Xray-core готов.")

def ensure_singbox():
    """Автоматически скачивает sing-box (ядро для сверхбыстрого Hysteria2 QUIC/UDP) рядом с xray.exe."""
    if os.path.exists(SINGBOX_BIN):
        return True
    os.makedirs(XRAY_DIR, exist_ok=True)
    arch = platform.machine().lower()
    sys_n = platform.system().lower()
    ver = "1.14.8"
    if IS_WIN:
        pkg = f"sing-box-{ver}-windows-amd64.zip"
    elif sys_n == "darwin":
        pkg = f"sing-box-{ver}-darwin-{'arm64' if 'arm' in arch else 'amd64'}.tar.gz"
    else:
        pkg = f"sing-box-{ver}-linux-{'arm64' if 'arm' in arch else 'amd64'}.tar.gz"
    url = f"https://github.com/SagerNet/sing-box/releases/download/v{ver}/{pkg}"
    print(f"Скачиваю sing-box {ver} для поддержки Hysteria2 ({pkg})...")
    s = make_session()
    try:
        r = s.get(url, timeout=45)
        if not r.ok:
            print(f"[sing-box] Не удалось скачать (HTTP {r.status_code}) — работаю на Xray-core.")
            return False
        zpath = os.path.join(XRAY_DIR, pkg)
        with open(zpath, "wb") as f:
            f.write(r.content)
        if pkg.endswith(".zip"):
            with zipfile.ZipFile(zpath, "r") as zf:
                for member in zf.namelist():
                    if member.endswith("sing-box.exe") or member.endswith("/sing-box"):
                        with zf.open(member) as src_f, open(SINGBOX_BIN, "wb") as dst_f:
                            dst_f.write(src_f.read())
                        break
        else:
            import tarfile
            with tarfile.open(zpath, "r:gz") as tf:
                for member in tf.getmembers():
                    if member.name.endswith("/sing-box") or member.name == "sing-box":
                        src_f = tf.extractfile(member)
                        if src_f:
                            with open(SINGBOX_BIN, "wb") as dst_f:
                                dst_f.write(src_f.read())
                        break
        try:
            os.remove(zpath)
        except Exception:
            pass
        if not IS_WIN and os.path.exists(SINGBOX_BIN):
            os.chmod(SINGBOX_BIN, 0o755)
        if os.path.exists(SINGBOX_BIN):
            print("sing-box готов (Hysteria2 QUIC/UDP активен!).")
            return True
    except Exception as e:
        print(f"[sing-box] Пропущен ({type(e).__name__}) — работаю на Xray-core.")
    finally:
        s.close()
    return False



def decode_lines(raw: str):
    txt = raw.strip()
    if not txt:
        return []
    if not any(x in txt for x in ("vless://", "trojan://", "vmess://", "ss://", "hy2://", "hysteria2://", "tuic://")):
        try:
            pad = txt + "=" * ((4 - len(txt) % 4) % 4)
            txt = base64.b64decode(pad).decode("utf-8", errors="ignore")
        except Exception:
            pass
    return [line.strip() for line in txt.splitlines() if line.strip().startswith(("vless://", "trojan://", "vmess://", "ss://", "hy2://", "hysteria2://", "tuic://"))]


def parse_node(line: str, allow_ru: bool = False):
    try:
        base, _, remark = line.partition("#")
        low = unquote(remark).lower()
        if "🇧🇾" in low:
            return None
        if not allow_ru and "🇷🇺" in low:
            return None

        u = urlparse(base)
        host = (u.hostname or "").strip()
        port = u.port or 443
        if not host or host.lower() in ("localhost", "0.0.0.0") or not (1 <= int(port) <= 65535):
            return None
        try:
            ip_obj = ipaddress.ip_address(host)
            if ip_obj.is_private or ip_obj.is_loopback or ip_obj.is_reserved or ip_obj.is_multicast or ip_obj.is_link_local:
                return None
        except ValueError:
            if "." not in host:
                return None
        qs = {k: v[0] for k, v in parse_qs(u.query).items()}
        net = qs.get("type", "tcp").lower()
        if net == "raw":
            net = "tcp"
        fp = qs.get("fp", "chrome").strip().lower()
        if fp not in GOOD_FPS:
            fp = "chrome"
        alpn_raw = qs.get("alpn", "").strip()
        alpn = [x.strip() for x in alpn_raw.split(",") if x.strip()] if alpn_raw else []

        if base.startswith("vless://"):
            uuid = (u.username or "").strip()
            sec = qs.get("security", "").lower()
            pbk = qs.get("pbk", "").strip()
            sni = qs.get("sni", qs.get("host", host)).strip()
            if not UUID_RE.match(uuid) or "." not in sni or BANNED_SNI_RE.search(sni):
                return None
            if sec == "reality":
                if not PBK_RE.match(pbk) or net not in ("tcp", "grpc", "xhttp"):
                    return None
            elif sec == "tls":
                if net not in ("tcp", "grpc", "ws"):
                    return None
            else:
                return None
            sid = qs.get("sid", "").strip()
            if sid and not re.fullmatch(r"[0-9a-fA-F]{1,16}", sid):
                return None
            flow = qs.get("flow", "") if (net == "tcp" and sec == "reality") else ""
            if flow != "xtls-rprx-vision":
                flow = ""
            return {
                "protocol": "vless",
                "dedupKey": f"vless:{host}:{port}:{uuid}",
                "host": host,
                "port": int(port),
                "remarkHint": low,
                "cfg": {
                    "uuid": uuid, "security": sec, "type": net,
                    "sni": sni, "pbk": pbk, "sid": sid, "spx": qs.get("spx", "/"),
                    "fp": fp, "flow": flow, "alpn": alpn,
                    "serviceName": qs.get("serviceName", ""),
                    "path": qs.get("path", "/"),
                    "wsHost": qs.get("host", "") if net == "xhttp" else qs.get("host", sni),
                    "xhttpMode": qs.get("mode", "auto"),
                },
            }

        if base.startswith(("hy2://", "hysteria2://")):
            if not os.path.exists(SINGBOX_BIN):
                return None
            if str(qs.get("insecure", "0")).lower() in ("1", "true"):
                return None
            pwd = unquote(u.username or "").strip()
            sni = qs.get("sni", qs.get("peer", host)).strip()
            if len(pwd) < 4 or "." not in sni or BANNED_SNI_RE.search(sni):
                return None
            return {
                "protocol": "hysteria2",
                "dedupKey": f"hy2:{host}:{port}:{pwd}",
                "host": host,
                "port": int(port),
                "remarkHint": low,
                "cfg": {
                    "password": pwd,
                    "sni": sni,
                    "obfs": qs.get("obfs", "").strip(),
                    "obfsPassword": qs.get("obfs-password", "").strip(),
                },
            }

        if base.startswith("tuic://"):
            u = urlparse(base)
            host = (u.hostname or "").strip()
            port = u.port or 443
            tuuid = unquote(u.username or "").strip()
            tpwd = unquote(u.password or "").strip()
            qs = {k: v[0] for k, v in parse_qs(u.query).items() if v}
            sni = (qs.get("sni") or host).strip()
            alpn = [x.strip() for x in qs.get("alpn", "h3").split(",") if x.strip()] or ["h3"]
            cc_alg = (qs.get("congestion_control") or "bbr").strip().lower()
            if cc_alg not in ("bbr", "cubic", "new_reno"):
                cc_alg = "bbr"
            udp_mode = (qs.get("udp_relay_mode") or "native").strip().lower()
            if udp_mode not in ("native", "quic"):
                udp_mode = "native"
            if str(qs.get("allow_insecure", "0")).lower() in ("1", "true"):
                return None
            if not host or not (1 <= port <= 65535) or not UUID_RE.match(tuuid):
                return None
            if BANNED_SNI_RE.search(sni):
                return None
            return {
                "protocol": "tuic",
                "dedupKey": f"tuic:{host}:{port}:{tuuid}",
                "host": host,
                "port": port,
                "remarkHint": low,
                "cfg": {
                    "uuid": tuuid,
                    "password": tpwd,
                    "type": "udp",
                    "sni": sni,
                    "alpn": alpn,
                    "congestionControl": cc_alg,
                    "udpRelayMode": udp_mode,
                },
            }

        if base.startswith("trojan://"):
            pwd = unquote(u.username or "").strip()
            sni = qs.get("sni", qs.get("peer", host)).strip()
            if len(pwd) < 6 or net not in ("tcp", "grpc", "ws") or "." not in sni or BANNED_SNI_RE.search(sni):
                return None
            return {
                "protocol": "trojan",
                "dedupKey": f"trojan:{host}:{port}:{pwd}",
                "host": host,
                "port": int(port),
                "remarkHint": low,
                "cfg": {
                    "password": pwd, "security": "tls", "type": net,
                    "sni": sni, "fp": fp, "alpn": alpn,
                    "serviceName": qs.get("serviceName", ""),
                    "path": qs.get("path", "/"), "wsHost": qs.get("host", sni),
                },
            }

        if base.startswith("vmess://"):
            raw_b64 = base[8:].strip()
            pad = raw_b64 + "=" * ((4 - len(raw_b64) % 4) % 4)
            obj = json.loads(base64.b64decode(pad).decode("utf-8", errors="ignore"))
            vhost = str(obj.get("add", "")).strip()
            vport = int(obj.get("port", 0) or 0)
            vuuid = str(obj.get("id", "")).strip()
            vnet = str(obj.get("net", "tcp") or "tcp").lower()
            vtls = str(obj.get("tls", "") or "").lower() == "tls"
            vsni = str(obj.get("sni") or obj.get("host") or vhost).strip()
            vhint = str(obj.get("ps", "")).lower()
            valpn = [x.strip() for x in str(obj.get("alpn", "") or "").split(",") if x.strip()]
            if "🇧🇾" in vhint or (not allow_ru and "🇷🇺" in vhint):
                return None
            if not vhost or not (1 <= vport <= 65535) or not UUID_RE.match(vuuid):
                return None
            if vnet not in ("tcp", "ws", "grpc") or (vtls and BANNED_SNI_RE.search(vsni)):
                return None
            return {
                "protocol": "vmess",
                "dedupKey": f"vmess:{vhost}:{vport}:{vuuid}",
                "host": vhost,
                "port": vport,
                "remarkHint": vhint,
                "cfg": {
                    "uuid": vuuid,
                    "aid": int(obj.get("aid", 0) or 0),
                    "scy": str(obj.get("scy", "auto") or "auto"),
                    "type": vnet,
                    "tls": vtls,
                    "sni": vsni,
                    "fp": "chrome",
                    "alpn": valpn,
                    "path": str(obj.get("path", "/") or "/"),
                    "wsHost": str(obj.get("host", vsni) or vsni),
                    "serviceName": str(obj.get("path", "") or ""),
                },
            }

        if base.startswith("ss://"):
            body = base[5:].strip()
            if "@" in body:
                userinfo, hostport = body.rsplit("@", 1)
                if ":" not in userinfo:
                    pad = userinfo + "=" * ((4 - len(userinfo) % 4) % 4)
                    userinfo = base64.b64decode(pad).decode("utf-8", errors="ignore")
            else:
                pad = body + "=" * ((4 - len(body) % 4) % 4)
                decoded_ss = base64.b64decode(pad).decode("utf-8", errors="ignore")
                if "@" not in decoded_ss:
                    return None
                userinfo, hostport = decoded_ss.rsplit("@", 1)
            if ":" not in userinfo or ":" not in hostport:
                return None
            method, pwd = userinfo.split(":", 1)
            method = method.strip().lower()
            pwd = pwd.strip()
            shost, sport_s = hostport.rsplit(":", 1)
            shost = shost.strip("[] ")
            sport = int(sport_s.split("/")[0].split("?")[0])
            allowed_ss = {
                "aes-128-gcm", "aes-256-gcm", "chacha20-ietf-poly1305",
                "2022-blake3-aes-128-gcm", "2022-blake3-aes-256-gcm", "2022-blake3-chacha20-poly1305",
            }
            if method not in allowed_ss or len(pwd) < 4 or not shost or not (1 <= sport <= 65535):
                return None
            return {
                "protocol": "ss",
                "dedupKey": f"ss:{shost}:{sport}:{method}:{pwd}",
                "host": shost,
                "port": sport,
                "remarkHint": low,
                "cfg": {"method": method, "password": pwd, "type": "tcp"},
            }
    except Exception:
        return None
    return None


GIGABIT_DC_RE = re.compile(
    r"(hetzner|ovh|datacamp|leaseweb|vultr|akamai|linode|digitalocean|aeza|scaleway|m247|equinix|cogent|g-core|gcore|worldstream|serverius|packethub|cdn77|psychz|choopa|oracle|amazon|google cloud|cloudflare)",
    re.I,
)


def _clash_dict_to_node(d: dict, allow_ru: bool = False):
    """Конвертирует объект прокси из Clash/Mihomo YAML в стандартный узел чекера."""
    if not isinstance(d, dict):
        return None
    ptype = str(d.get("type", "") or "").strip().lower()
    host = str(d.get("server", "") or "").strip()
    try:
        port = int(d.get("port", 0) or 0)
    except Exception:
        return None
    name = str(d.get("name", "") or "").strip()
    low = name.lower()
    if not host or not (1 <= port <= 65535):
        return None
    if "🇧🇾" in low or (not allow_ru and "🇷🇺" in low):
        return None
    if str(d.get("skip-cert-verify", "")).lower() in ("true", "1", "yes"):
        if ptype in ("hysteria2", "tuic"):
            return None

    if ptype == "hysteria2":
        if not os.path.exists(SINGBOX_BIN):
            return None
        pwd = str(d.get("password", "") or "").strip()
        sni = str(d.get("sni") or host).strip()
        if len(pwd) < 4 or "." not in sni or BANNED_SNI_RE.search(sni):
            return None
        return {
            "protocol": "hysteria2",
            "dedupKey": f"hy2:{host}:{port}:{pwd}",
            "host": host,
            "port": port,
            "remarkHint": low,
            "cfg": {
                "password": pwd,
                "sni": sni,
                "obfs": str(d.get("obfs", "") or "").strip(),
                "obfsPassword": str(d.get("obfs-password", "") or "").strip(),
                "type": "udp",
            },
        }

    if ptype == "tuic":
        if not os.path.exists(SINGBOX_BIN):
            return None
        tuuid = str(d.get("uuid", "") or "").strip()
        tpwd = str(d.get("password", "") or "").strip()
        sni = str(d.get("sni") or host).strip()
        if not UUID_RE.match(tuuid) or BANNED_SNI_RE.search(sni):
            return None
        alpn_raw = d.get("alpn") or ["h3"]
        alpn = alpn_raw if isinstance(alpn_raw, list) else [x.strip() for x in str(alpn_raw).split(",") if x.strip()]
        cc_alg = str(d.get("congestion-controller") or d.get("congestion_control") or "bbr").strip().lower()
        if cc_alg not in ("bbr", "cubic", "new_reno"):
            cc_alg = "bbr"
        return {
            "protocol": "tuic",
            "dedupKey": f"tuic:{host}:{port}:{tuuid}",
            "host": host,
            "port": port,
            "remarkHint": low,
            "cfg": {
                "uuid": tuuid,
                "password": tpwd,
                "type": "udp",
                "sni": sni,
                "alpn": alpn or ["h3"],
                "congestionControl": cc_alg,
                "udpRelayMode": str(d.get("udp-relay-mode") or "native").strip().lower(),
            },
        }

    if ptype == "vless":
        uuid = str(d.get("uuid", "") or "").strip()
        if not UUID_RE.match(uuid):
            return None
        ropts = d.get("reality-opts") if isinstance(d.get("reality-opts"), dict) else {}
        pbk = str(ropts.get("public-key") or d.get("public-key") or "").strip()
        sid = str(ropts.get("short-id") or d.get("short-id") or "").strip()
        sec = "reality" if pbk else ("tls" if str(d.get("tls", "")).lower() in ("true", "1") else "")
        if sec not in ("reality", "tls"):
            return None
        if sec == "reality" and not PBK_RE.match(pbk):
            return None
        net = str(d.get("network") or "tcp").strip().lower()
        if net not in ("tcp", "ws", "grpc", "xhttp"):
            return None
        sni = str(d.get("servername") or d.get("sni") or host).strip()
        if "." not in sni or BANNED_SNI_RE.search(sni):
            return None
        fp = str(d.get("client-fingerprint") or "chrome").strip().lower()
        if fp not in GOOD_FPS:
            fp = "chrome"
        ws_opts = d.get("ws-opts") if isinstance(d.get("ws-opts"), dict) else {}
        grpc_opts = d.get("grpc-opts") if isinstance(d.get("grpc-opts"), dict) else {}
        ws_hdrs = ws_opts.get("headers") if isinstance(ws_opts.get("headers"), dict) else {}
        return {
            "protocol": "vless",
            "dedupKey": f"vless:{host}:{port}:{uuid}",
            "host": host,
            "port": port,
            "remarkHint": low,
            "cfg": {
                "uuid": uuid, "security": sec, "type": net,
                "sni": sni, "pbk": pbk, "sid": sid, "spx": "/",
                "fp": fp, "flow": str(d.get("flow") or "").strip(), "alpn": [],
                "serviceName": str(grpc_opts.get("grpc-service-name") or "").strip(),
                "path": str(ws_opts.get("path") or "/").strip(),
                "wsHost": str(ws_hdrs.get("Host") or sni).strip(),
                "xhttpMode": "auto",
            },
        }

    if ptype == "trojan":
        pwd = str(d.get("password", "") or "").strip()
        sni = str(d.get("sni") or host).strip()
        net = str(d.get("network") or "tcp").strip().lower()
        if len(pwd) < 6 or "." not in sni or net not in ("tcp", "ws", "grpc") or BANNED_SNI_RE.search(sni):
            return None
        ws_opts = d.get("ws-opts") if isinstance(d.get("ws-opts"), dict) else {}
        grpc_opts = d.get("grpc-opts") if isinstance(d.get("grpc-opts"), dict) else {}
        return {
            "protocol": "trojan",
            "dedupKey": f"trojan:{host}:{port}:{pwd}",
            "host": host,
            "port": port,
            "remarkHint": low,
            "cfg": {
                "password": pwd, "type": net, "sni": sni, "fp": "chrome", "alpn": [],
                "serviceName": str(grpc_opts.get("grpc-service-name") or "").strip(),
                "path": str(ws_opts.get("path") or "/").strip(),
                "wsHost": sni,
            },
        }
    return None


def _parse_yaml_scalar(val: str):
    v = val.strip()
    if not v:
        return ""
    if (v.startswith('"') and v.endswith('"')) or (v.startswith("'") and v.endswith("'")):
        return v[1:-1]
    if v.startswith("[") and v.endswith("]"):
        inner = v[1:-1].strip()
        if not inner:
            return []
        return [_parse_yaml_scalar(x) for x in inner.split(",")]
    lv = v.lower()
    if lv == "true":
        return True
    if lv == "false":
        return False
    return v


def _parse_flow_yaml_obj(raw_inner: str) -> dict:
    """Pure-Python парсер одной flow-строки Clash YAML: {name: ..., type: vless, reality-opts: {public-key: ...}}."""
    out = {}
    i, n = 0, len(raw_inner)
    while i < n:
        while i < n and raw_inner[i] in " ,\t":
            i += 1
        if i >= n:
            break
        k_start = i
        while i < n and raw_inner[i] not in ":,}":
            i += 1
        key = raw_inner[k_start:i].strip().strip('"\' ')
        if i >= n or raw_inner[i] != ":":
            break
        i += 1
        while i < n and raw_inner[i] in " \t":
            i += 1
        if i >= n:
            break
        ch = raw_inner[i]
        if ch == "{":
            depth, start = 1, i + 1
            i += 1
            while i < n and depth > 0:
                if raw_inner[i] == "{":
                    depth += 1
                elif raw_inner[i] == "}":
                    depth -= 1
                i += 1
            out[key] = _parse_flow_yaml_obj(raw_inner[start:i - 1])
        elif ch == "[":
            depth, start = 1, i + 1
            i += 1
            while i < n and depth > 0:
                if raw_inner[i] == "[":
                    depth += 1
                elif raw_inner[i] == "]":
                    depth -= 1
                i += 1
            out[key] = [_parse_yaml_scalar(x) for x in raw_inner[start:i - 1].split(",") if x.strip()]
        elif ch in ('"', "'"):
            q = ch
            i += 1
            start = i
            while i < n and raw_inner[i] != q:
                if raw_inner[i] == "\\" and i + 1 < n:
                    i += 2
                    continue
                i += 1
            out[key] = raw_inner[start:i]
            if i < n:
                i += 1
        else:
            start = i
            while i < n and raw_inner[i] not in ",}":
                i += 1
            out[key] = _parse_yaml_scalar(raw_inner[start:i])
    return out


def parse_clash_yaml_nodes(txt: str, allow_ru: bool = False) -> list:
    """Pure-Python парсер Clash/Mihomo YAML (поддерживает и flow-style `- {...}` и block-style `- name: ...`)."""
    if "proxies:" not in txt:
        return []
    nodes = []
    in_proxies = False
    cur_item = None
    cur_subkey = None
    cur_sub_indent = 0
    for raw_line in txt.splitlines():
        line = raw_line.rstrip()
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        indent = len(line) - len(line.lstrip(" "))
        if indent == 0 and stripped.startswith("proxies:"):
            in_proxies = True
            continue
        if in_proxies and indent == 0 and not stripped.startswith("-"):
            if cur_item:
                nd = _clash_dict_to_node(cur_item, allow_ru=allow_ru)
                if nd:
                    nodes.append(nd)
                cur_item = None
            break
        if not in_proxies:
            continue
        if stripped.startswith("- {") and stripped.endswith("}"):
            if cur_item:
                nd = _clash_dict_to_node(cur_item, allow_ru=allow_ru)
                if nd:
                    nodes.append(nd)
                cur_item = None
            obj = _parse_flow_yaml_obj(stripped[3:-1])
            nd = _clash_dict_to_node(obj, allow_ru=allow_ru)
            if nd:
                nodes.append(nd)
            continue
        if stripped.startswith("- "):
            if cur_item:
                nd = _clash_dict_to_node(cur_item, allow_ru=allow_ru)
                if nd:
                    nodes.append(nd)
            cur_item = {}
            cur_subkey = None
            rest = stripped[2:].strip()
            if ":" in rest:
                k, v = rest.split(":", 1)
                cur_item[k.strip().strip('"\'')] = _parse_yaml_scalar(v)
            continue
        if cur_item is not None and ":" in stripped:
            k, v = stripped.split(":", 1)
            key = k.strip().strip('"\'')
            val = v.strip()
            if cur_subkey and indent > cur_sub_indent:
                if isinstance(cur_item.get(cur_subkey), dict):
                    cur_item[cur_subkey][key] = _parse_yaml_scalar(val)
            else:
                cur_subkey = None
                if not val:
                    cur_item[key] = {}
                    cur_subkey = key
                    cur_sub_indent = indent
                elif val.startswith("{") and val.endswith("}"):
                    cur_item[key] = _parse_flow_yaml_obj(val[1:-1])
                else:
                    cur_item[key] = _parse_yaml_scalar(val)
    if cur_item:
        nd = _clash_dict_to_node(cur_item, allow_ru=allow_ru)
        if nd:
            nodes.append(nd)
    return nodes


def parse_singbox_json_nodes(txt: str, allow_ru: bool = False) -> list:
    """Парсер sing-box JSON (outbounds: [...]) для Hysteria2, TUIC v5, VLESS Reality, Trojan."""
    st = txt.lstrip()
    if not st.startswith("{") or '"outbounds"' not in st[:4000]:
        return []
    try:
        data = json.loads(st)
    except Exception:
        return []
    outs = data.get("outbounds")
    if not isinstance(outs, list):
        return []
    nodes = []
    for ob in outs:
        if not isinstance(ob, dict):
            continue
        otype = str(ob.get("type", "") or "").lower()
        host = str(ob.get("server", "") or "").strip()
        try:
            port = int(ob.get("server_port", 0) or 0)
        except Exception:
            continue
        tag = str(ob.get("tag", "") or "").lower()
        if not host or not (1 <= port <= 65535):
            continue
        if "🇧🇾" in tag or (not allow_ru and "🇷🇺" in tag):
            continue
        tls = ob.get("tls") if isinstance(ob.get("tls"), dict) else {}
        sni = str(tls.get("server_name") or host).strip()
        if "." not in sni or BANNED_SNI_RE.search(sni):
            continue
        if otype == "hysteria2":
            if not os.path.exists(SINGBOX_BIN) or tls.get("insecure") is True:
                continue
            pwd = str(ob.get("password", "") or "").strip()
            if len(pwd) < 4:
                continue
            obfs = ob.get("obfs") if isinstance(ob.get("obfs"), dict) else {}
            nodes.append({
                "protocol": "hysteria2",
                "dedupKey": f"hy2:{host}:{port}:{pwd}",
                "host": host, "port": port, "remarkHint": tag,
                "cfg": {
                    "password": pwd, "sni": sni, "type": "udp",
                    "obfs": str(obfs.get("type", "") or "").strip(),
                    "obfsPassword": str(obfs.get("password", "") or "").strip(),
                },
            })
        elif otype == "tuic":
            if not os.path.exists(SINGBOX_BIN) or tls.get("insecure") is True:
                continue
            tuuid = str(ob.get("uuid", "") or "").strip()
            if not UUID_RE.match(tuuid):
                continue
            nodes.append({
                "protocol": "tuic",
                "dedupKey": f"tuic:{host}:{port}:{tuuid}",
                "host": host, "port": port, "remarkHint": tag,
                "cfg": {
                    "uuid": tuuid, "password": str(ob.get("password", "") or "").strip(),
                    "type": "udp", "sni": sni,
                    "alpn": tls.get("alpn") if isinstance(tls.get("alpn"), list) else ["h3"],
                    "congestionControl": str(ob.get("congestion_control") or "bbr").lower(),
                    "udpRelayMode": str(ob.get("udp_relay_mode") or "native").lower(),
                },
            })
        elif otype == "vless":
            uuid = str(ob.get("uuid", "") or "").strip()
            if not UUID_RE.match(uuid):
                continue
            rl = tls.get("reality") if isinstance(tls.get("reality"), dict) else {}
            pbk = str(rl.get("public_key") or "").strip()
            sec = "reality" if rl.get("enabled") and PBK_RE.match(pbk) else ("tls" if tls.get("enabled") else "")
            if sec not in ("reality", "tls"):
                continue
            tr = ob.get("transport") if isinstance(ob.get("transport"), dict) else {}
            net = str(tr.get("type") or "tcp").lower()
            if net not in ("tcp", "ws", "grpc", "xhttp"):
                continue
            utls = tls.get("utls") if isinstance(tls.get("utls"), dict) else {}
            fp = str(utls.get("fingerprint") or "chrome").lower()
            if fp not in GOOD_FPS:
                fp = "chrome"
            nodes.append({
                "protocol": "vless",
                "dedupKey": f"vless:{host}:{port}:{uuid}",
                "host": host, "port": port, "remarkHint": tag,
                "cfg": {
                    "uuid": uuid, "security": sec, "type": net,
                    "sni": sni, "pbk": pbk, "sid": str(rl.get("short_id") or "").strip(), "spx": "/",
                    "fp": fp, "flow": str(ob.get("flow") or "").strip(), "alpn": [],
                    "serviceName": str(tr.get("service_name") or "").strip(),
                    "path": str(tr.get("path") or "/").strip(),
                    "wsHost": sni, "xhttpMode": "auto",
                },
            })
    return nodes

def build_clean_uri(node, label):
    c = node["cfg"]
    proto = node["protocol"]
    if proto == "vless":
        sec = c.get("security", "reality")
        params = [
            "encryption=none",
            f"security={sec}",
            f"type={c['type']}",
            "packetEncoding=xudp",
            f"sni={quote(c.get('sni', node['host']))}",
            f"fp={c.get('fp', 'chrome')}",
        ]
        if c.get("alpn"):
            params.append(f"alpn={quote(','.join(c['alpn']))}")
        if sec == "reality":
            params.append(f"pbk={quote(c.get('pbk', ''))}")
            params.append(f"spx={quote(c.get('spx', '/'))}")
            if c.get("sid"):
                params.append(f"sid={c['sid']}")
            if c["type"] == "tcp" and c.get("flow"):
                params.append(f"flow={c['flow']}")
        if c["type"] == "grpc" and c.get("serviceName"):
            params.append(f"serviceName={quote(c['serviceName'])}")
        if c["type"] == "ws":
            params.append(f"path={quote(c.get('path', '/'))}")
            params.append(f"host={quote(c.get('wsHost', c.get('sni', node['host'])))}")
        if c["type"] == "xhttp":
            params.append(f"path={quote(c.get('path', '/'))}")
            if c.get("wsHost"):
                params.append(f"host={quote(c.get('wsHost', ''))}")
            params.append(f"mode={quote(c.get('xhttpMode', 'auto'))}")
        return f"vless://{c['uuid']}@{node['host']}:{node['port']}?{'&'.join(params)}#{quote(label)}"
    if proto == "hysteria2":
        params = [f"sni={quote(c.get('sni', node['host']))}"]
        if c.get("obfs") and c.get("obfsPassword"):
            params.append(f"obfs={quote(c['obfs'])}")
            params.append(f"obfs-password={quote(c['obfsPassword'])}")
        return f"hy2://{quote(c['password'])}@{node['host']}:{node['port']}?{'&'.join(params)}#{quote(label)}"
    if proto == "tuic":
        params = [
            f"sni={quote(c.get('sni', node['host']))}",
            f"congestion_control={quote(c.get('congestionControl', 'bbr'))}",
            f"udp_relay_mode={quote(c.get('udpRelayMode', 'native'))}",
        ]
        if c.get("alpn"):
            params.append(f"alpn={quote(','.join(c['alpn']))}")
        pwd_part = f":{quote(c.get('password', ''))}" if c.get("password") else ""
        return f"tuic://{c['uuid']}{pwd_part}@{node['host']}:{node['port']}?{'&'.join(params)}#{quote(label)}"
    if proto == "trojan":
        params = [
            "security=tls",
            f"type={c.get('type', 'tcp')}",
            f"sni={quote(c.get('sni', node['host']))}",
            f"fp={c.get('fp', 'chrome')}",
        ]
        if c.get("alpn"):
            params.append(f"alpn={quote(','.join(c['alpn']))}")
        if c.get("type") == "grpc" and c.get("serviceName"):
            params.append(f"serviceName={quote(c['serviceName'])}")
        if c.get("type") == "ws":
            params.append(f"path={quote(c.get('path', '/'))}")
            params.append(f"host={quote(c.get('wsHost', c.get('sni', node['host'])))}")
        return f"trojan://{quote(c['password'])}@{node['host']}:{node['port']}?{'&'.join(params)}#{quote(label)}"
    if proto == "vmess":
        vm = {
            "v": "2", "ps": label, "add": node["host"], "port": str(node["port"]),
            "id": c["uuid"], "aid": str(c.get("aid", 0)), "scy": c.get("scy", "auto"),
            "net": c.get("type", "tcp"), "type": "none",
            "host": c.get("wsHost", c.get("sni", node["host"])), "path": c.get("path", "/"),
            "tls": "tls" if c.get("tls") else "", "sni": c.get("sni", node["host"]),
        }
        if c.get("alpn"):
            vm["alpn"] = ",".join(c["alpn"])
        return "vmess://" + base64.b64encode(json.dumps(vm, ensure_ascii=False).encode("utf-8")).decode("ascii")
    if proto == "ss":
        cred = base64.b64encode(f"{c['method']}:{c['password']}".encode("utf-8")).decode("ascii")
        return f"ss://{cred}@{node['host']}:{node['port']}#{quote(label)}"
    return ""


def build_xray_outbound(node):
    c = node["cfg"]
    proto = node["protocol"]
    if proto == "vless":
        sec = c.get("security", "reality")
        stream = {"network": c.get("type", "tcp"), "security": sec}
        if sec == "reality":
            stream["realitySettings"] = {
                "serverName": c.get("sni", node["host"]), "fingerprint": c.get("fp", "chrome"),
                "publicKey": c.get("pbk", ""), "shortId": c.get("sid", ""), "spiderX": c.get("spx", "/"),
            }
        else:
            tls_set = {"serverName": c.get("sni", node["host"]), "fingerprint": c.get("fp", "chrome")}
            if c.get("alpn"):
                tls_set["alpn"] = c["alpn"]
            stream["tlsSettings"] = tls_set
        if c.get("type") == "grpc":
            stream["grpcSettings"] = {"serviceName": c.get("serviceName", "")}
        elif c.get("type") == "ws":
            stream["wsSettings"] = {"path": c.get("path", "/"), "headers": {"Host": c.get("wsHost", c.get("sni", node["host"]))}}
        elif c.get("type") == "xhttp":
            xh_s = {"path": c.get("path", "/"), "mode": c.get("xhttpMode", "auto")}
            if c.get("wsHost"):
                xh_s["host"] = c.get("wsHost")
            stream["xhttpSettings"] = xh_s
        user = {"id": c["uuid"], "encryption": "none"}
        if c.get("flow") and c.get("type") == "tcp" and sec == "reality":
            user["flow"] = c["flow"]
        return {
            "tag": "proxy", "protocol": "vless",
            "settings": {"vnext": [{"address": node["host"], "port": node["port"], "users": [user]}]},
            "streamSettings": stream,
        }
    if proto == "trojan":
        tls_set = {"serverName": c.get("sni", node["host"]), "fingerprint": c.get("fp", "chrome")}
        if c.get("alpn"):
            tls_set["alpn"] = c["alpn"]
        stream = {"network": c.get("type", "tcp"), "security": "tls", "tlsSettings": tls_set}
        if c.get("type") == "grpc":
            stream["grpcSettings"] = {"serviceName": c.get("serviceName", "")}
        elif c.get("type") == "ws":
            stream["wsSettings"] = {"path": c.get("path", "/"), "headers": {"Host": c.get("wsHost", c.get("sni", node["host"]))}}
        return {
            "tag": "proxy", "protocol": "trojan",
            "settings": {"servers": [{"address": node["host"], "port": node["port"], "password": c["password"]}]},
            "streamSettings": stream,
        }
    if proto == "vmess":
        vstream = {"network": c.get("type", "tcp"), "security": "tls" if c.get("tls") else "none"}
        if c.get("tls"):
            tls_set = {"serverName": c.get("sni", node["host"]), "fingerprint": "chrome"}
            if c.get("alpn"):
                tls_set["alpn"] = c["alpn"]
            vstream["tlsSettings"] = tls_set
        if c.get("type") == "ws":
            vstream["wsSettings"] = {"path": c.get("path", "/"), "headers": {"Host": c.get("wsHost", c.get("sni", node["host"]))}}
        elif c.get("type") == "grpc":
            vstream["grpcSettings"] = {"serviceName": c.get("serviceName", "")}
        return {
            "tag": "proxy", "protocol": "vmess",
            "settings": {"vnext": [{"address": node["host"], "port": node["port"], "users": [{"id": c["uuid"], "alterId": c.get("aid", 0), "security": c.get("scy", "auto")}]}]},
            "streamSettings": vstream,
        }
    if proto != "ss" or not c.get("method") or not c.get("password"):
        return None
    return {
        "tag": "proxy", "protocol": "shadowsocks",
        "settings": {"servers": [{"address": node["host"], "port": node["port"], "method": c["method"], "password": c["password"]}]},
    }



def build_singbox_outbound(node: dict, tag: str = "proxy") -> dict:
    c = node.get("cfg") or {}
    proto = node.get("protocol")
    if proto == "tuic":
        return {
            "type": "tuic",
            "tag": tag,
            "server": node["host"],
            "server_port": int(node["port"]),
            "uuid": c.get("uuid", ""),
            "password": c.get("password", ""),
            "congestion_control": c.get("congestionControl", "bbr"),
            "udp_relay_mode": c.get("udpRelayMode", "native"),
            "zero_rtt_handshake": True,
            "tls": {
                "enabled": True,
                "server_name": c.get("sni") or node["host"],
                "alpn": c.get("alpn") or ["h3"],
                "insecure": False,
            },
        }
    out = {
        "type": "hysteria2",
        "tag": tag,
        "server": node["host"],
        "server_port": int(node["port"]),
        "password": c.get("password", ""),
        "up_mbps": 150,
        "down_mbps": 500,
        "tls": {
            "enabled": True,
            "server_name": c.get("sni") or node["host"],
            "insecure": False,
        },
    }
    if c.get("obfs") and c.get("obfsPassword"):
        out["obfs"] = {"type": c["obfs"], "password": c["obfsPassword"]}
    return out


def build_singbox_hy2_config(port: int, node: dict) -> dict:
    out = build_singbox_outbound(node, tag="proxy")
    return {
        "log": {"level": "error"},
        "inbounds": [{"type": "socks", "tag": "socks-in", "listen": "127.0.0.1", "listen_port": int(port)}],
        "outbounds": [out, {"type": "direct", "tag": "direct"}],
        "route": {"final": "proxy"},
    }


def _launch_node_core(node: dict, port: int, use_fragment: bool = False):
    """Запускает sing-box для Hysteria2/TUIC или xray для VLESS/Trojan/VMess/SS; возвращает (proc, cfg_path)."""
    if node.get("protocol") in ("hysteria2", "tuic"):
        if not os.path.exists(SINGBOX_BIN):
            return None, None
        cfg = build_singbox_hy2_config(port, node)
        cmd_bin = SINGBOX_BIN
    else:
        cfg = build_temp_xray_config(port, build_xray_outbound(node), use_fragment=use_fragment)
        cmd_bin = XRAY_BIN
    fd, cfg_path = tempfile.mkstemp(suffix=".json")
    with os.fdopen(fd, "w", encoding="utf-8") as f:
        json.dump(cfg, f)
    cflags = (0x00004000 | 0x08000000) if IS_WIN else 0
    proc = subprocess.Popen([cmd_bin, "run", "-c", cfg_path], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, creationflags=cflags)
    return proc, cfg_path

def build_temp_xray_config(port: int, outbound: dict, use_fragment: bool = False) -> dict:
    ob = copy.deepcopy(outbound)
    outs = [ob]
    if use_fragment and ob.get("protocol") in ("vless", "trojan", "vmess"):
        st = ob.setdefault("streamSettings", {})
        so = st.setdefault("sockopt", {})
        if not so.get("dialerProxy"):
            so["dialerProxy"] = "frag-out"
            so["tcpNoDelay"] = True
            outs.append({
                "tag": "frag-out",
                "protocol": "freedom",
                "settings": {"fragment": {"packets": "tlshello", "length": "10-20", "interval": "10-20"}},
                "streamSettings": {"sockopt": {"tcpNoDelay": True}},
            })
    return {
        "log": {"loglevel": "none"},
        "dns": {"servers": ["1.1.1.1", "8.8.8.8", "localhost"]},
        "inbounds": [{"listen": "127.0.0.1", "port": port, "protocol": "socks", "settings": {"udp": True}}],
        "outbounds": outs,
    }


_PORT_LOCK = threading.Lock()
_RECENT_PORTS = {}

def free_port():
    now_t = time.monotonic()
    with _PORT_LOCK:
        for p_k in [k for k, ts in _RECENT_PORTS.items() if now_t - ts > 30.0]:
            del _RECENT_PORTS[p_k]
        for _ in range(40):
            with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
                s.bind(("127.0.0.1", 0))
                cand = s.getsockname()[1]
            if cand not in _RECENT_PORTS:
                _RECENT_PORTS[cand] = now_t
                return cand
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
            s.bind(("127.0.0.1", 0))
            cand = s.getsockname()[1]
        _RECENT_PORTS[cand] = now_t
        return cand


def wait_port_open(port: int, proc: subprocess.Popen, timeout: float = 6.0) -> bool:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if proc.poll() is not None:
            return False
        try:
            with socket.create_connection(("127.0.0.1", port), timeout=0.1):
                return True
        except OSError:
            time.sleep(0.05)
    return False


def calc_node_score(node) -> float:
    mbps = float(node.get("speedMbps", 0) or 0)
    rtt = int(node.get("rttMs", 9999) or 9999)
    tcp_ms = int(node.get("tcpPingMs") or min(rtt, 800))
    streak = min(4, int(node.get("okStreak", 1) or 1))
    fails = int(node.get("failCount", 0) or 0)
    uptime_bonus = (streak - 1) * 6.0 - (fails * 95.0)
    proto = node.get("protocol", "")
    sec = (node.get("cfg") or {}).get("security", "")
    # Reality / XHTTP / gRPC живут под ТСПУ дольше — даём сильный бонус стабильности
    _cfg = node.get("cfg") or {}
    _net = _cfg.get("type", "tcp")
    _sni = str(_cfg.get("sni", "") or "").lower()
    _shared_sni = any(x in _sni for x in ("microsoft.com", "apple.com", "yahoo.com", "amazon.com", "icloud.com", "google.com", "bing.com"))
    _has_vision = (proto == "vless" and sec == "reality" and _cfg.get("flow") == "xtls-rprx-vision")
    proto_bonus = 54.0 if proto in ("hysteria2", "tuic") else (52.0 if _has_vision else (36.0 if (proto == "vless" and sec == "reality") else (14.0 if proto == "trojan" else 0.0)))
    if node.get("geminiOk"):
        proto_bonus += 14.0
    if node.get("ytNoAdsOk"):
        proto_bonus += 12.0
    # Сильный приоритет гигабитным узлам (50-300+ Мбит/с вниз и высокая симметричная отдача) + низкий пинг
    eff_speed = min(mbps, 150.0) * 9.5 + max(0.0, mbps - 150.0) * 3.0
    rtt_pen = (rtt / 20.0) + (max(0, rtt - 700) / 7.0) + (max(0, rtt - 1400) / 3.5) + (tcp_ms / 15.0)
    up_mbps = float(node.get("uploadMbps", 0) or 0)
    up_bonus = min(up_mbps, 80.0) * 4.5
    if mbps >= 12.0 and rtt <= 650:
        proto_bonus += 32.0
    # Бонус гигабитным дата-центрам (Hetzner/OVH/Datacamp/LeaseWeb/Vultr/Aeza)
    if node.get("ruHopVerified"):
        proto_bonus += 45.0
    if node.get("_srcName") in ("tgproxypink_keys", "freevpnkeys_ru", "freevpnkeys_hy2", "vpnkeys_me_ru", "telegavpn_pages", "tg_tgproxypink", "tg_free_outline_keys"):
        proto_bonus += 35.0
    if proto == "vless" and _net in ("xhttp", "grpc"):
        proto_bonus += 18.0
    if not _shared_sni and "." in _sni:
        proto_bonus += 16.0
    if node.get("isGigabitDc"):
        proto_bonus += 18.0
    # Тест Bufferbloat: свободный 1-10 Гбит/с порт держит ровный пинг под 4-поточной нагрузкой
    bb = node.get("bufferbloatMs")
    if bb is not None:
        if bb <= 45:
            proto_bonus += 16.0
        elif bb >= 180:
            proto_bonus -= 12.0
    # Анти-толпа: редкий узел из 1 свежего источника быстрее, чем дубликат из 10 мега-списков
    sc = int(node.get("seenCount", 1) or 1)
    if sc == 1:
        proto_bonus += 22.0
    elif sc >= 5:
        proto_bonus -= 10.0
    return eff_speed + up_bonus - rtt_pen + uptime_bonus + proto_bonus


def _node_phys_key(node) -> str:
    ex = str(node.get("exitIp") or "").strip().lower()
    if ex:
        return f"ip:{ex}"
    return f"h:{str(node.get('host') or '').strip().lower()}"


def _add_live_node_locked(node, allow_lower_speed: bool = False):
    cc = str(node.get("countryCode", "UN")).upper()
    if cc in ("RU", "BY", "UN"):
        return False, (False, None)
    arr_cc = LIVE_BY_COUNTRY.setdefault(cc, [])
    prev_leader = arr_cc[0] if arr_cc else None

    existing_idx = next((i for i, item in enumerate(arr_cc) if item.get("dedupKey") == node["dedupKey"]), None)
    if existing_idx is not None:
        arr_cc[existing_idx] = node
    else:
        new_score = calc_node_score(node)
        # Анти-дубль по физическому серверу/выходному IP: макс. 4 узла с одного хоста (только когда в стране уже >= 12 узлов)
        pk = _node_phys_key(node)
        same_phys = [i for i, item in enumerate(arr_cc) if _node_phys_key(item) == pk]
        if len(arr_cc) >= 12 and len(same_phys) >= 4:
            worst_i = min(same_phys, key=lambda idx: calc_node_score(arr_cc[idx]))
            if new_score <= calc_node_score(arr_cc[worst_i]):
                return False, (False, None)
            arr_cc[worst_i] = node
        else:
            if not allow_lower_speed and len(arr_cc) >= NODES_PER_COUNTRY:
                weakest_score = calc_node_score(arr_cc[-1])
                if new_score <= weakest_score:
                    return False, (False, None)
            arr_cc.append(node)

    arr_cc.sort(key=lambda x: (-calc_node_score(x), -float(x.get("speedMbps", 0) or 0), int(x.get("rttMs", 9999) or 9999)))
    if len(arr_cc) > NODES_PER_COUNTRY:
        del arr_cc[NODES_PER_COUNTRY:]

    became_leader = (
        prev_leader is not None
        and arr_cc[0].get("dedupKey") == node.get("dedupKey")
        and prev_leader.get("dedupKey") != node.get("dedupKey")
    )
    return True, (became_leader, prev_leader)


def set_cooldown(dedup_key: str, seconds: int):
    with COOLDOWN_LOCK:
        COOLDOWN_CACHE[dedup_key] = time.monotonic() + seconds


def is_on_cooldown(dedup_key: str, now_mono: float) -> bool:
    with COOLDOWN_LOCK:
        exp = COOLDOWN_CACHE.get(dedup_key)
        if exp is None:
            return False
        if now_mono >= exp:
            del COOLDOWN_CACHE[dedup_key]
            return False
        return True


def tcp_prefilter_node(node):
    if node.get("protocol") in ("hysteria2", "tuic"):
        try:
            t0 = time.monotonic()
            socket.getaddrinfo(node["host"], int(node["port"]), type=socket.SOCK_DGRAM)
            node["tcpPingMs"] = max(25, min(120, int((time.monotonic() - t0) * 1000) + 35))
            return node
        except OSError:
            record_source_outcome(node.get("_srcName", ""), False)
            set_cooldown(node["dedupKey"], 1200)
            with STATE_LOCK:
                STATS["tcp_fail"] += 1
            return None
    try:
        t0 = time.monotonic()
        with socket.create_connection((node["host"], int(node["port"])), timeout=2.2):
            node["tcpPingMs"] = max(12, int((time.monotonic() - t0) * 1000))
            return node
    except OSError:
        record_source_outcome(node.get("_srcName", ""), False)
        set_cooldown(node["dedupKey"], 1200)
        with STATE_LOCK:
            STATS["tcp_fail"] += 1
        return None


if IS_WIN:
    try:
        os.system("")
    except Exception:
        pass

C_GRN = "\033[92m"
C_CYN = "\033[96m"
C_YLW = "\033[93m"
C_RST = "\033[0m"

def fmt_progress_bar(done: int, total: int, width: int = 18) -> str:
    pct = min(100, int((done * 100) / max(1, total)))
    fill = int((pct * width) / 100)
    return f"{C_CYN}[{'█' * fill}{'░' * (width - fill)}] {pct:3d}%{C_RST}"

BROWSER_UA = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/126.0.0.0 Safari/537.36"


def verify_real_blocked_sites(sess, proxies) -> bool:
    """Быстрая проверка реального прохода YouTube (Google 204 уже проверен на шаге 1)."""
    headers = {"User-Agent": BROWSER_UA, "Accept-Language": "en-US,en;q=0.9"}
    try:
        ry = sess.get("https://www.youtube.com/generate_204", proxies=proxies, headers=headers, timeout=5.0, allow_redirects=False)
        return ry.status_code in (200, 204, 301, 302)
    except Exception:
        return False


GEMINI_ALLOWED_CC = {
    "US", "GB", "DE", "NL", "FI", "SE", "CH", "PL", "FR", "AT", "CZ",
    "JP", "SG", "CA", "NO", "IT", "ES", "EE", "RO", "BG", "IE", "BE", "DK", "AU", "KR"
}

def verify_gemini_real(sess, proxies, exit_cc: str = "") -> bool:
    if exit_cc and exit_cc.upper() not in GEMINI_ALLOWED_CC:
        return False
    headers = {"User-Agent": BROWSER_UA, "Accept-Language": "en-US,en;q=0.9"}
    try:
        # 1. Проверяем реальную Google GeoIP через YouTube INNERTUBE_CONTEXT_GL (отсекает 100% RU-хостингов Aeza/Timeweb/PQ в Европе!)
        ry = sess.get("https://www.youtube.com/?hl=en", proxies=proxies, headers=headers, timeout=5.5, allow_redirects=True)
        if ry.status_code != 200:
            return False
        m_gl = re.search(r'"INNERTUBE_CONTEXT_GL"\s*:\s*"([A-Z]{2})"', ry.text or "")
        if not m_gl:
            return False
        google_cc = m_gl.group(1).upper()
        if google_cc not in GEMINI_ALLOWED_CC or google_cc in {"RU", "BY", "CN", "HK", "MO", "IR", "KP", "SY", "CU"}:
            return False

        # 1.5. Проверяем репутацию IP в Google (без капчи sorry.google.com)
        r204 = sess.get("https://www.google.com/generate_204", proxies=proxies, headers=headers, timeout=4.0, allow_redirects=False)
        if r204.status_code != 204:
            return False

        # 2. Проверяем API Gemini (отказ именно по ключу, а не по региону)
        ra = sess.get("https://generativelanguage.googleapis.com/v1beta/models?key=AIzaSyDummyTestKey123", proxies=proxies, headers=headers, timeout=5.0)
        low_a = (ra.text or "").lower()
        if ra.status_code != 400 or "location is not supported" in low_a or "permission_denied" in low_a or "failed_precondition" in low_a:
            return False
        if not ("api key not valid" in low_a or "api_key_invalid" in low_a):
            return False

        # 3. Проверяем сам веб-интерфейс gemini.google.com/app (без редиректа на /unavailable, /faq, sorry.google.com, consent)
        rg = sess.get("https://gemini.google.com/app?hl=en", proxies=proxies, headers=headers, timeout=6.5, allow_redirects=True)
        if rg.status_code != 200:
            return False
        u_low = (rg.url or "").lower()
        if not u_low.startswith("https://gemini.google.com/app") or any(x in u_low for x in ("unavailable", "/faq", "sorry.google", "consent.google", "accounts.google")):
            return False
        low_g = (rg.text or "").lower()
        if "wiz_global_data" not in low_g:
            return False
        bad_markers = (
            "sorry.google.com", "not available in your country", "isn't available",
            "isn't currently supported", "not supported in your country", "region is not supported",
            "unsupported_country", "region_not_supported", "недоступен в вашей стране",
            "не поддерживается в вашей стране", "unusual traffic", "g-recaptcha", "captcha"
        )
        if any(m in u_low or m in low_g for m in bad_markers):
            return False
        return True
    except Exception:
        return False

def verify_yt_noads_real(sess, proxies) -> bool:
    headers = {
        "User-Agent": BROWSER_UA,
        "Accept-Language": "en-US,en;q=0.9",
        "Cookie": "CONSENT=PENDING+987; SOCS=CAESEwgDEgk0ODE3Nzk3MjQaAmVuIAEaBgiA_LyaBg",
    }
    for yt_url in ("https://www.youtube.com/?hl=en&gl=US", "https://m.youtube.com/?hl=en"):
        try:
            r = sess.get(yt_url, proxies=proxies, headers=headers, timeout=6.5, allow_redirects=True)
            if r.status_code != 200:
                continue
            u_low = (r.url or "").lower()
            if "sorry.google" in u_low:
                return False
            if "consent.youtube" in u_low:
                continue
            body = r.text or ""
            low_b = body.lower()
            if "sign in to confirm" in low_b or "unusual traffic" in low_b:
                return False
            m = re.search(r'"INNERTUBE_CONTEXT_GL"\s*:\s*"([A-Z]{2})"', body)
            if m:
                return m.group(1).upper() in YT_NOADS_COUNTRIES
        except Exception:
            continue
    return False


def _probe_node_via_open_port(node, port: int, total_cands: int):
    global CHECKED_COUNT
    sess = make_session()
    try:
        proxies = {"http": f"socks5h://127.0.0.1:{port}", "https": f"socks5h://127.0.0.1:{port}"}
        rtt = None
        last_probe_err = ""
        for probe_url, p_to in (
            ("https://www.gstatic.com/generate_204", 4.2),
            ("https://cp.cloudflare.com/generate_204", 3.5),
        ):
            try:
                t0 = time.monotonic()
                r1 = sess.get(probe_url, proxies=proxies, timeout=p_to, allow_redirects=False)
                rtt_try = int((time.monotonic() - t0) * 1000)
                if r1.status_code == 204 and len(r1.content) == 0 and rtt_try <= MAX_RTT_MS:
                    rtt = rtt_try
                    break
                last_probe_err = f"HTTP {r1.status_code} ({rtt_try}ms)"
            except Exception as pe:
                last_probe_err = type(pe).__name__
                continue
        if rtt is None:
            set_cooldown(node["dedupKey"], 720)
            with STATE_LOCK:
                record_source_outcome(node.get("_srcName", ""), False)
                STATS["gstatic_fail"] += 1
                if STATS["gstatic_fail"] <= 3:
                    print(f"  [DEBUG 204-отказ #{STATS['gstatic_fail']}] {node.get('host')}:{node.get('port')} -> {last_probe_err}")
            return None

        cc = "UN"
        exit_ip = None
        try:
            tr = sess.get("https://1.1.1.1/cdn-cgi/trace", proxies=proxies, timeout=5.5)
            if tr.ok:
                m = re.search(r"^loc=([A-Z]{2})$", tr.text, re.M)
                if m:
                    cc = m.group(1)
                mip = re.search(r"^ip=([^\s]+)$", tr.text, re.M)
                if mip:
                    exit_ip = mip.group(1).strip()
        except Exception:
            pass
        if exit_ip and LOCAL_PUBLIC_IP and exit_ip == LOCAL_PUBLIC_IP:
            set_cooldown(node["dedupKey"], 1200)
            with STATE_LOCK:
                STATS["trace_fail"] += 1
            return None
        if cc == "UN":
            for geo_url, key in (
                ("https://api.country.is/", "country"),
                ("http://ip-api.com/json/?fields=countryCode", "countryCode"),
                ("https://ifconfig.co/country-iso", None),
                ("https://ipinfo.io/country", None),
            ):
                try:
                    tr_g = sess.get(geo_url, proxies=proxies, timeout=4.0)
                    if tr_g.ok:
                        if key:
                            cc = str(tr_g.json().get(key, "UN")).upper()
                        else:
                            txt_cc = (tr_g.text or "").strip().upper()
                            if len(txt_cc) == 2 and txt_cc.isalpha():
                                cc = txt_cc
                        if cc not in ("UN", ""):
                            break
                except Exception:
                    pass
        if cc in ("RU", "BY", "UN"):
            set_cooldown(node["dedupKey"], 1200)
            with STATE_LOCK:
                STATS["trace_fail"] += 1
            return None

        is_mass = cc in MASS_COUNTRIES
        is_yt_cc = cc in YT_NOADS_COUNTRIES
        with STATE_LOCK:
            cur_cc_cnt = len(LIVE_BY_COUNTRY.get(cc, []))
        is_scarce_rare = (not is_mass) and (cur_cc_cnt < 4)
        if CLOUD_RU_MODE and not is_yt_cc:
            max_cc_rtt = 220 if is_mass else (380 if is_scarce_rare else 280)
            min_req_bytes = 393216 if is_mass else 262144
            min_req_mbps = 28.0 if is_mass else (12.0 if is_scarce_rare else 22.0)
        else:
            max_cc_rtt = 1400 if is_mass else (2000 if is_scarce_rare else 1600)
            min_req_bytes = 131072 if is_mass else 65536
            min_req_mbps = 3.0 if is_mass else (1.0 if is_scarce_rare else 2.0)
        if rtt > max_cc_rtt:
            set_cooldown(node["dedupKey"], 600)
            with STATE_LOCK:
                STATS["gstatic_fail"] += 1
            return None

        total_bytes = 0
        dl_sec = 1.0
        with DL_SEM:
            for item_url in SPEED_URLS:
                test_url, extra_hdrs = item_url if isinstance(item_url, tuple) else (item_url, None)
                try:
                    total_bytes = 0
                    t_first = None
                    r3 = sess.get(test_url, proxies=proxies, headers=extra_hdrs or {}, timeout=7.0, stream=True)
                    if r3.status_code in (200, 206):
                        for chunk in r3.iter_content(chunk_size=32768):
                            if chunk:
                                if t_first is None:
                                    t_first = time.monotonic()
                                total_bytes += len(chunk)
                            if total_bytes >= 524288 or (t_first and (time.monotonic() - t_first) > 3.5):
                                break
                    r3.close()
                    if t_first and total_bytes >= min_req_bytes:
                        dl_sec = max(0.05, time.monotonic() - t_first)
                        break
                except Exception:
                    continue

        if total_bytes < 32768:
            set_cooldown(node["dedupKey"], 600)
            with STATE_LOCK:
                STATS["speed_fail"] += 1
            return None
        mbps = round((total_bytes * 8) / (dl_sec * 1_000_000), 1)
        if mbps < min_req_mbps:
            set_cooldown(node["dedupKey"], 300)
            with STATE_LOCK:
                STATS["speed_fail"] += 1
            return None

        # Двухступенчатый Multi-CDN Турбо-замер (3 МБ через Cloudflare / Hetzner 10Gbps)
        if mbps >= 20.0:
            for t_url, t_hdrs in TURBO_SPEED_URLS:
                try:
                    tb2, tf2 = 0, None
                    r_turbo = sess.get(t_url, proxies=proxies, headers=t_hdrs or {}, timeout=6.0, stream=True)
                    if r_turbo.status_code in (200, 206):
                        for ch in r_turbo.iter_content(chunk_size=65536):
                            if ch:
                                if tf2 is None:
                                    tf2 = time.monotonic()
                                tb2 += len(ch)
                            if tb2 >= 3145728 or (tf2 and (time.monotonic() - tf2) > 4.0):
                                break
                    r_turbo.close()
                    if tf2 and tb2 >= 524288:
                        mbps = round((tb2 * 8) / (max(0.05, time.monotonic() - tf2) * 1_000_000), 1)
                        break
                except Exception:
                    continue

        upload_mbps = 0.0
        up_payload = b"0" * 131072
        with UP_SEM:
            for up_url in UPLOAD_URLS:
                try:
                    tu0 = time.monotonic()
                    ru_up = sess.post(up_url, data=up_payload, proxies=proxies, timeout=4.0)
                    if ru_up.status_code in (200, 201, 204):
                        up_sec = max(0.04, time.monotonic() - tu0)
                        upload_mbps = round((len(up_payload) * 8) / (up_sec * 1_000_000), 1)
                        break
                except Exception:
                    continue
        min_req_up = (3.5 if is_mass else (1.0 if is_scarce_rare else 2.0)) if (CLOUD_RU_MODE and not is_yt_cc) else (0.5 if is_mass else (0.25 if is_scarce_rare else 0.4))
        if upload_mbps < min_req_up:
            set_cooldown(node["dedupKey"], 600)
            with STATE_LOCK:
                STATS["speed_fail"] += 1
            return None
        node["uploadMbps"] = upload_mbps

        jitter_ms = None
        if cc in GAMING_COUNTRIES and rtt <= 180:
            rtts = [rtt]
            for _ in range(2):
                try:
                    tp0 = time.monotonic()
                    rp = sess.get("https://www.gstatic.com/generate_204", proxies=proxies, timeout=2.0, allow_redirects=False)
                    if rp.status_code == 204:
                        rtts.append(int((time.monotonic() - tp0) * 1000))
                except Exception:
                    break
            if len(rtts) >= 2:
                rtt = int(sum(rtts) / len(rtts))
                jitter_ms = max(rtts) - min(rtts)

        gemini_ok = False
        if cc in AI_CLEAN_COUNTRIES and mbps >= 4.0 and upload_mbps >= 0.55 and rtt <= 1200:
            gemini_ok = verify_gemini_real(sess, proxies, cc)

        yt_noads_ok = False
        if cc in YT_NOADS_COUNTRIES and mbps >= 1.5 and upload_mbps >= 0.3 and rtt <= 1800:
            yt_noads_ok = verify_yt_noads_real(sess, proxies)

        now_ts = int(time.time())
        node["rttMs"] = rtt
        node["jitterMs"] = jitter_ms
        node["speedMbps"] = mbps
        node["countryCode"] = cc
        if exit_ip:
            node["exitIp"] = exit_ip
        node["geminiOk"] = gemini_ok
        node["ytNoAdsOk"] = yt_noads_ok
        node["isTop150"] = True
        node["okStreak"] = int(node.get("okStreak", 0) or 0) + 1
        node["failCount"] = 0
        node["lastOkAt"] = now_ts
        node["checkedAt"] = now_ts
        node["baseUri"] = build_clean_uri(node, f"{cc} {mbps}Mbps").split("#")[0]

        global LAST_INCREMENTAL_UPLOAD_TS
        should_save = False
        should_upload_now = False
        with STATE_LOCK:
            added, leader_info = _add_live_node_locked(node, allow_lower_speed=False)
            if not added:
                set_cooldown(node["dedupKey"], 180)
                STATS["speed_fail"] += 1
                return None
            record_source_outcome(node.get("_srcName", ""), True)
            STATS["ok"] += 1
            should_save = (STATS["ok"] % 5 == 0)
            now_mono = time.monotonic()
            should_upload_now = (LAST_INCREMENTAL_UPLOAD_TS == 0.0) or (now_mono - LAST_INCREMENTAL_UPLOAD_TS >= 90)

            became_leader, prev_leader = leader_info
            tags = []
            if node.get("protocol") in ("hysteria2", "tuic"):
                tags.append(node["protocol"].upper())
            if gemini_ok:
                tags.append("Gemini")
            if yt_noads_ok:
                tags.append("YT-NoAds")
            if jitter_ms is not None and jitter_ms <= 25 and rtt <= 110:
                tags.append(f"Game(jit={jitter_ms}ms)")
            tag_str = f" [{'/'.join(tags)}]" if tags else ""
            full_cc = cname(cc)
            is_first_in_cc = len(LIVE_BY_COUNTRY.get(cc, [])) == 1
            if is_first_in_cc:
                print(f"  + {full_cc} — {mbps} Мбит/с, {rtt} мс{tag_str}")
            elif became_leader and prev_leader:
                print(f"  ★ Новый #1 {full_cc}: {mbps} Мбит/с, {rtt} мс{tag_str}")
            elif tags:
                print(f"  • {full_cc} {tag_str.strip()}: {mbps} Мбит/с, {rtt} мс")
        if should_save:
            save_snapshot()
        if should_upload_now:
            globals()["LAST_INCREMENTAL_UPLOAD_TS"] = time.monotonic()
            trigger_incremental_upload()
        return node
    except Exception:
        set_cooldown(node["dedupKey"], 600)
        return None
    finally:
        sess.close()
        with STATE_LOCK:
            CHECKED_COUNT += 1
            if CHECKED_COUNT > 0 and CHECKED_COUNT % 100 == 0:
                total_live_now = sum(len(v) for v in LIVE_BY_COUNTRY.values())
                print(
                    f"  {fmt_progress_bar(CHECKED_COUNT, total_cands)} {CHECKED_COUNT}/{total_cands} | {C_GRN}OK: {STATS.get('ok', 0)}{C_RST} | "
                    f"204-отказ: {STATS.get('gstatic_fail', 0)} | в базе: {total_live_now} серв. ({len(LIVE_BY_COUNTRY)} стран)"
                )


def test_node_real_ru(node, total_cands: int):
    port = free_port()
    proc = None
    cfg_path = None
    try:
        proc, cfg_path = _launch_node_core(node, port, use_fragment=False)
        if not proc:
            return None
        if not wait_port_open(port, proc, timeout=3.8):
            time.sleep(0.08)
            set_cooldown(node["dedupKey"], 720)
            with STATE_LOCK:
                record_source_outcome(node.get("_srcName", ""), False)
                STATS["port_fail"] += 1
            return None
        return _probe_node_via_open_port(node, port, total_cands)
    finally:
        if proc and proc.poll() is None:
            proc.terminate()
            try:
                proc.wait(timeout=1)
            except Exception:
                proc.kill()
        if cfg_path:
            try:
                os.remove(cfg_path)
            except Exception:
                pass


def run_xray_batch(batch_nodes: list, total_cands: int):
    """Мульти-аутбаунд пачка: до 36 Xray-узлов в ОДНОМ процессе xray.exe (в 36x меньше запусков на Windows!)."""
    if not batch_nodes:
        return
    pairs, inbounds, outbounds, rules = [], [], [], []
    for idx, n in enumerate(batch_nodes):
        try:
            ob = build_xray_outbound(n)
            if not ob:
                continue
        except Exception:
            continue
        p = free_port()
        ob["tag"] = f"out_{idx}"
        inbounds.append({"tag": f"in_{idx}", "listen": "127.0.0.1", "port": p, "protocol": "socks", "settings": {"udp": True}})
        outbounds.append(ob)
        rules.append({"type": "field", "inboundTag": [f"in_{idx}"], "outboundTag": f"out_{idx}"})
        pairs.append((n, p))
    if not pairs:
        return
    cfg = {
        "log": {"loglevel": "none"},
        "dns": {"servers": ["1.1.1.1", "8.8.8.8", "localhost"]},
        "inbounds": inbounds,
        "outbounds": outbounds,
        "routing": {"rules": rules},
    }
    fd, cfg_path = tempfile.mkstemp(suffix=".json")
    proc = None
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            json.dump(cfg, f)
        cflags = (0x00004000 | 0x08000000) if IS_WIN else 0
        proc = subprocess.Popen([XRAY_BIN, "run", "-c", cfg_path], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, creationflags=cflags)
        if not wait_port_open(pairs[0][1], proc, timeout=6.5) or (len(pairs) > 1 and not wait_port_open(pairs[-1][1], proc, timeout=4.5)):
            if proc and proc.poll() is None:
                proc.terminate()
            with concurrent.futures.ThreadPoolExecutor(max_workers=16) as ex:
                list(ex.map(lambda n: test_node_real_ru(n, total_cands), batch_nodes))
            return
        with concurrent.futures.ThreadPoolExecutor(max_workers=min(len(pairs), 36)) as ex:
            list(ex.map(lambda np: _probe_node_via_open_port(np[0], np[1], total_cands), pairs))
    finally:
        if proc and proc.poll() is None:
            proc.terminate()
            try:
                proc.wait(timeout=1.2)
            except Exception:
                proc.kill()
        try:
            os.remove(cfg_path)
        except Exception:
            pass


def run_singbox_batch(batch_nodes: list, total_cands: int):
    """Мульти-аутбаунд пачка: до 36 Hysteria2/TUIC-узлов в ОДНОМ процессе sing-box.exe!"""
    if not batch_nodes or not os.path.exists(SINGBOX_BIN):
        return
    pairs, inbounds, outbounds, rules = [], [], [], []
    for idx, n in enumerate(batch_nodes):
        try:
            ob = build_singbox_outbound(n, tag=f"out_{idx}")
        except Exception:
            continue
        p = free_port()
        inbounds.append({"type": "socks", "tag": f"in_{idx}", "listen": "127.0.0.1", "listen_port": int(p)})
        outbounds.append(ob)
        rules.append({"inbound": [f"in_{idx}"], "outbound": f"out_{idx}"})
        pairs.append((n, p))
    if not pairs:
        return
    outbounds.append({"type": "direct", "tag": "direct"})
    cfg = {
        "log": {"level": "error"},
        "inbounds": inbounds,
        "outbounds": outbounds,
        "route": {"rules": rules, "final": "direct"},
    }
    fd, cfg_path = tempfile.mkstemp(suffix=".json")
    proc = None
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            json.dump(cfg, f)
        cflags = (0x00004000 | 0x08000000) if IS_WIN else 0
        proc = subprocess.Popen([SINGBOX_BIN, "run", "-c", cfg_path], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, creationflags=cflags)
        if not wait_port_open(pairs[0][1], proc, timeout=6.5) or (len(pairs) > 1 and not wait_port_open(pairs[-1][1], proc, timeout=4.5)):
            if proc and proc.poll() is None:
                proc.terminate()
            with concurrent.futures.ThreadPoolExecutor(max_workers=12) as ex:
                list(ex.map(lambda n: test_node_real_ru(n, total_cands), batch_nodes))
            return
        with concurrent.futures.ThreadPoolExecutor(max_workers=min(len(pairs), 36)) as ex:
            list(ex.map(lambda np: _probe_node_via_open_port(np[0], np[1], total_cands), pairs))
    finally:
        if proc and proc.poll() is None:
            proc.terminate()
            try:
                proc.wait(timeout=1.2)
            except Exception:
                proc.kill()
        try:
            os.remove(cfg_path)
        except Exception:
            pass

HOST_GEOIP_CACHE = {}

def batch_filter_russian_nodes(nodes: list) -> list:
    # Быстрая пакетная проверка GeoIP через HTTPS GeoJS + ip-api.com
    ip_map = {}
    for n in nodes:
        if (n.get("cfg") or {}).get("type") == "ws":
            continue
        h = str(n.get("host") or "").strip()
        if not h:
            continue
        try:
            ip = socket.gethostbyname(h)
            ip_map.setdefault(ip, []).append(n)
        except Exception:
            continue
    unknown_ips = [ip for ip in ip_map.keys() if ip not in HOST_GEOIP_CACHE]
    sess = make_session()
    geo_ok = 0
    try:
        # 1) GeoJS HTTPS batch (до 80 IP за запрос)
        for i in range(0, len(unknown_ips), 80):
            chunk = unknown_ips[i:i+80]
            try:
                r = sess.get("https://get.geojs.io/v1/ip/country.json?ip=" + ",".join(chunk), timeout=8.0)
                if r.status_code == 200:
                    data = r.json()
                    items = data if isinstance(data, list) else [data]
                    for item in items:
                        q = item.get("ip")
                        cc = str(item.get("country", "UN")).upper()
                        if q:
                            HOST_GEOIP_CACHE[q] = cc
                            geo_ok += 1
            except Exception:
                pass
        # 2) Добиваем оставшиеся через ip-api.com/batch
        still_unk = [ip for ip in unknown_ips if ip not in HOST_GEOIP_CACHE]
        for i in range(0, len(still_unk), 100):
            chunk = still_unk[i:i+100]
            try:
                r = sess.post("http://ip-api.com/batch?fields=query,countryCode", json=chunk, timeout=8.0)
                if r.status_code == 200:
                    for item in r.json():
                        q = item.get("query")
                        cc = str(item.get("countryCode", "UN")).upper()
                        if q:
                            HOST_GEOIP_CACHE[q] = cc
                            geo_ok += 1
            except Exception:
                pass
    finally:
        sess.close()
    ru_only = []
    for ip, arr in ip_map.items():
        if HOST_GEOIP_CACHE.get(ip) == "RU":
            ru_only.extend(arr)
    if not ru_only and geo_ok == 0:
        # Если оба GeoIP-сервиса недоступны, не обнуляем — берём только проверенные CIDR-списки
        return [n for n in nodes if (n.get("cfg") or {}).get("type") != "ws" and "cidr" in str(n.get("source", "")).lower()]
    return ru_only

def build_cascade_xray_config(local_port: int, ru_outbound: dict, exit_outbound: dict) -> dict:
    ru_ob = copy.deepcopy(ru_outbound)
    ru_ob["tag"] = "ru-hop"
    ex_ob = copy.deepcopy(exit_outbound)
    ex_ob["tag"] = "proxy"
    ss = ex_ob.setdefault("streamSettings", {})
    sock = ss.setdefault("sockopt", {})
    sock["dialerProxy"] = "ru-hop"
    return {
        "log": {"loglevel": "none"},
        "inbounds": [{"tag": "socks-in", "port": local_port, "listen": "127.0.0.1", "protocol": "socks", "settings": {"udp": True}}],
        "outbounds": [ex_ob, ru_ob, {"tag": "direct", "protocol": "freedom"}]
    }

def verify_vk_real(sess, proxies):
    try:
        r = sess.get("https://api.vk.com/method/utils.getServerTime?v=5.131", proxies=proxies, timeout=3.5)
        if r.status_code == 200 and '"response":' in r.text:
            return True
    except Exception:
        pass
    try:
        r2 = sess.get("https://m.vk.com/", proxies=proxies, timeout=3.5, allow_redirects=False)
        if r2.status_code in (200, 301, 302):
            return True
    except Exception:
        pass
    return False


def test_ru_whitelist_node(node):
    if (node.get("cfg") or {}).get("type") == "ws":
        return None
    try:
        with socket.create_connection((node["host"], int(node["port"])), timeout=1.5):
            pass
    except OSError:
        return None

    port = free_port()
    proc = None
    cfg_path = None
    sess = make_session()
    try:
        proc, cfg_path = _launch_node_core(node, port, use_fragment=False)
        if not proc:
            return False
        if not wait_port_open(port, proc, timeout=5.5):
            return None
        proxies = {"http": f"socks5h://127.0.0.1:{port}", "https": f"socks5h://127.0.0.1:{port}"}
        for p_url in ("https://www.google.com/generate_204", "https://cp.cloudflare.com/generate_204"):
            try:
                t0 = time.monotonic()
                r = sess.get(p_url, proxies=proxies, timeout=3.5, allow_redirects=False)
                rtt = int((time.monotonic() - t0) * 1000)
                if r.status_code == 204 and rtt <= 1800:
                    spd_mbps = 0.0
                    spd_real = False
                    for dl_bytes in (262144, 131072):
                        try:
                            ts0 = time.monotonic()
                            rs = sess.get(f"https://speed.cloudflare.com/__down?bytes={dl_bytes}", proxies=proxies, timeout=5.0)
                            dt = max(0.05, time.monotonic() - ts0)
                            if rs.status_code == 200 and len(rs.content) >= 32768:
                                spd_mbps = round((len(rs.content) * 8) / (dt * 1_000_000), 1)
                                spd_real = True
                                break
                        except Exception:
                            continue
                    if not spd_real:
                        spd_mbps = round(max(1.5, min(8.0, 4000.0 / max(rtt, 200))), 1)

                    # Строго проверяем реальный выходной IP через 1.1.1.1/cdn-cgi/trace — никаких немецких/ЕС серверов в БС!
                    wl_exit_cc = "UN"
                    try:
                        tr_wl = sess.get("https://1.1.1.1/cdn-cgi/trace", proxies=proxies, timeout=4.0)
                        if tr_wl.ok:
                            m_wl = re.search(r"^loc=([A-Z]{2})$", tr_wl.text, re.M)
                            if m_wl:
                                wl_exit_cc = m_wl.group(1).upper()
                    except Exception:
                        pass
                    if wl_exit_cc != "RU":
                        return None
                    node["vkVerified"] = verify_vk_real(sess, proxies)
                    node["countryCode"] = "RU"
                    node["rttMs"] = rtt
                    node["speedMbps"] = spd_mbps
                    node["speedReal"] = spd_real
                    node["checkedAt"] = int(time.time())
                    node["isCascadeOnly"] = False
                    node["baseUri"] = build_clean_uri(node, f"RU {spd_mbps}Mbps").split("#")[0]
                    return node
            except Exception:
                continue
        # Если сама RU-нода не открывает Google (РКН), пробуем каскад RU -> лучший зарубежный сервер из базы
        exit_cand = None
        with STATE_LOCK:
            for cc_arr in LIVE_BY_COUNTRY.values():
                for cnode in cc_arr:
                    if cnode.get("protocol") == "vless" and (cnode.get("cfg") or {}).get("security") == "reality":
                        exit_cand = cnode
                        break
                if exit_cand:
                    break
        if exit_cand:
            if proc and proc.poll() is None:
                proc.terminate()
                try: proc.wait(timeout=1)
                except Exception: proc.kill()
            port2 = free_port()
            cfg2 = build_cascade_xray_config(port2, build_xray_outbound(node), build_xray_outbound(exit_cand))
            fd2, cfg_path2 = tempfile.mkstemp(suffix=".json")
            proc2 = None
            try:
                with os.fdopen(fd2, "w", encoding="utf-8") as f2:
                    json.dump(cfg2, f2)
                proc2 = subprocess.Popen([XRAY_BIN, "run", "-c", cfg_path2], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, creationflags=cflags)
                if wait_port_open(port2, proc2, timeout=3.0):
                    p2 = {"http": f"socks5h://127.0.0.1:{port2}", "https": f"socks5h://127.0.0.1:{port2}"}
                    t0 = time.monotonic()
                    r2 = sess.get("https://www.google.com/generate_204", proxies=p2, timeout=5.5, allow_redirects=False)
                    rtt2 = int((time.monotonic() - t0) * 1000)
                    if r2.status_code == 204 and rtt2 <= 1800:
                        spd2 = 0.0
                        spd2_real = False
                        try:
                            ts2 = time.monotonic()
                            rs2 = sess.get("https://speed.cloudflare.com/__down?bytes=131072", proxies=p2, timeout=5.5)
                            dt2 = max(0.05, time.monotonic() - ts2)
                            if rs2.status_code == 200 and len(rs2.content) >= 32768:
                                spd2 = round((len(rs2.content) * 8) / (dt2 * 1_000_000), 1)
                                spd2_real = True
                        except Exception:
                            pass
                        if not spd2_real:
                            spd2 = round(max(1.5, min(6.0, 3500.0 / max(rtt2, 250))), 1)

                        node["vkVerified"] = verify_vk_real(sess, p2)
                        node["countryCode"] = "RU"
                        node["rttMs"] = rtt2
                        node["speedMbps"] = spd2
                        node["speedReal"] = spd2_real
                        node["isCascadeOnly"] = True
                        node["checkedAt"] = int(time.time())
                        return node
            except Exception:
                pass
            finally:
                if proc2 and proc2.poll() is None:
                    proc2.terminate()
                    try: proc2.wait(timeout=1)
                    except Exception: proc2.kill()
                try: os.remove(cfg_path2)
                except Exception: pass
        return None
    except Exception:
        return None
    finally:
        sess.close()
        if proc and proc.poll() is None:
            proc.terminate()
            try:
                proc.wait(timeout=1)
            except Exception:
                proc.kill()
        try:
            os.remove(cfg_path)
        except Exception:
            pass


def discover_extra_sources(round_num: int, hunt_countries: list = None):
    found_urls = []
    sess = make_session()
    try:
        for idx_url in (
            "https://cdn.jsdelivr.net/gh/mehdirzfx/v2ray-sub@main/README.md",
            "https://cdn.jsdelivr.net/gh/barry-far/V2ray-Config@main/README.md",
            "https://cdn.jsdelivr.net/gh/Epodonios/v2ray-configs@main/README.md",
            "https://raw.githubusercontent.com/mehdirzfx/v2ray-sub/main/README.md",
        ):
            try:
                rm = sess.get(idx_url, timeout=10)
                if rm.ok and len(rm.text) > 5000:
                    raw_links = re.findall(
                        r"https://(?:raw\.githubusercontent\.com|cdn\.jsdelivr\.net/gh)/[^\s)\]>\"']+?\.(?:txt|sub|mix)",
                        rm.text,
                    )
                    for u in raw_links:
                        low_u = u.lower()
                        if any(skip in low_u for skip in ("clash", "singbox", ".yaml", ".yml", ".json", "hysteria", "tuic")):
                            continue
                        repo_tag = u.split("/")[3] if len(u.split("/")) > 4 else "gh"
                        is_quality = any(k in low_u for k in ("/countr", "/by-country/", "verified", "alive", "clean", "checked", "fast", "top100", "reality"))
                        if is_quality:
                            found_urls.append((f"sub_{repo_tag}", u, 250))
            except Exception:
                continue

        queries_to_run = []
        if hunt_countries:
            for hcc in hunt_countries[:3]:
                en_n = TARGET_HUNT_COUNTRIES.get(hcc, hcc)
                queries_to_run.append((f"vless {en_n} config", hcc))
        if round_num >= 1 or not queries_to_run:
            q1 = GITHUB_QUERIES[(round_num * 2 - 2) % len(GITHUB_QUERIES)]
            q2 = GITHUB_QUERIES[(round_num * 2 - 1) % len(GITHUB_QUERIES)]
            queries_to_run.append((q1, None))
            queries_to_run.append((q2, None))

        for q_str, hcc_tag in queries_to_run:
            page = ((round_num - 1) // max(1, len(GITHUB_QUERIES))) % 2 + 1
            gh_api = f"https://api.github.com/search/repositories?q={quote(q_str)}&sort=updated&order=desc&per_page=20&page={page}"
            r = sess.get(gh_api, headers={"Accept": "application/vnd.github+json"}, timeout=8)
            if r.ok:
                for item in r.json().get("items", []):
                    full_name = item.get("full_name")
                    branch = item.get("default_branch", "main")
                    if not full_name:
                        continue
                    c_paths = ["sub.txt", "vless.txt", "reality.txt", "configs.txt", "All_Configs_Sub.txt"]
                    if hcc_tag:
                        en_file = TARGET_HUNT_COUNTRIES.get(hcc_tag, hcc_tag).replace(" ", "_")
                        c_paths = [f"countries/{hcc_tag.lower()}.txt", f"output/country/{hcc_tag}.txt", f"Countries/{en_file}.txt"] + c_paths[:3]
                    tag_prefix = f"hunt_{hcc_tag.lower()}_" if hcc_tag else "gh_"
                    for candidate_path in c_paths:
                        found_urls.append((f"{tag_prefix}{full_name.split('/')[0]}", f"https://cdn.jsdelivr.net/gh/{full_name}@{branch}/{candidate_path}", 350))
    except Exception:
        pass
    finally:
        sess.close()

    dedup = []
    base_urls = {u for _, u, _ in SOURCES}
    for name, u, cap in found_urls:
        if u not in base_urls and u not in DISCOVERED_URLS_CACHE:
            DISCOVERED_URLS_CACHE.add(u)
            dedup.append((name, u, cap))
    DISCOVERED_URLS_CACHE.clear()
    random.shuffle(dedup)
    return dedup[:500]


_FETCH_TLS = threading.local()
_FETCH_SESSIONS = []
_FETCH_SESS_LOCK = threading.Lock()
_DEAD_SOURCE_URLS = set()
_DEAD_SOURCE_LOCK = threading.Lock()


def _get_thread_fetch_session():
    sess = getattr(_FETCH_TLS, "sess", None)
    if sess is None:
        sess = make_session()
        _FETCH_TLS.sess = sess
        with _FETCH_SESS_LOCK:
            _FETCH_SESSIONS.append(sess)
    return sess


def _close_all_fetch_sessions():
    with _FETCH_SESS_LOCK:
        for s in _FETCH_SESSIONS:
            try:
                s.close()
            except Exception:
                pass
        _FETCH_SESSIONS.clear()


def fetch_source(item, allow_ru: bool = False):
    name, url, cap = item
    with _DEAD_SOURCE_LOCK:
        if url in _DEAD_SOURCE_URLS:
            return name, []

    tier = 1 if name in TIER1_NAMES else 2
    s = _get_thread_fetch_session()
    try:
        r = s.get(url, timeout=6.5)
        if r.status_code in (404, 410) and "cdn.jsdelivr.net/gh/" not in url:
            with _DEAD_SOURCE_LOCK:
                _DEAD_SOURCE_URLS.add(url)
            return name, []
        if (not r.ok or len(r.text) < 40) and "cdn.jsdelivr.net/gh/" in url:
            raw_u = url.replace("https://cdn.jsdelivr.net/gh/", "https://raw.githubusercontent.com/").replace("@", "/")
            r = s.get(raw_u, timeout=6.5)
            if r.status_code in (404, 410):
                with _DEAD_SOURCE_LOCK:
                    _DEAD_SOURCE_URLS.add(url)
                return name, []
        if not r.ok:
            return name, []
        rare_parsed, mass_parsed = [], []
        parsed_nodes = []
        txt_body = r.text or ""
        if "proxies:" in txt_body[:2500] and not any(p in txt_body[:1000] for p in ("vless://", "hy2://", "tuic://", "trojan://", "vmess://")):
            parsed_nodes = parse_clash_yaml_nodes(txt_body, allow_ru=allow_ru)
        elif txt_body.lstrip().startswith("{") and '"outbounds"' in txt_body[:4000]:
            parsed_nodes = parse_singbox_json_nodes(txt_body, allow_ru=allow_ru)
        elif "<html" in txt_body[:1500].lower() or "<!doctype" in txt_body[:1500].lower():
            unesc = html.unescape(txt_body)
            raw_uris = set(_TG_PROXY_URI_RE.findall(unesc))
            raw_uris.update(_TG_PROXY_URI_RE.findall(unquote(unesc)))
            for line in raw_uris:
                n = parse_node(line, allow_ru=allow_ru)
                if n:
                    parsed_nodes.append(n)
        else:
            for line in decode_lines(txt_body):
                n = parse_node(line, allow_ru=allow_ru)
                if n:
                    parsed_nodes.append(n)
        for n in parsed_nodes:
            n["_tier"] = tier
            n["_srcName"] = name
            hint = n.get("remarkHint", "")
            if not MASS_HINT_RE.search(hint):
                rare_parsed.append(n)
            else:
                mass_parsed.append(n)
        if len(rare_parsed) >= cap:
            random.shuffle(rare_parsed)
            return name, rare_parsed[:cap]
        need = cap - len(rare_parsed)
        if len(mass_parsed) > need:
            mass_parsed = random.sample(mass_parsed, need)
        return name, rare_parsed + mass_parsed
    except Exception:
        return name, []


def build_unrestricted_queue(all_nodes: list) -> list:
    # Самообучающаяся очередь: Тир-1 + редкие страны + высокий реальный hit-rate источника!
    def _qkey(n):
        tier = n.get("_tier", 2)
        is_mass = 1 if MASS_HINT_RE.search(n.get("remarkHint", "")) else 0
        src_prio = get_source_priority(n.get("_srcName", ""))
        return (tier, is_mass, -src_prio, random.random() * 0.15)
    return sorted(all_nodes, key=_qkey)


def soft_reverify_saved_node(node):
    tcp_ok = (node.get("protocol") in ("hysteria2", "tuic"))
    for _ in ([] if tcp_ok else range(2)):
        try:
            t_tcp = time.monotonic()
            with socket.create_connection((node["host"], int(node["port"])), timeout=2.0):
                node["tcpPingMs"] = max(12, int((time.monotonic() - t_tcp) * 1000))
                tcp_ok = True
                break
        except OSError:
            time.sleep(0.2)
    if not tcp_ok:
        return False

    port = free_port()
    proc = None
    cfg_path = None
    sess = make_session()
    try:
        proc, cfg_path = _launch_node_core(node, port, use_fragment=False)
        if not proc:
            return False
        if not wait_port_open(port, proc, timeout=3.5):
            return False

        proxies = {"http": f"socks5h://127.0.0.1:{port}", "https": f"socks5h://127.0.0.1:{port}"}
        rtt_now = None
        for probe_url in (
            "https://www.gstatic.com/generate_204",
            "https://cp.cloudflare.com/generate_204",
            "https://connectivitycheck.gstatic.com/generate_204",
        ):
            try:
                t0 = time.monotonic()
                r1 = sess.get(probe_url, proxies=proxies, timeout=4.5, allow_redirects=False)
                rtt_try = int((time.monotonic() - t0) * 1000)
                if r1.status_code == 204 and len(r1.content) == 0 and rtt_try <= MAX_RTT_MS:
                    rtt_now = rtt_try
                    break
            except Exception:
                continue

        if rtt_now is None:
            return False

        dl_ok = False
        new_mbps = 0.0
        with DL_SEM:
            for item_url in SPEED_URLS:
                test_url, extra_hdrs = item_url if isinstance(item_url, tuple) else (item_url, None)
                try:
                    t_f = None
                    tb = 0
                    r_sp = sess.get(test_url, proxies=proxies, headers=extra_hdrs or {}, timeout=5.5, stream=True)
                    if r_sp.status_code in (200, 206):
                        for ch in r_sp.iter_content(chunk_size=32768):
                            if ch:
                                if t_f is None:
                                    t_f = time.monotonic()
                                tb += len(ch)
                            if tb >= 524288 or (t_f and (time.monotonic() - t_f) > 4.0):
                                break
                    r_sp.close()
                    if t_f and tb >= 131072:
                        new_mbps = round((tb * 8) / (max(0.05, time.monotonic() - t_f) * 1_000_000), 1)
                        dl_ok = True
                        break
                except Exception:
                    continue

        cc_rev = str(node.get("countryCode", "UN")).upper()
        max_rev_rtt = 1600 if cc_rev in MASS_COUNTRIES else 2100
        if rtt_now > max_rev_rtt:
            return False
        min_rev_mbps = 1.5 if cc_rev in MASS_COUNTRIES else 0.6
        if not dl_ok or new_mbps < min_rev_mbps:
            return False
        rev_up = 0.0
        up_p = b"0" * 131072
        with UP_SEM:
            for up_url in UPLOAD_URLS:
                try:
                    tu0 = time.monotonic()
                    r_up = sess.post(up_url, data=up_p, proxies=proxies, timeout=4.0)
                    if r_up.status_code in (200, 201, 204):
                        rev_up = round((len(up_p) * 8) / (max(0.04, time.monotonic() - tu0) * 1_000_000), 1)
                        break
                except Exception:
                    continue
        min_rev_up = 0.35 if cc_rev in MASS_COUNTRIES else 0.2
        if rev_up < min_rev_up:
            return False
        node["speedMbps"] = new_mbps
        node["uploadMbps"] = rev_up

        if node.get("geminiOk"):
            node["geminiOk"] = verify_gemini_real(sess, proxies, str(node.get("countryCode", "")))
        now_ts = int(time.time())
        node["rttMs"] = rtt_now
        node["okStreak"] = int(node.get("okStreak", 1) or 1) + 1
        node["failCount"] = 0
        node["lastOkAt"] = now_ts
        node["checkedAt"] = now_ts
        return True
    except Exception:
        return False
    finally:
        sess.close()
        if proc and proc.poll() is None:
            proc.terminate()
            try:
                proc.wait(timeout=1)
            except Exception:
                proc.kill()
        try:
            os.remove(cfg_path)
        except Exception:
            pass


def build_pools_and_sub(all_nodes: list):
    all_nodes.sort(key=lambda x: (-calc_node_score(x), -float(x.get("speedMbps", 0) or 0), int(x.get("rttMs", 9999) or 9999)))
    raw_pools = {}
    for n in all_nodes:
        cc = str(n.get("countryCode", "UN")).upper()
        if cc in ("RU", "BY", "UN"):
            continue
        raw_pools.setdefault(cc, []).append(n)

    pools = {}
    sub_lines = []
    country_order = sorted(raw_pools.keys())
    for cc in country_order:
        pools[cc] = raw_pools[cc][:NODES_PER_COUNTRY]

    all_selected = [n for arr in pools.values() for n in arr]

    def _pick_diverse(arr, limit=12):
        out, seen_pk = [], set()
        for item in arr:
            pk = _node_phys_key(item)
            if pk in seen_pk:
                continue
            seen_pk.add(pk)
            out.append(item)
            if len(out) >= limit:
                break
        return out

    turbo_cands = [
        n for n in all_selected
        if n.get("protocol") != "ss" and float(n.get("speedMbps", 0) or 0) >= 25.0
        and float(n.get("uploadMbps", 0) or 0) >= 2.5
        and int(n.get("rttMs", 9999)) <= 450
    ]
    if len(turbo_cands) < 6:
        turbo_cands = [
            n for n in all_selected
            if float(n.get("speedMbps", 0) or 0) >= 14.0 and int(n.get("rttMs", 9999)) <= 800
        ] or all_selected
    turbo_cands.sort(key=lambda x: (-float(x.get("speedMbps", 0) or 0), -float(x.get("uploadMbps", 0) or 0), int(x.get("rttMs", 9999))))
    turbo_nodes = _pick_diverse(turbo_cands, 12)

    gaming_cands = [
        n for n in all_selected
        if n.get("protocol") != "ss" and n.get("countryCode") in GAMING_COUNTRIES
        and float(n.get("speedMbps", 0) or 0) >= 8.0
        and float(n.get("uploadMbps", 0) or 0) >= 1.5
        and int(n.get("rttMs", 9999)) <= 220
    ] or [
        n for n in all_selected
        if n.get("countryCode") in GAMING_COUNTRIES and int(n.get("rttMs", 9999)) <= 450
    ]
    gaming_cands.sort(key=lambda x: (int(x.get("tcpPingMs") or x.get("rttMs", 9999)) + int(x.get("jitterMs") or 15), -float(x.get("speedMbps", 0) or 0)))
    gaming_nodes = _pick_diverse(gaming_cands, 12)

    yt_adfree = [n for n in all_selected if n.get("ytNoAdsOk")]
    yt_adfree.sort(key=lambda x: (-calc_node_score(x), -float(x.get("speedMbps", 0) or 0)))
    yt_nodes = _pick_diverse(yt_adfree, 12)

    gemini_cands = [n for n in all_selected if n.get("protocol") != "ss" and n.get("geminiOk")]
    gemini_cands.sort(key=lambda x: (-calc_node_score(x), -float(x.get("speedMbps", 0) or 0)))
    gemini_nodes = _pick_diverse(gemini_cands, 12)

    tasks = {"turbo": turbo_nodes, "gaming": gaming_nodes, "youtube_noads": yt_nodes, "ai_gemini": gemini_nodes}

    if all_selected:
        sub_lines.append(build_clean_uri(all_selected[0], f"⚡ Авто ({all_selected[0]['countryCode']} {all_selected[0]['speedMbps']}Mbps)"))
    if turbo_nodes:
        sub_lines.append(build_clean_uri(turbo_nodes[0], f"🚀 Турбо ({turbo_nodes[0]['countryCode']} {turbo_nodes[0]['speedMbps']}Mbps)"))
    if gaming_nodes:
        sub_lines.append(build_clean_uri(gaming_nodes[0], f"🎮 Гейминг ({gaming_nodes[0]['countryCode']} {gaming_nodes[0]['rttMs']}ms)"))
    if yt_nodes:
        sub_lines.append(build_clean_uri(yt_nodes[0], f"📺 YouTube Без Рекламы ({yt_nodes[0]['countryCode']})"))
    if gemini_nodes:
        sub_lines.append(build_clean_uri(gemini_nodes[0], f"🤖 Gemini / AI ({gemini_nodes[0]['countryCode']})"))
    for wn in WHITELIST_RU_POOL[:3]:
        sub_lines.append(build_clean_uri(wn, f"🛡 Белый список RU ({wn.get('cfg', {}).get('sni', 'sni')})"))

    for cc in country_order:
        for idx, best in enumerate(pools[cc], 1):
            label = f"{cc} #{idx} ({best['speedMbps']}Mbps, {best['rttMs']}ms) ⚡The LastVPN"
            sub_lines.append(build_clean_uri(best, label))

    RU_WL_SNI = (
        "vk.com", "yandex.", "ya.ru", "mail.ru", "sberbank.", "gosuslugi.ru",
        "ok.ru", "ozon.ru", "wb.ru", "wildberries.ru", "avito.ru", "dzen.ru",
        "rutube.ru", "tbank.ru", "tinkoff.ru", "rzd.ru", "mos.ru", "2gis.ru",
        "kinopoisk.ru", "max.ru", "mts.ru", "megafon.ru", "beeline.ru", "tele2.ru",
    )
    def _has_ru_sni(n):
        sni = str((n.get("cfg") or {}).get("sni") or "").lower()
        return any(k in sni for k in RU_WL_SNI)

    wl_sorted = sorted(
        WHITELIST_RU_POOL,
        key=lambda n: (
            0 if not n.get("isCascadeOnly") else 1,
            0 if (n.get("protocol") == "vless" and ((n.get("cfg") or {}).get("security") == "reality" or (n.get("cfg") or {}).get("type") == "xhttp")) else 1,
            0 if _has_ru_sni(n) else 1,
            0 if n.get("vkVerified") else 1,
            -float(n.get("speedMbps", 0) or 0),
            int(n.get("rttMs", 9999) or 9999),
        ),
    )
    total_selected = sum(len(v) for v in pools.values())
    payload = {
        "ts": int(time.time()),
        "totalLive": total_selected,
        "countries": pools,
        "whitelist": wl_sorted[:80],
        "tasks": tasks,
    }
    return payload, sub_lines, country_order


def sync_to_google_drive_folder(sub_lines: list, payload: dict):
    if not GDRIVE_DIR:
        return False
    try:
        os.makedirs(GDRIVE_DIR, exist_ok=True)
        gd_sub = os.path.join(GDRIVE_DIR, "ru_working_sub.txt")
        gd_json = os.path.join(GDRIVE_DIR, "verified_pools.json")
        with open(gd_sub + ".tmp", "w", encoding="utf-8") as f:
            f.write("\n".join(sub_lines) + "\n")
        os.replace(gd_sub + ".tmp", gd_sub)
        with open(gd_json + ".tmp", "w", encoding="utf-8") as f:
            json.dump(payload, f, ensure_ascii=False, indent=2)
        os.replace(gd_json + ".tmp", gd_json)
        return True
    except Exception:
        return False


def restore_from_backup_if_needed():
    if not os.path.exists(OUT_BACKUP):
        return None
    try:
        with open(OUT_BACKUP, "r", encoding="utf-8") as f:
            bak = json.load(f)
        if bak.get("totalLive", 0) > 0 and bak.get("countries"):
            nodes = [n for arr in bak["countries"].values() for n in arr]
            payload, sub_lines, _ = build_pools_and_sub(nodes)
            if payload["totalLive"] > 0:
                with open(OUT_SUB, "w", encoding="utf-8") as f:
                    f.write("\n".join(sub_lines) + "\n")
                with open(OUT_JSON, "w", encoding="utf-8") as f:
                    json.dump(payload, f, ensure_ascii=False)
                return payload
    except Exception:
        pass
    return None


def save_snapshot():
    with STATE_LOCK:
        all_nodes = [n for arr in LIVE_BY_COUNTRY.values() for n in arr]
    if not all_nodes:
        return restore_from_backup_if_needed(), []
    payload, sub_lines, country_order = build_pools_and_sub(all_nodes)
    if payload["totalLive"] <= 0:
        return restore_from_backup_if_needed(), []

    if os.path.exists(OUT_JSON):
        try:
            with open(OUT_JSON, "r", encoding="utf-8") as f:
                cur = json.load(f)
            cur_live = int(cur.get("totalLive", 0) or 0)
            bak_live, bak_ts = 0, 0
            if os.path.exists(OUT_BACKUP):
                with open(OUT_BACKUP, "r", encoding="utf-8") as bf:
                    bak_obj = json.load(bf) or {}
                    bak_live = int(bak_obj.get("totalLive", 0) or 0)
                    bak_ts = int(bak_obj.get("ts", 0) or 0)
            if cur_live > 0 and (cur_live >= int(bak_live * 0.85) or (int(time.time()) - bak_ts) > 172800):
                shutil.copy2(OUT_JSON, OUT_BACKUP)
        except Exception:
            pass

    tmp_sub = OUT_SUB + ".tmp"
    tmp_json = OUT_JSON + ".tmp"
    with open(tmp_sub, "w", encoding="utf-8") as f:
        f.write("\n".join(sub_lines) + "\n")
    os.replace(tmp_sub, OUT_SUB)
    with open(tmp_json, "w", encoding="utf-8") as f:
        json.dump(payload, f, ensure_ascii=False)
    os.replace(tmp_json, OUT_JSON)
    sync_to_google_drive_folder(sub_lines, payload)
    # Сохраняем золотой резерв (если в базе >= 100 серверов) на случай ночных/вечерних просадок
    if payload.get("totalLive", 0) >= 25:
        try:
            res_map = {}
            if os.path.exists(OUT_RESERVE):
                with open(OUT_RESERVE, "r", encoding="utf-8") as rf:
                    res_map = json.load(rf) or {}
            now_r = int(time.time())
            for n in all_nodes:
                dk = n.get("dedupKey")
                if dk:
                    res_map[dk] = n
            # Чистим старее 72 часов и ограничиваем 600 лучшими
            fresh_res = [v for v in res_map.values() if isinstance(v, dict) and (now_r - int(v.get("lastOkAt", v.get("checkedAt", 0)) or 0)) <= 259200]
            fresh_res.sort(key=lambda x: (-calc_node_score(x), -float(x.get("speedMbps", 0) or 0)))
            new_res_map = {x["dedupKey"]: x for x in fresh_res[:800] if x.get("dedupKey")}
            tmp_r = OUT_RESERVE + ".tmp"
            with open(tmp_r, "w", encoding="utf-8") as rf:
                json.dump(new_res_map, rf, ensure_ascii=False)
            os.replace(tmp_r, OUT_RESERVE)
        except Exception:
            pass
    return payload, country_order


def trigger_incremental_upload():
    def _bg():
        with UPLOAD_LOCK:
            payload, _ = save_snapshot()
            if not payload or not payload.get("totalLive"):
                return
            with STATE_LOCK:
                all_live = [n for arr in LIVE_BY_COUNTRY.values() for n in arr]
            all_live.sort(key=lambda x: (-calc_node_score(x), -float(x.get("speedMbps", 0) or 0), int(x.get("rttMs", 9999) or 9999)))
            upload_to_cloudflare_via_proxy(payload, all_live)
    threading.Thread(target=_bg, daemon=True).start()


OUT_PROBATION = os.path.join(DATA_DIR, "probation_nodes.json")


def load_probation_nodes():
    if not os.path.exists(OUT_PROBATION):
        return []
    try:
        with open(OUT_PROBATION, "r", encoding="utf-8") as f:
            arr = json.load(f)
        return arr if isinstance(arr, list) else []
    except Exception:
        return []


def save_probation_nodes(nodes: list):
    try:
        tmp = OUT_PROBATION + ".tmp"
        with open(tmp, "w", encoding="utf-8") as f:
            json.dump(nodes[:200], f, ensure_ascii=False)
        os.replace(tmp, OUT_PROBATION)
    except Exception:
        pass


def load_prev_nodes():
    if "--reset" in sys.argv:
        return []
    merged = {}
    for path_try in (OUT_JSON, OUT_BACKUP):
        if not os.path.exists(path_try):
            continue
        try:
            with open(path_try, "r", encoding="utf-8") as f:
                old = json.load(f)
            for arr in (old.get("countries") or {}).values():
                for n in arr:
                    dk = n and n.get("dedupKey")
                    if dk and dk not in merged:
                        merged[dk] = n
        except Exception:
            continue
    # Не подгружаем устаревший резерв OUT_RESERVE — только актуальные живые узлы из verified_pools.json
    return list(merged.values())


def compute_pool_signature(payload: dict) -> str:
    clean = {
        cc: [n.get("dedupKey") for n in arr]
        for cc, arr in sorted((payload.get("countries") or {}).items())
    }
    clean["_wl"] = [n.get("dedupKey") for n in (payload.get("whitelist") or [])]
    clean["_tasks"] = {k: [n.get("dedupKey") for n in v] for k, v in sorted((payload.get("tasks") or {}).items())}
    raw = json.dumps(clean, sort_keys=True, ensure_ascii=False).encode("utf-8")
    return hashlib.sha256(raw).hexdigest()


def report_to_admin_bot(text_html: str, new_msg: bool = False, sync: bool = False):
    def _send():
        payload = {"text": text_html, "newMsg": new_msg}
        hdrs = {"x-ru-secret": CF_SECRET, "Content-Type": "application/json"}
        try:
            s = make_session()
            r = s.post(CF_LOG_URL, headers=hdrs, json=payload, timeout=12)
            s.close()
            if r.ok:
                if sync:
                    print("[BOT REPORT OK] Отчёт доставлен в админ-бота.")
                return True
        except Exception:
            pass
        # Fallback через рабочий прокси, если workers.dev не отвечает напрямую
        with STATE_LOCK:
            cands = [n for arr in LIVE_BY_COUNTRY.values() for n in arr]
        cands.sort(key=lambda x: -float(x.get("speedMbps", 0) or 0))
        for node in cands[:8]:
            port = free_port()
            cfg = build_temp_xray_config(port, build_xray_outbound(node))
            fd, cfg_path = tempfile.mkstemp(suffix=".json")
            proc = None
            sess = make_session()
            try:
                with os.fdopen(fd, "w", encoding="utf-8") as f:
                    json.dump(cfg, f)
                cflags = (0x00004000 | 0x08000000) if IS_WIN else 0
                proc = subprocess.Popen([XRAY_BIN, "run", "-c", cfg_path], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, creationflags=cflags)
                if not wait_port_open(port, proc, timeout=2.5):
                    continue
                proxies = {"http": f"socks5h://127.0.0.1:{port}", "https": f"socks5h://127.0.0.1:{port}"}
                r2 = sess.post(CF_LOG_URL, headers=hdrs, json=payload, proxies=proxies, timeout=12)
                if r2.ok:
                    if sync:
                        print("[BOT REPORT OK] Отчёт доставлен в админ-бота через прокси.")
                    return True
            except Exception:
                pass
            finally:
                sess.close()
                if proc and proc.poll() is None:
                    proc.terminate()
                    try:
                        proc.wait(timeout=1)
                    except Exception:
                        proc.kill()
                try:
                    os.remove(cfg_path)
                except Exception:
                    pass
        if sync:
            print("[BOT REPORT ERR] Не удалось отправить отчёт в админ-бота.")
        return False

    if sync:
        _send()
    else:
        threading.Thread(target=_send, daemon=True).start()


def upload_to_cloudflare_via_proxy(payload: dict, candidate_nodes: list, force: bool = False):
    global LAST_UPLOADED_HASH, _LAST_HEALTHY_LIVE_COUNT
    if not payload or not payload.get("totalLive"):
        return False
    cur_live = int(payload.get("totalLive", 0) or 0)
    if _LAST_HEALTHY_LIVE_COUNT >= 80 and cur_live < int(_LAST_HEALTHY_LIVE_COUNT * 0.30) and "--force-upload" not in sys.argv:
        print(f"[ЗАЩИТА CLOUDFLARE] Пропускаю заливку ({cur_live} < 30% от {_LAST_HEALTHY_LIVE_COUNT}), чтобы не затереть живую базу при сбое интернета!")
        return False
    if cur_live > _LAST_HEALTHY_LIVE_COUNT:
        _LAST_HEALTHY_LIVE_COUNT = cur_live
    if force:
        with UPLOAD_LOCK:
            return _upload_to_cloudflare_locked(payload, candidate_nodes, force=True)
    if not UPLOAD_LOCK.acquire(blocking=False):
        return False
    try:
        return _upload_to_cloudflare_locked(payload, candidate_nodes, force=False)
    finally:
        UPLOAD_LOCK.release()


def _upload_to_cloudflare_locked(payload: dict, candidate_nodes: list, force: bool = False):
    global LAST_UPLOADED_HASH

    sig = compute_pool_signature(payload)
    if not force and sig == LAST_UPLOADED_HASH and "--force-upload" not in sys.argv:
        return True

    up_hdrs = {"x-ru-secret": CF_SECRET}
    print(f"\nЗагружаю в Cloudflare ({payload['totalLive']} серверов, {len(payload['countries'])} стран, {len(payload.get('whitelist', []))} RU-белых)...")
    try:
        s_dir = make_session()
        up = s_dir.post(CF_UPLOAD_URL, headers=up_hdrs, json=payload, timeout=25)
        s_dir.close()
        if up.ok:
            LAST_UPLOADED_HASH = sig
            print(f"[CLOUDFLARE OK] Загружено напрямую! Ответ: {up.text}")
            return True
        else:
            print(f"[CLOUDFLARE ОШИБКА] Прямой запрос: HTTP {up.status_code} {up.text[:180]}")
    except Exception as e:
        print(f"[CLOUDFLARE ОШИБКА] Прямой запрос не прошёл: {type(e).__name__}: {e} — пробую через прокси...")

    fast_proxies = sorted([n for n in candidate_nodes if n], key=lambda x: -float(x.get('speedMbps', 0) or 0))
    for idx, node in enumerate(fast_proxies[:10], 1):
        port = free_port()
        cfg = build_temp_xray_config(port, build_xray_outbound(node))
        fd, cfg_path = tempfile.mkstemp(suffix=".json")
        proc = None
        sess = make_session()
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as f:
                json.dump(cfg, f)
            cflags = (0x00004000 | 0x08000000) if IS_WIN else 0
            proc = subprocess.Popen([XRAY_BIN, "run", "-c", cfg_path], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, creationflags=cflags)
            if not wait_port_open(port, proc, timeout=2.5):
                continue
            proxies = {"http": f"socks5h://127.0.0.1:{port}", "https": f"socks5h://127.0.0.1:{port}"}
            up = sess.post(CF_UPLOAD_URL, headers=up_hdrs, json=payload, proxies=proxies, timeout=25)
            if up.ok:
                LAST_UPLOADED_HASH = sig
                print(f"[CLOUDFLARE OK] База обновлена через прокси! Ответ: {up.text}")
                return True
        except Exception:
            pass
        finally:
            sess.close()
            if proc and proc.poll() is None:
                proc.terminate()
                try:
                    proc.wait(timeout=1)
                except Exception:
                    proc.kill()
            try:
                os.remove(cfg_path)
            except Exception:
                pass
    return False



# ====================================================================================
# СЛОЙ 1: АВТОМАТИЧЕСКИЙ ДВУХУРОВНЕВЫЙ ПАРСЕР TELEGRAM-КАНАЛОВ (t.me/s/...) — 0 ₽, БЕЗ API!
# Забирает свежие VLESS Reality / RU-обходы БС + вложенные ссылки на подписки/Gist/Rentry/GitLab!
# ====================================================================================
TELEGRAM_PUBLIC_CHANNELS = [
    "tgproxypink",
    "free_outline_keys",
    # Проверенные живые публичные каналы с VLESS Reality / RU-обходами / ключами
    "PrivateVPNs", "DirectVPN", "Outline_Vpn", "VlessConfig", "V2rayNGn",
    "ConfigsHUB", "ShadowProxy66", "V2rayCollectorDonate", "FreakConfig", "V2RayTz",
    "V2ray_Alpha", "v2ray_outlineir", "v2rayngvpn", "v2line", "v2rayng_org",
    "free4allVPN", "ProxyForOpeta", "ProxyDaemi", "v2rayNG_Matsuri", "v2ray_configs_pool",
    "v2ray_free_conf", "freev2raym", "v2rayng_fa2", "vless_ru", "vpn_configs_for_russia",
    "reality_configs", "v2ray_sub_free", "v2ray_collector", "xray_configs", "free_vless_configs",
    "vless_reality_free", "white_list_vpn", "bypass_rkn_vpn", "meli_proxyy", "proxy_kafee",
    "proxy_mtm", "v2rayng_fast", "v2rayng_vpnn", "v2rayng_v2", "v2ray_best_free",
    "v2ray_daily", "v2ray_share", "v2ray_nodes", "v2ray_speed", "v2ray_turbo",
    "xray_vless", "clean_vless", "fast_vless_nodes", "top_vless_free", "vpn_sub_daily",
    "v2rayng_config_amin", "v2ray_saz", "v2rayng_v", "v2ray_alpha", "v2ray_cartel",
    "v2ray_n_free", "free_v2ray_configs", "v2ray_reality_sub", "vless_config_free",
    "v2rayng_fars", "v2rayng_serverr", "v2rayng_outline", "v2rayng_free", "v2rayng_ir",
    "v2rayng_pro", "v2rayng_vip", "v2rayng_club", "v2rayng_channel", "v2ray_configs_free",
    "v2ray_ng_free", "v2ray_proxy_free", "v2ray_fast_free", "v2ray_unlimited", "v2ray_sub",
    "v2ray_link", "v2ray_configs_daily", "v2rayNG_VPN", "V2rayNG_Fast", "v2ray_hub",
    "v2ray_world", "v2ray_global", "xray_sub", "xray_free", "reality_vless_sub",
]

# Тихие площадки + Китайские / Азиатские / Иранские свежие источники (разгруженные в российский вечер!)
ASIAN_AND_QUIET_FEEDS = [
    ("cn_v2rayfree_sub", "https://cdn.jsdelivr.net/gh/free-nodes/v2rayfree@main/sub", 450),
    ("cn_crashgfw_sub", "https://cdn.jsdelivr.net/gh/crashgfw/free-airport-nodes@main/README.md", 400),
    ("cn_peasoft_raw", "https://cdn.jsdelivr.net/gh/peasoft/NoMoreWalls@master/list_raw.txt", 450),
    ("cn_pawdroid_sub", "https://cdn.jsdelivr.net/gh/Pawdroid/Free-servers@main/sub", 400),
    ("cn_aiboboxx_v2", "https://cdn.jsdelivr.net/gh/aiboboxx/v2rayfree@main/v2", 400),
    ("cn_mfuu_v2", "https://cdn.jsdelivr.net/gh/mfuu/v2ray@master/v2ray", 400),
    ("cn_lalatina", "https://cdn.jsdelivr.net/gh/LalatinaHub/Mineral@master/result/nodes", 450),
    ("cn_rooster", "https://cdn.jsdelivr.net/gh/roosterkid/openproxylist@main/V2RAY_RAW.txt", 400),
    ("cn_au1rxx_all", "https://cdn.jsdelivr.net/gh/Au1rxx/free-vpn-subscriptions@main/output/v2ray-base64.txt", 500),
    ("ir_yebekhe_mix", "https://cdn.jsdelivr.net/gh/yebekhe/TVC@main/subscriptions/xray/normal/mix", 450),
    ("ir_yebekhe_real", "https://cdn.jsdelivr.net/gh/yebekhe/TVC@main/subscriptions/xray/normal/reality", 450),
    ("ir_nirevil", "https://cdn.jsdelivr.net/gh/NiREvil/vless@main/sub/SSTime", 400),
    ("ir_mrmohebi", "https://cdn.jsdelivr.net/gh/MrMohebi/xray-proxy-grabber-telegram@master/collected-proxies/row-url/actives.txt", 450),
    ("ir_surfboard_vl", "https://cdn.jsdelivr.net/gh/Surfboardv2ray/TGParse@main/splitted/vless", 400),
    ("ir_ebrasha_all", "https://cdn.jsdelivr.net/gh/ebrasha/free-v2ray-public-list@main/all_extracted_configs.txt", 450),
    ("gitlab_avencores", "https://gitlab.com/avencores/goida-vpn-configs/-/raw/main/githubmirror/26.txt", 400),
    ("gitlab_avencores2", "https://gitlab.com/avencores/goida-vpn-configs/-/raw/main/githubmirror/25.txt", 400),
    ("gitlab_avencores3", "https://gitlab.com/avencores/goida-vpn-configs/-/raw/main/githubmirror/24.txt", 400),
    ("gitlab_avencores4", "https://gitlab.com/avencores/goida-vpn-configs/-/raw/main/githubmirror/23.txt", 400),
    ("gitlab_avencores5", "https://gitlab.com/avencores/goida-vpn-configs/-/raw/main/githubmirror/22.txt", 400),
    ("gitlab_avencores6", "https://gitlab.com/avencores/goida-vpn-configs/-/raw/main/githubmirror/1.txt", 350),
    ("gitlab_avencores7", "https://gitlab.com/avencores/goida-vpn-configs/-/raw/main/githubmirror/2.txt", 350),
    ("gitlab_avencores8", "https://gitlab.com/avencores/goida-vpn-configs/-/raw/main/githubmirror/3.txt", 350),
    ("cn_ermaozi", "https://cdn.jsdelivr.net/gh/ermaozi/get_subscribe@main/subscribe/v2ray.txt", 400),
    ("cn_f0rc3run_best", "https://cdn.jsdelivr.net/gh/F0rc3Run/F0rc3Run@main/Best-Results/proxies.txt", 450),
    ("cn_f0rc3run_vl", "https://cdn.jsdelivr.net/gh/F0rc3Run/F0rc3Run@main/splitted-by-protocol/vless.txt", 450),
    ("cn_f0rc3run_tr", "https://cdn.jsdelivr.net/gh/F0rc3Run/F0rc3Run@main/splitted-by-protocol/trojan.txt", 350),
    ("ir_yebekhe_vl", "https://cdn.jsdelivr.net/gh/yebekhe/TVC@main/subscriptions/xray/normal/vless", 450),
    ("ir_yebekhe_tr", "https://cdn.jsdelivr.net/gh/yebekhe/TVC@main/subscriptions/xray/normal/trojan", 350),
    ("ir_surfboard_tr", "https://cdn.jsdelivr.net/gh/Surfboardv2ray/TGParse@main/splitted/trojan", 350),
    ("ir_danial_vl", "https://cdn.jsdelivr.net/gh/danialsamadi/v2go@main/Splitted-By-Protocol/vless.txt", 400),
    ("ir_hamed_vl", "https://cdn.jsdelivr.net/gh/hamedcode/port-based-v2ray-configs@main/sub/vless.txt", 400),
    ("ir_matin_vl", "https://cdn.jsdelivr.net/gh/MatinGhanbari/v2ray-configs@main/subscriptions/filtered/subs/vless.txt", 450),
    ("ir_soli_vl", "https://cdn.jsdelivr.net/gh/SoliSpirit/v2ray-configs@main/Protocols/vless.txt", 450),
    ("ir_v2root_vl", "https://cdn.jsdelivr.net/gh/V2RayRoot/V2RayConfig@main/Config/vless.txt", 450),
    ("ir_firmfox_vl", "https://cdn.jsdelivr.net/gh/Firmfox/Proxify@main/v2ray_configs/seperated_by_protocol/vless.txt", 450),
    ("ir_mahdi_vl", "https://cdn.jsdelivr.net/gh/mahdibland/V2RayAggregator@master/sub/splitted/vless.txt", 450),
    ("ir_epod_vl", "https://cdn.jsdelivr.net/gh/Epodonios/v2ray-configs@main/Splitted-By-Protocol/vless.txt", 450),
    ("ir_barry_vl", "https://cdn.jsdelivr.net/gh/barry-far/V2ray-Config@main/Splitted-By-Protocol/vless.txt", 450),
    ("ru_zieng_vl", "https://cdn.jsdelivr.net/gh/zieng2/wl@main/vless.txt", 450),
    ("ru_zieng_lite", "https://cdn.jsdelivr.net/gh/zieng2/wl@main/vless_lite.txt", 450),
    ("ru_10dream_real", "https://cdn.jsdelivr.net/gh/10Dream/sub-mod@main/sub/split/reality.txt", 450),
    # --- Свежие декабрьские 2026 топ-скоростные и 15-минутные источники (из поиска) ---
    ("hamed_top100", "https://cdn.jsdelivr.net/gh/hamedcode/port-based-v2ray-configs@main/sub/top100.txt", 250),
    ("milad_15m", "https://cdn.jsdelivr.net/gh/miladtahanian/V2RayCFGDumper@main/config.txt", 450),
    ("milad_15m_sub", "https://cdn.jsdelivr.net/gh/miladtahanian/V2RayCFGDumper@main/sub.txt", 450),
    ("toshare5_fast", "https://cdn.jsdelivr.net/gh/toshare5/toshare5.github.io@main/sub/vless.txt", 400),
    ("ninjastrikers_all", "https://cdn.jsdelivr.net/gh/ninjastrikers/nexus-nodes@main/sub/vless.txt", 400),
    ("rom5n_wl", "https://cdn.jsdelivr.net/gh/rom5n/whitelist-download@main/whitelist.txt", 400),
    ("solovyov_wl", "https://cdn.jsdelivr.net/gh/solovyov-jenya2004/all_subs@main/sub.txt", 450),
    ("au1rxx_stable_all", "https://cdn.jsdelivr.net/gh/Au1rxx/free-vpn-subscriptions@main/output/v2ray-base64.txt", 500),
    ("whoahaow_ru", "https://cdn.jsdelivr.net/gh/whoahaow/rjsxrd@main/githubmirror/bypass/bypass-all.txt", 450),
    ("myappvpn_3h", "https://cdn.jsdelivr.net/gh/indelingDanil/MyAppVPN-subs@output/reality.txt", 500),
    ("myappvpn_vless", "https://cdn.jsdelivr.net/gh/indelingDanil/MyAppVPN-subs@output/vless.txt", 500),
    ("alirewa_15m_all", "https://cdn.jsdelivr.net/gh/Alirewa/V2ray-Configs@main/config.txt", 550),
    ("alirewa_15m_s1", "https://cdn.jsdelivr.net/gh/Alirewa/V2ray-Configs@main/sub1.txt", 250),
    ("alirewa_15m_s2", "https://cdn.jsdelivr.net/gh/Alirewa/V2ray-Configs@main/sub2.txt", 250),
    ("alirewa_15m_s3", "https://cdn.jsdelivr.net/gh/Alirewa/V2ray-Configs@main/sub3.txt", 250),
    ("morpheus_best", "https://cdn.jsdelivr.net/gh/morpheusadam/v2ray-config@main/subs/bundles/best.txt", 350),
    ("morpheus_vless", "https://cdn.jsdelivr.net/gh/morpheusadam/v2ray-config@main/subs/bundles/vless.txt", 450),
    ("morpheus_real", "https://cdn.jsdelivr.net/gh/morpheusadam/v2ray-config@main/subs/bundles/reality.txt", 450),
    ("firefoxmmx2_cn", "https://cdn.jsdelivr.net/gh/firefoxmmx2/v2rayshare_subcription@main/subscription/vray_sub.txt", 400),
    ("xiaoji235_cn", "https://cdn.jsdelivr.net/gh/xiaoji235/airport-free@main/v2ray.txt", 400),
    ("farid_ir", "https://cdn.jsdelivr.net/gh/Farid-Karimi/Config-Collector@main/trojan_iran.txt", 350),
    ("teknovpn_sub", "https://cdn.jsdelivr.net/gh/teknovpnhub/v2ray-subscription@main/servers.txt", 400),
    ("peweza_pub", "https://cdn.jsdelivr.net/gh/peweza/PUBLICSUB@main/PewezaVPNPubSUB", 400),
    ("azadnet_sub", "https://cdn.jsdelivr.net/gh/AzadNetCH/Clash@main/AzadNet.txt", 400),
    ("hotdrify_ru", "https://cdn.jsdelivr.net/gh/HotDrify/drifyconfigs@main/configs.txt", 400),
    ("tolink_cn", "https://cdn.jsdelivr.net/gh/tolinkshare2/tolinkshare2.github.io@main/sub.txt", 400),
    ("freevpn2026_cn", "https://cdn.jsdelivr.net/gh/freevpn2026/free-sub@main/sub.txt", 400),
    ("hy2_0xradikal", "https://cdn.jsdelivr.net/gh/0xRadikal/Free-v2ray-Configs@main/protocols/hysteria2.txt", 350),
    ("hy2_solispirit", "https://cdn.jsdelivr.net/gh/SoliSpirit/v2ray-configs@main/Protocols/hysteria2.txt", 350),
    ("hy2_f0rc3run", "https://cdn.jsdelivr.net/gh/F0rc3Run/F0rc3Run@main/splitted-by-protocol/hysteria2.txt", 350),
    ("hy2_epodonios", "https://cdn.jsdelivr.net/gh/Epodonios/v2ray-configs@main/Splitted-By-Protocol/hysteria2.txt", 350),
    ("hy2_barryfar", "https://cdn.jsdelivr.net/gh/barry-far/V2ray-Config@main/Splitted-By-Protocol/hysteria2.txt", 350),
    ("hy2_v2root", "https://cdn.jsdelivr.net/gh/V2RayRoot/V2RayConfig@main/Config/hysteria2.txt", 350),
    ("tuic_solispirit", "https://cdn.jsdelivr.net/gh/SoliSpirit/v2ray-configs@main/Protocols/tuic.txt", 300),
    ("tuic_epodonios", "https://cdn.jsdelivr.net/gh/Epodonios/v2ray-configs@main/Splitted-By-Protocol/tuic.txt", 300),
    ("tuic_barryfar", "https://cdn.jsdelivr.net/gh/barry-far/V2ray-Config@main/Splitted-By-Protocol/tuic.txt", 300),
    ("tuic_f0rc3run", "https://cdn.jsdelivr.net/gh/F0rc3Run/F0rc3Run@main/splitted-by-protocol/tuic.txt", 300),
    ("tuic_v2root", "https://cdn.jsdelivr.net/gh/V2RayRoot/V2RayConfig@main/Config/tuic.txt", 300),
    # --- НЕТРОНУТЫЕ ИСТОЧНИКИ: Clash/Mihomo YAML аэропорты + sing-box JSON + 15-мин свежаки ---
    ("ermao_clash", "https://www.ermao.net/sub/clash/ermao.net", 350),
    ("ermao_v2ray", "https://www.ermao.net/sub/v2ray/ermao.net", 350),
    ("barabama_nodefree", "https://cdn.jsdelivr.net/gh/Barabama/FreeNodes@main/nodes/nodefree.yaml", 350),
    ("barabama_v2rayshare", "https://cdn.jsdelivr.net/gh/Barabama/FreeNodes@main/nodes/v2rayshare.yaml", 350),
    ("barabama_clashmeta", "https://cdn.jsdelivr.net/gh/Barabama/FreeNodes@main/nodes/clashmeta.yaml", 350),
    ("barabama_nodev2ray", "https://cdn.jsdelivr.net/gh/Barabama/FreeNodes@main/nodes/nodev2ray.yaml", 350),
    ("v2rayshare_mihomo", "https://cdn.jsdelivr.net/gh/firefoxmmx2/v2rayshare_subcription@main/subscription/mihomo_sub.yaml", 350),
    ("au1rxx_singbox", "https://cdn.jsdelivr.net/gh/Au1rxx/free-vpn-subscriptions@main/output/singbox.json", 400),
    ("au1rxx_clash", "https://cdn.jsdelivr.net/gh/Au1rxx/free-vpn-subscriptions@main/output/clash.yaml", 400),
    ("matin_hy2", "https://cdn.jsdelivr.net/gh/MatinGhanbari/v2ray-configs@main/subscriptions/filtered/subs/hysteria2.txt", 350),
    ("matin_tuic", "https://cdn.jsdelivr.net/gh/MatinGhanbari/v2ray-configs@main/subscriptions/filtered/subs/tuic.txt", 350),
    ("matin_vless", "https://cdn.jsdelivr.net/gh/MatinGhanbari/v2ray-configs@main/subscriptions/filtered/subs/vless.txt", 400),
    ("st0rer_gist_clash", "https://gist.githubusercontent.com/st0rer/52759ee3f68c3d4b2f2d53c307867471/raw/clash.yaml", 300),
]

SHOWCASE_35_CC = {
    "AT", "AL", "AR", "AM", "GB", "VN", "DE", "HK", "EG", "IL", "IN", "ES",
    "IT", "KZ", "CA", "CY", "LV", "MD", "NG", "NL", "AE", "PL", "RO", "RS",
    "SG", "SI", "US", "TR", "FI", "FR", "CZ", "CH", "SE", "EE", "JP",
}

_TG_SUB_URL_RE = re.compile(
    r'https?://(?:gist\.githubusercontent\.com|rentry\.co|pastebin\.com/raw|gitlab\.com/[^\s"<>]+/-/raw|telegra\.ph|raw\.githubusercontent\.com|cdn\.jsdelivr\.net/gh|[^\s"<>]+/(?:sub|nodes)/)[A-Za-z0-9_./:?=&%+~-]{6,220}',
    re.I,
)
_TG_PROXY_URI_RE = re.compile(r"(?:vless|trojan|vmess|ss|hy2|hysteria2|tuic)://[A-Za-z0-9_./:?=&%+~#@!-]{16,1500}")


def fetch_asian_web_nodes(allow_ru: bool = False):
    """Парсит китайские/азиатские сайты бесплатных подписок (v2raya.net, free-nodes, crashgfw, GitLab)."""
    nodes_out = []
    seen_dk = set()
    dyn_sub_urls = []
    s = make_session()
    for page_url in (
        "https://cdn.jsdelivr.net/gh/morpheusadam/v2ray-config@main/subs/all.txt",
        "https://cdn.jsdelivr.net/gh/mehdirzfx/v2ray-sub@main/README.md",
        "https://v2raya.net/categories/free-nodes/",
        "https://cdn.jsdelivr.net/gh/crashgfw/free-airport-nodes@main/README.md",
        "https://cdn.jsdelivr.net/gh/free-nodes/v2rayfree@main/README.md",
    ):
        try:
            r = s.get(page_url, headers={"User-Agent": BROWSER_UA}, timeout=4.5)
            if r.ok and len(r.text) > 300:
                for m in _TG_SUB_URL_RE.finditer(r.text):
                    u = m.group(0).strip().rstrip(".,;)>\"'")
                    if any(b in u.lower() for b in (".png", ".jpg", ".svg", "t.me/", "github.com/crashgfw")):
                        continue
                    dyn_sub_urls.append(("cn_dyn", u, 250))
        except Exception:
            continue
    s.close()

    random.shuffle(dyn_sub_urls)
    all_feeds = list(ASIAN_AND_QUIET_FEEDS) + dyn_sub_urls[:40]
    with concurrent.futures.ThreadPoolExecutor(max_workers=20) as ex:
        for _, arr in ex.map(lambda it: fetch_source(it, allow_ru=allow_ru), all_feeds):
            for n in arr:
                if n["dedupKey"] not in seen_dk:
                    seen_dk.add(n["dedupKey"])
                    n["_tier"] = 2
                    nodes_out.append(n)
    return nodes_out, len(all_feeds)


def fetch_telegram_channels_2level(allow_ru: bool = False, max_sub_fetches: int = 70, proxy_pool: list = None):
    """Парсит t.me/s/<channel> в 2 уровня; если t.me заблокирован напрямую — автоматически поднимает Xray-прокси!"""
    found_nodes = []
    embedded_subs = []
    seen_dk = set()
    seen_subs = set()

    use_proxy = False
    proxy_proc = None
    proxy_cfg_path = None
    proxy_port = None

    # 1. Быстрая проверка доступности t.me напрямую
    s_chk = make_session()
    direct_ok = False
    try:
        rt = s_chk.get("https://t.me/s/telegram", headers={"User-Agent": BROWSER_UA}, timeout=4.5)
        direct_ok = bool(rt.ok and "tgme_widget_message" in rt.text)
    except Exception:
        direct_ok = False
    s_chk.close()

    proxies_dict = None
    if not direct_ok and proxy_pool:
        for cand in proxy_pool[:5]:
            try:
                p_try = free_port()
                cfg_try = build_temp_xray_config(p_try, build_xray_outbound(cand))
                fd, cpath = tempfile.mkstemp(suffix=".json")
                with os.fdopen(fd, "w", encoding="utf-8") as f:
                    json.dump(cfg_try, f)
                cflags = (0x00004000 | 0x08000000) if IS_WIN else 0
                proc_try = subprocess.Popen([XRAY_BIN, "run", "-c", cpath], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, creationflags=cflags)
                if wait_port_open(p_try, proc_try, timeout=2.5):
                    st = make_session()
                    prx = {"http": f"socks5h://127.0.0.1:{p_try}", "https": f"socks5h://127.0.0.1:{p_try}"}
                    rt2 = st.get("https://t.me/s/telegram", proxies=prx, headers={"User-Agent": BROWSER_UA}, timeout=5.5)
                    st.close()
                    if rt2.ok and "tgme_widget_message" in rt2.text:
                        use_proxy = True
                        proxy_proc = proc_try
                        proxy_cfg_path = cpath
                        proxy_port = p_try
                        proxies_dict = prx
                        break
                if proc_try and proc_try.poll() is None:
                    proc_try.terminate()
                    try:
                        proc_try.wait(timeout=1.0)
                    except Exception:
                        proc_try.kill()
                try:
                    os.remove(cpath)
                except Exception:
                    pass
            except Exception:
                continue

    ok_channels = 0
    ok_lock = threading.Lock()

    def _scrape_one_channel(ch_name: str):
        nonlocal ok_channels
        ch_nodes = []
        ch_subs = []
        s = make_session()
        try:
            r = s.get(
                f"https://t.me/s/{ch_name}",
                proxies=proxies_dict,
                headers={"User-Agent": BROWSER_UA, "Accept-Language": "ru-RU,ru;q=0.9,en;q=0.8"},
                timeout=7.0,
            )
            if not r.ok or "tgme_widget_message" not in r.text:
                return ch_nodes, ch_subs
            with ok_lock:
                ok_channels += 1
            clean_txt = html.unescape(r.text)
            clean_txt = re.sub(r"<br\s*/?>", "\n", clean_txt, flags=re.I)
            clean_txt = re.sub(r"<[^>]+>", " ", clean_txt)
            for m in _TG_PROXY_URI_RE.finditer(clean_txt):
                raw_uri = m.group(0).strip().rstrip(".,;)>\"'")
                n = parse_node(raw_uri, allow_ru=allow_ru)
                if n:
                    n["_tier"] = 1
                    n["_srcName"] = f"tg_{ch_name}"
                    ch_nodes.append(n)
            for sm in _TG_SUB_URL_RE.finditer(clean_txt):
                u = sm.group(0).strip().rstrip(".,;)>\"'")
                low_u = u.lower()
                if any(bad in low_u for bad in (".png", ".jpg", ".mp4", ".apk", ".exe", "t.me/", "telegram.org")):
                    continue
                if "rentry.co/" in low_u and not low_u.endswith("/raw"):
                    u = u.rstrip("/") + "/raw"
                ch_subs.append((f"tgsub_{ch_name}", u, 160))
        except Exception:
            pass
        finally:
            s.close()
        return ch_nodes, ch_subs

    try:
        with concurrent.futures.ThreadPoolExecutor(max_workers=24) as ex:
            for c_nodes, c_subs in ex.map(_scrape_one_channel, TELEGRAM_PUBLIC_CHANNELS):
                for n in c_nodes:
                    if n["dedupKey"] not in seen_dk:
                        seen_dk.add(n["dedupKey"])
                        found_nodes.append(n)
                for item in c_subs:
                    if item[1] not in seen_subs and len(embedded_subs) < max_sub_fetches:
                        seen_subs.add(item[1])
                        embedded_subs.append(item)
    finally:
        if proxy_proc and proxy_proc.poll() is None:
            proxy_proc.terminate()
            try:
                proxy_proc.wait(timeout=1.0)
            except Exception:
                proxy_proc.kill()
        if proxy_cfg_path:
            try:
                os.remove(proxy_cfg_path)
            except Exception:
                pass

    if embedded_subs:
        with concurrent.futures.ThreadPoolExecutor(max_workers=16) as ex:
            for _, sub_nodes in ex.map(lambda it: fetch_source(it, allow_ru=allow_ru), embedded_subs):
                for n in sub_nodes:
                    if n["dedupKey"] not in seen_dk:
                        seen_dk.add(n["dedupKey"])
                        n["_tier"] = 1
                        found_nodes.append(n)

    mode_str = f"через прокси :{proxy_port}" if use_proxy else ("напрямую" if direct_ok else "блок провайдера")
    return found_nodes, len(embedded_subs), ok_channels, mode_str


# ====================================================================================
# СЛОЙ 2: ФОНОВЫЙ «СТОРОЖ» (WATCHDOG) — ПРОВЕРЯЕТ ТОП-СЕРВЕРЫ И ОБХОДЫ КАЖДЫЕ 3 МИНУТЫ!
# Мгновенно выкидывает упавшие узлы из Cloudflare, не дожидаясь конца большого раунда.
# ====================================================================================
_WATCHDOG_STARTED = False
_WATCHDOG_STOP = threading.Event()
_ROUND_REVERIFYING = threading.Event()
_LAST_HEALTHY_LIVE_COUNT = 0


def _quick_liveness_check(node) -> bool:
    """Быстрая проверка (TCP + Xray 204): выкидывает реально мёртвые узлы за ~2-3 сек."""
    try:
        with socket.create_connection((node["host"], int(node["port"])), timeout=2.2):
            pass
    except OSError:
        return False
    port = free_port()
    cfg = build_temp_xray_config(port, build_xray_outbound(node))
    fd, cfg_path = tempfile.mkstemp(suffix=".json")
    proc = None
    sess = make_session()
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            json.dump(cfg, f)
        cflags = (0x00004000 | 0x08000000) if IS_WIN else 0
        proc = subprocess.Popen([XRAY_BIN, "run", "-c", cfg_path], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, creationflags=cflags)
        if not wait_port_open(port, proc, timeout=3.0):
            return False
        proxies = {"http": f"socks5h://127.0.0.1:{port}", "https": f"socks5h://127.0.0.1:{port}"}
        for pu in ("https://www.gstatic.com/generate_204", "https://cp.cloudflare.com/generate_204"):
            try:
                r = sess.get(pu, proxies=proxies, timeout=4.0, allow_redirects=False)
                if r.status_code == 204 and len(r.content) == 0:
                    return True
            except Exception:
                continue
        return False
    except Exception:
        return False
    finally:
        sess.close()
        if proc and proc.poll() is None:
            proc.terminate()
            try:
                proc.wait(timeout=1.0)
            except Exception:
                proc.kill()
        try:
            os.remove(cfg_path)
        except Exception:
            pass


def _watchdog_loop():
    """Каждые 180 сек проверяет топ-3 узла активных стран + топ-8 RU-мостов БС и обновляет Cloudflare при падении."""
    while not _WATCHDOG_STOP.wait(90):
        if _ROUND_REVERIFYING.is_set():
            continue
        try:
            with STATE_LOCK:
                top_watch = []
                for cc, arr in LIVE_BY_COUNTRY.items():
                    for nd in arr[:3]:
                        top_watch.append((cc, nd))
                wl_watch = list(WHITELIST_RU_POOL[:8])
            if not top_watch and not wl_watch:
                continue

            dead_keys = set()
            with concurrent.futures.ThreadPoolExecutor(max_workers=8) as ex:
                futs = {ex.submit(_quick_liveness_check, nd): (cc, nd) for cc, nd in top_watch}
                for fut in concurrent.futures.as_completed(futs):
                    cc, nd = futs[fut]
                    ok = False
                    try:
                        ok = fut.result()
                    except Exception:
                        ok = False
                    if not ok:
                        # 2-й контрольный выстрел, чтобы не выкинуть живой сервер из-за лага
                        if not _quick_liveness_check(nd):
                            dead_keys.add(nd.get("dedupKey"))

            dead_wl = set()
            with concurrent.futures.ThreadPoolExecutor(max_workers=6) as ex:
                wfuts = {ex.submit(_quick_liveness_check, wn): wn for wn in wl_watch}
                for fut in concurrent.futures.as_completed(wfuts):
                    wn = wfuts[fut]
                    try:
                        if not fut.result() and not _quick_liveness_check(wn):
                            dead_wl.add(wn.get("dedupKey"))
                    except Exception:
                        pass

            if dead_keys or dead_wl:
                with STATE_LOCK:
                    for cc in list(LIVE_BY_COUNTRY.keys()):
                        LIVE_BY_COUNTRY[cc] = [x for x in LIVE_BY_COUNTRY[cc] if x.get("dedupKey") not in dead_keys]
                        if not LIVE_BY_COUNTRY[cc]:
                            del LIVE_BY_COUNTRY[cc]
                    if dead_wl:
                        WHITELIST_RU_POOL[:] = [x for x in WHITELIST_RU_POOL if x.get("dedupKey") not in dead_wl]
                print(f"  [СТОРОЖ 90с] Убрал мёртвых: {len(dead_keys)} стран. + {len(dead_wl)} БС → обновляю Cloudflare...")
                payload_wd, _ = save_snapshot()
                if payload_wd and payload_wd.get("totalLive", 0) >= 20:
                    all_live_wd = [n for arr in LIVE_BY_COUNTRY.values() for n in arr]
                    upload_to_cloudflare_via_proxy(payload_wd, all_live_wd, force=True)
        except Exception:
            pass



def bench_top_leaders_solo(max_nodes: int = 24, gigabit_mode: bool = False):
    """Multi-CDN соло-бенчмарк (4 потока × 2 МБ через Cloudflare + Hetzner 10Gbps) для топ-2 лидеров главных стран."""
    with STATE_LOCK:
        targets = []
        for cc in ("DE", "NL", "FI", "US", "SE", "PL", "GB", "FR", "CH", "AT", "EE", "LV", "SG", "JP", "CA"):
            arr = LIVE_BY_COUNTRY.get(cc) or []
            for nd in arr[:2]:
                targets.append((cc, nd))
    targets = targets[:max_nodes]
    if not targets:
        return
    print(f"\n[СОЛО-БЕНЧМАРК] Multi-CDN замер макс. скорости ({'8×4 МБ' if gigabit_mode else '4×2 МБ'}, макс. 110с) для {len(targets)} лидеров...")
    bench_deadline = time.monotonic() + 110.0
    for cc, nd in targets:
        if time.monotonic() > bench_deadline:
            print("[СОЛО-БЕНЧМАРК] Бюджет 110с исчерпан — перехожу к немедленной загрузке в Cloudflare.")
            break
        port = free_port()
        proc = None
        cfg_path = None
        try:
            proc, cfg_path = _launch_node_core(nd, port, use_fragment=False)
            if not proc:
                continue
            if not wait_port_open(port, proc, timeout=2.5):
                continue
            proxies = {"http": f"socks5h://127.0.0.1:{port}", "https": f"socks5h://127.0.0.1:{port}"}

            def _dl_chunk(idx):
                s = make_session()
                got = 0
                try:
                    # Чередуем Cloudflare и Hetzner 10Gbps, чтобы анти-фрод одного CDN не резал реальный потолок
                    pool_urls = GIGABIT_CHUNK_URLS if gigabit_mode else SOLO_CHUNK_URLS
                    chunk_cap = 4194304 if gigabit_mode else 2097152
                    order = pool_urls[idx % len(pool_urls):] + pool_urls[:idx % len(pool_urls)]
                    for u_dl, u_hdrs in order:
                        try:
                            r = s.get(u_dl, proxies=proxies, headers=u_hdrs or {}, timeout=5.5, stream=True)
                            if r.status_code in (200, 206):
                                t_dl_start = time.monotonic()
                                for ch in r.iter_content(chunk_size=65536):
                                    if ch:
                                        got += len(ch)
                                    if got >= chunk_cap or (time.monotonic() - t_dl_start) > 4.0:
                                        break
                            r.close()
                            if got >= 524288:
                                break
                        except Exception:
                            continue
                finally:
                    s.close()
                return got

            loaded_rtts = []
            def _loaded_ping_probe():
                time.sleep(0.35)
                sp = make_session()
                try:
                    for _ in range(2):
                        tp0 = time.monotonic()
                        rp = sp.get("https://www.gstatic.com/generate_204", proxies=proxies, timeout=2.5, allow_redirects=False)
                        if rp.status_code == 204:
                            loaded_rtts.append(int((time.monotonic() - tp0) * 1000))
                        time.sleep(0.2)
                except Exception:
                    pass
                finally:
                    sp.close()

            t0 = time.monotonic()
            n_streams = 8 if gigabit_mode else 4
            with concurrent.futures.ThreadPoolExecutor(max_workers=n_streams + 1) as ex:
                ping_fut = ex.submit(_loaded_ping_probe)
                b_sum = sum(ex.map(_dl_chunk, range(n_streams)))
                try:
                    ping_fut.result(timeout=3.0)
                except Exception:
                    pass
            dt = max(0.08, time.monotonic() - t0)
            if b_sum >= 524288:
                solo_mbps = round((b_sum * 8) / (dt * 1_000_000), 1)
                if solo_mbps > float(nd.get("speedMbps", 0) or 0):
                    nd["speedMbps"] = solo_mbps
            s_up = make_session()
            try:
                tu0 = time.monotonic()
                ru = s_up.post("https://speed.cloudflare.com/__up", data=b"0" * 1048576, proxies=proxies, timeout=5.0)
                if ru.status_code in (200, 201, 204):
                    solo_up = round((1048576 * 8) / (max(0.05, time.monotonic() - tu0) * 1_000_000), 1)
                    if solo_up > float(nd.get("uploadMbps", 0) or 0):
                        nd["uploadMbps"] = solo_up
                # Соло-джиттер (2 контрольных пинга)
                j_rtts = []
                for _ in range(2):
                    tj0 = time.monotonic()
                    rj = s_up.get("https://www.gstatic.com/generate_204", proxies=proxies, timeout=2.0, allow_redirects=False)
                    if rj.status_code == 204:
                        j_rtts.append(int((time.monotonic() - tj0) * 1000))
                if len(j_rtts) == 2:
                    idle_avg = int(sum(j_rtts) / 2)
                    nd["jitterMs"] = abs(j_rtts[1] - j_rtts[0])
                    if min(j_rtts) < int(nd.get("rttMs", 9999) or 9999):
                        nd["rttMs"] = idle_avg
                    if loaded_rtts:
                        nd["bufferbloatMs"] = max(0, int(sum(loaded_rtts) / len(loaded_rtts)) - idle_avg)
                # Проверка ASN/провайдера дата-центра (Hetzner/OVH/Datacamp/LeaseWeb/Vultr/Aeza -> 1-10 Гбит/с)
                try:
                    r_isp = s_up.get("http://ip-api.com/json/?fields=as,isp", proxies=proxies, timeout=3.0)
                    if r_isp.status_code == 200:
                        j_isp = r_isp.json()
                        isp_txt = f"{j_isp.get('as', '')} {j_isp.get('isp', '')}".strip()
                        if isp_txt:
                            nd["ispName"] = isp_txt[:48]
                            nd["isGigabitDc"] = bool(GIGABIT_DC_RE.search(isp_txt))
                except Exception:
                    pass
            except Exception:
                pass
            finally:
                s_up.close()
        except Exception:
            pass
        finally:
            if proc and proc.poll() is None:
                proc.terminate()
                try:
                    proc.wait(timeout=1.0)
                except Exception:
                    proc.kill()
            if cfg_path:
                try:
                    os.remove(cfg_path)
                except Exception:
                    pass
    with STATE_LOCK:
        for cc, arr in LIVE_BY_COUNTRY.items():
            arr.sort(key=lambda x: (-calc_node_score(x), -float(x.get("speedMbps", 0) or 0), int(x.get("rttMs", 9999) or 9999)))

def ensure_watchdog_running():
    # Фоновый Сторож отключён по запросу — очистка и проверка идут спокойно в начале и конце раунда без помех!
    pass


def run_round(round_num: int):
    global LAST_UPLOADED_HASH, LAST_INCREMENTAL_UPLOAD_TS
    LAST_UPLOADED_HASH = None
    LAST_INCREMENTAL_UPLOAD_TS = 0.0
    t_start = time.monotonic()
    print(f"[TARGET] Воркер для загрузки пула: {CF_UPLOAD_URL}")
    ensure_xray()
    ensure_singbox()
    detect_local_public_ip()
    ensure_watchdog_running()
    _ROUND_REVERIFYING.set()

    with COOLDOWN_LOCK:
        COOLDOWN_CACHE.clear()
    with STATE_LOCK:
        LIVE_BY_COUNTRY.clear()
        old_wl = list(WHITELIST_RU_POOL)
        WHITELIST_RU_POOL.clear()
    # Подгружаем прошлые БС-ноды из verified_pools.json, если в RAM пусто
    if not old_wl:
        try:
            vp = os.path.join(BASE_DIR, "verified_pools.json")
            if os.path.exists(vp):
                with open(vp, "r", encoding="utf-8") as vf:
                    old_wl = json.load(vf).get("whitelist") or []
        except Exception:
            old_wl = []

    now_epoch = int(time.time())
    prev_live = load_prev_nodes()
    prev_cands = [
        n for n in prev_live
        if n and n.get("dedupKey") and (now_epoch - int(n.get("lastOkAt", n.get("checkedAt", 0)) or 0)) <= 43200
    ]
    purged_old = max(0, len(prev_live) - len(prev_cands))
    seen_saved = set()
    if prev_cands:
        print(f"[Раунд {round_num}] Очистка перед поиском: проверяю {len(prev_cands)} обычных серверов (устаревших удалено: {purged_old})...")

        def _refresh(n):
            ok = soft_reverify_saved_node(n)
            return (n, ok)

        _rev_done = 0
        with concurrent.futures.ThreadPoolExecutor(max_workers=18) as ex:
            for node_obj, ok in ex.map(_refresh, prev_cands):
                _rev_done += 1
                if ok:
                    seen_saved.add(node_obj["dedupKey"])
                    with STATE_LOCK:
                        _add_live_node_locked(node_obj, allow_lower_speed=True)
                else:
                    purged_old += 1
                if _rev_done % 25 == 0 or _rev_done == len(prev_cands):
                    print(f"  ... очистка: {_rev_done}/{len(prev_cands)} | живых: {len(seen_saved)}")

    purged_wl = 0
    if old_wl:
        print(f"[Раунд {round_num}] Очистка перед поиском: проверяю {len(old_wl)} старых БС-серверов...")
        wl_alive_prev = []
        with concurrent.futures.ThreadPoolExecutor(max_workers=20) as ex:
            for res in ex.map(test_ru_whitelist_node, old_wl):
                if res:
                    wl_alive_prev.append(res)
                else:
                    purged_wl += 1
        with STATE_LOCK:
            WHITELIST_RU_POOL[:] = wl_alive_prev
        print(f"[Раунд {round_num}] БС очищено: удалено {purged_wl} мёртвых, оставлено {len(wl_alive_prev)} живых.")

    _ROUND_REVERIFYING.clear()
    save_probation_nodes([])
    p_init, _ = save_snapshot()
    if p_init and (p_init.get("totalLive", 0) >= max(10, int(len(prev_cands) * 0.45)) or len(p_init.get("whitelist") or []) > 0):
        print(f"[Раунд {round_num}] Заливаю очищенный пул (без мёртвых) в Cloudflare перед поиском новых...")
        _upload_to_cloudflare_locked(p_init, [n for arr in LIVE_BY_COUNTRY.values() for n in arr], force=True)


    ru_raw = []
    ru_seen = set()
    _live_snap_for_tg = [n for arr in LIVE_BY_COUNTRY.values() for n in arr] or prev_cands
    tg_fresh_all, tg_sub_cnt, tg_ok_ch, tg_mode = fetch_telegram_channels_2level(
        allow_ru=True, max_sub_fetches=70, proxy_pool=_live_snap_for_tg
    )
    print(f"[Раунд {round_num}] Telegram ({tg_mode}): {tg_ok_ch}/{len(TELEGRAM_PUBLIC_CHANNELS)} каналов → +{len(tg_fresh_all)} узлов (+{tg_sub_cnt} подписок)")
    cn_fresh_all, cn_feed_cnt = fetch_asian_web_nodes(allow_ru=False)
    print(f"[Раунд {round_num}] Китай / Азия / GitLab ({cn_feed_cnt} источников): +{len(cn_fresh_all)} свежих узлов!")
    _ru_hint_re = re.compile(r"(🇷🇺|vk\.com|yandex|ya\.ru|gosuslugi|sberbank|ozon|wildberries|wb\.ru|max\.ru|mail\.ru|avito|rutube|white|бел|бс)", re.I)
    for n in tg_fresh_all:
        sni_h = str((n.get("cfg") or {}).get("sni") or "")
        if (_ru_hint_re.search(n.get("remarkHint", "")) or _ru_hint_re.search(sni_h)) and n["dedupKey"] not in ru_seen:
            ru_seen.add(n["dedupKey"])
            ru_raw.append(n)
    print(f"[Раунд {round_num}] Собираю БС-кандидаты из {len(RU_WHITELIST_SOURCES)} RU-источников...")
    with concurrent.futures.ThreadPoolExecutor(max_workers=20) as ex:
        for _, nodes in ex.map(lambda it: fetch_source(it, allow_ru=True), RU_WHITELIST_SOURCES):
            for n in nodes:
                if n["dedupKey"] not in ru_seen:
                    ru_seen.add(n["dedupKey"])
                    ru_raw.append(n)
    if len(ru_raw) > 1000:
        random.shuffle(ru_raw)
        ru_raw = ru_raw[:1000]
    if ru_raw:
        print(f"[Раунд {round_num}] Фильтрую {len(ru_raw)} БС-кандидатов по RU IP...")
        ru_checked = batch_filter_russian_nodes(ru_raw)
        print(f"[Раунд {round_num}] Из {len(ru_raw)} БС-кандидатов с реальным RU IP: {len(ru_checked)} шт.")
        wl_live = []
        random.shuffle(ru_checked)
        with concurrent.futures.ThreadPoolExecutor(max_workers=24) as ex:
            for res in ex.map(test_ru_whitelist_node, ru_checked):
                if res:
                    wl_live.append(res)
        wl_live.sort(key=lambda x: (-float(x.get("speedMbps", 0)), int(x.get("rttMs", 9999))))
        with STATE_LOCK:
            WHITELIST_RU_POOL[:] = wl_live[:50]
        print(f"[Раунд {round_num}] Найдено {len(WHITELIST_RU_POOL)} живых RU-трамплинов для белых списков.")

    load_source_stats()
    hunt_countries = []
    active_sources = list(SOURCES)
    extra = discover_extra_sources(round_num, [])
    if extra:
        active_sources = extra + active_sources
    hunt_tokens = {cc.lower() for cc in hunt_countries}
    def _src_sort_key(it):
        sname = it[0].lower()
        is_t1 = 1 if it[0] in TIER1_NAMES else 0
        is_hunt = 1 if any(sname.endswith(f"_{ht}") or f"hunt_{ht}_" in sname for ht in hunt_tokens) else 0
        return (-is_t1, -is_hunt, -get_source_priority(it[0]))
    active_sources.sort(key=_src_sort_key)
    _dedup_src, _seen_src_urls = [], set()
    for _it in active_sources:
        if _it[1] not in _seen_src_urls:
            _seen_src_urls.add(_it[1])
            _dedup_src.append(_it)
    active_sources = _dedup_src

    print(f"[Раунд {round_num}] Собираю узлы из {len(active_sources)} источников (Тир-1 + 55+ страновых веток)...")
    now_mono = time.monotonic()
    raw_all = []
    seen_round = set(seen_saved)
    seen_map = {}
    for n in (tg_fresh_all + cn_fresh_all):
        dk = n["dedupKey"]
        if dk in seen_map:
            seen_map[dk]["seenCount"] = int(seen_map[dk].get("seenCount", 1)) + 1
            continue
        if dk not in seen_round and not is_on_cooldown(dk, now_mono) and "🇷🇺" not in n.get("remarkHint", ""):
            seen_round.add(dk)
            n["seenCount"] = 1
            seen_map[dk] = n
            raw_all.append(n)
    with concurrent.futures.ThreadPoolExecutor(max_workers=64) as ex:
        for name, nodes in ex.map(fetch_source, active_sources):
            for n in nodes:
                dk = n["dedupKey"]
                if dk in seen_map:
                    seen_map[dk]["seenCount"] = int(seen_map[dk].get("seenCount", 1)) + 1
                    continue
                if dk not in seen_round and not is_on_cooldown(dk, now_mono):
                    seen_round.add(dk)
                    n["seenCount"] = 1
                    seen_map[dk] = n
                    raw_all.append(n)

    cands = build_unrestricted_queue(raw_all)
    print(f"[Раунд {round_num}] Этап 1: Быстрый TCP-префильтр для {len(cands)} кандидатов ({TCP_WORKERS} потоков)...")
    tcp_alive = []
    tcp_done = 0
    with concurrent.futures.ThreadPoolExecutor(max_workers=TCP_WORKERS) as ex:
        for res in ex.map(tcp_prefilter_node, cands):
            tcp_done += 1
            if res is not None:
                tcp_alive.append(res)
            if tcp_done % 2500 == 0:
                print(f"  ... TCP-префильтр: {tcp_done}/{len(cands)} | доступно по TCP: {len(tcp_alive)}")

    cf_re = re.compile(r"^(104\.(1[6-9]|2[0-9]|3[01])\.|172\.(6[4-9]|7[01])\.|162\.15[89]\.)")
    random.shuffle(tcp_alive)
    tcp_alive.sort(key=lambda n: (
        1 if cf_re.match(str(n.get("host", ""))) else 0,
        0 if n.get("_tier", 2) == 1 else 1,
        -get_source_priority(n.get("_srcName", ""))
    ))
    # Round-robin чередование по источникам: сначала Розыск + Тир-1, затем страновые ветки и Тир-2
    by_src = {}
    for nd in tcp_alive:
        by_src.setdefault(nd.get("_srcName", ""), []).append(nd)
    _showcase_rare_suffixes = tuple(
        f"_{cc.lower()}" for cc in SHOWCASE_35_CC if cc not in MASS_COUNTRIES
    )
    _yt_cc_suffixes = tuple(f"_{cc.lower()}" for cc in YT_NOADS_COUNTRIES)
    def _rr_src_key(k):
        kl = k.lower()
        is_t1 = 0 if (k in TIER1_NAMES or kl.startswith(("myapp_", "alirewa_", "morpheus_", "igareck_", "0xradikal_", "au1rxx_", "or_", "fn_"))) else 1
        is_yt_cc = 0 if kl.endswith(_yt_cc_suffixes) else 1
        is_sc_rare = 0 if kl.endswith(_showcase_rare_suffixes) else 1
        is_tg = 0 if kl.startswith(("tg_", "tgsub_")) else 1
        return (is_t1, is_yt_cc, is_sc_rare, is_tg, -get_source_priority(k), k)
    ordered_src_keys = sorted(by_src.keys(), key=_rr_src_key)
    by_src = {k: by_src[k] for k in ordered_src_keys}
    rr_alive = []
    while by_src and len(rr_alive) < 26000:
        for sk in list(by_src.keys()):
            arr_s = by_src[sk]
            if arr_s:
                rr_alive.append(arr_s.pop(0))
                if len(rr_alive) >= 26000:
                    break
            else:
                del by_src[sk]
    tcp_alive = rr_alive
    print(f"[Раунд {round_num}] Этап 2: Полная Xray-проверка для {len(tcp_alive)} лучших по TCP узлов ({XRAY_WORKERS} потоков)...\n")
    _mass_hint_cc_re = re.compile(
        r"(🇩🇪|\bde\b|germany|frankfurt|🇳🇱|\bnl\b|netherlands|amsterdam|🇫🇷|\bfr\b|france|paris|🇬🇧|\bgb\b|\buk\b|london|🇺🇸|\bus\b|\busa\b|united states|new york|dallas|ashburn|🇫🇮|\bfi\b|finland|helsinki|🇵🇱|\bpl\b|poland|warsaw|🇸🇪|\bse\b|sweden|stockholm|🇪🇪|\bee\b|estonia|tallinn)",
        re.I
    )
    _early_stop = threading.Event()
    _stage2_state = {"done": 0, "last_ok": 0, "last_ok_at": 0}

    def _guess_mass_cc(tok):
        if tok in ("🇩🇪", "de", "germany", "frankfurt"): return "DE"
        if tok in ("🇳🇱", "nl", "netherlands", "amsterdam"): return "NL"
        if tok in ("🇫🇷", "fr", "france", "paris"): return "FR"
        if tok in ("🇬🇧", "gb", "uk", "london"): return "GB"
        if tok in ("🇺🇸", "us", "usa", "united states", "new york", "dallas", "ashburn"): return "US"
        if tok in ("🇫🇮", "fi", "finland", "helsinki"): return "FI"
        if tok in ("🇵🇱", "pl", "poland", "warsaw"): return "PL"
        if tok in ("🇸🇪", "se", "sweden", "stockholm"): return "SE"
        return "EE"

    def _should_skip_saturated(nd):
        hint = nd.get("remarkHint", "")
        m = _mass_hint_cc_re.search(hint)
        if not m:
            return False
        cc_guess = _guess_mass_cc(m.group(0).lower())
        with STATE_LOCK:
            arr_live = LIVE_BY_COUNTRY.get(cc_guess, [])
            if len(arr_live) >= NODES_PER_COUNTRY and float(arr_live[-1].get("speedMbps", 0) or 0) >= 8.0:
                return True
        return False

    def _run_one_safe(nd):
        if _early_stop.is_set() or _should_skip_saturated(nd):
            return None
        res = test_node_real_ru(nd, len(tcp_alive))
        with STATE_LOCK:
            _stage2_state["done"] += 1
            cur_ok = STATS.get("ok", 0)
            if cur_ok > _stage2_state["last_ok"]:
                _stage2_state["last_ok"] = cur_ok
                _stage2_state["last_ok_at"] = _stage2_state["done"]
            total_live_now = sum(len(v) for v in LIVE_BY_COUNTRY.values())
            if (
                _stage2_state["done"] >= 3800
                and total_live_now >= 220
                and len(LIVE_BY_COUNTRY) >= 34
                and (_stage2_state["done"] - _stage2_state["last_ok_at"]) >= 1400
            ):
                if not _early_stop.is_set():
                    print(f"  [SMART STOP] База насыщена ({total_live_now} серв., {len(LIVE_BY_COUNTRY)} стран) — завершаю раунд без холостого хвоста.")
                    _early_stop.set()
        return res

    BATCH_SIZE = 36
    xray_cands = [n for n in tcp_alive if n.get("protocol") not in ("hysteria2", "tuic")]
    sb_cands = [n for n in tcp_alive if n.get("protocol") in ("hysteria2", "tuic")]
    batch_jobs = []
    # Чередуем пачки sing-box (Hysteria2/TUIC) и Xray, чтобы скоростные QUIC-узлы сразу попадали в топ!
    xi, si = 0, 0
    while xi < len(xray_cands) or si < len(sb_cands):
        if si < len(sb_cands):
            batch_jobs.append(("sb", sb_cands[si:si + BATCH_SIZE]))
            si += BATCH_SIZE
        if xi < len(xray_cands):
            batch_jobs.append(("xray", xray_cands[xi:xi + BATCH_SIZE]))
            xi += BATCH_SIZE

    def _run_batch_job(job):
        kind, raw_chunk = job
        if _early_stop.is_set():
            return
        chunk = [nd for nd in raw_chunk if not _should_skip_saturated(nd)]
        if not chunk:
            return
        if kind == "sb":
            run_singbox_batch(chunk, len(tcp_alive))
        else:
            run_xray_batch(chunk, len(tcp_alive))
        with STATE_LOCK:
            _stage2_state["done"] += len(chunk)
            cur_ok = STATS.get("ok", 0)
            if cur_ok > _stage2_state["last_ok"]:
                _stage2_state["last_ok"] = cur_ok
                _stage2_state["last_ok_at"] = _stage2_state["done"]
            total_live_now = sum(len(v) for v in LIVE_BY_COUNTRY.values())
            if (
                _stage2_state["done"] >= 6000
                and total_live_now >= 320
                and len(LIVE_BY_COUNTRY) >= 48
                and (_stage2_state["done"] - _stage2_state["last_ok_at"]) >= 2500
            ):
                if not _early_stop.is_set():
                    print(f"  [SMART STOP] База насыщена ({total_live_now} серв., {len(LIVE_BY_COUNTRY)} стран) — завершаю раунд без холостого хвоста.")
                    _early_stop.set()

    print(f"[Раунд {round_num}] Двойное ядро (Multi-Outbound Batch ×{BATCH_SIZE}): {len(xray_cands)} Xray + {len(sb_cands)} Hysteria2/TUIC...")
    with concurrent.futures.ThreadPoolExecutor(max_workers=2) as ex:
        list(ex.map(_run_batch_job, batch_jobs))



    # Только реально живые Xray-узлы (никакого добивания по TCP из резерва)
    save_source_stats()
    bench_top_leaders_solo(24)
    payload, country_order = save_snapshot()
    if payload:
        payload["source"] = "github_checker"
    all_live = [n for arr in LIVE_BY_COUNTRY.values() for n in arr]
    all_live.sort(key=lambda x: (-calc_node_score(x), -float(x.get("speedMbps", 0) or 0), int(x.get("rttMs", 9999) or 9999)))

    elapsed = round(time.monotonic() - t_start, 1)
    if payload and payload.get("totalLive", 0) > 0:
        full_countries_list = ", ".join(f"{cname(cc)} ({len(payload['countries'][cc])})" for cc in country_order)
        print(
            f"\n[Статистика раунда {round_num}] TCP={STATS.get('tcp_fail', 0)} | Xray-порт={STATS.get('port_fail', 0)} | 204={STATS.get('gstatic_fail', 0)} | "
            f"Geo={STATS.get('trace_fail', 0)} | Скорость={STATS.get('speed_fail', 0)} | Сайты={STATS.get('site_fail', 0)} | OK={STATS.get('ok', 0)}"
        )
        print(
            f"[Раунд {round_num} ЗАВЕРШЁН за {elapsed}с] В базе {payload['totalLive']} серверов "
            f"({len(payload['countries'])} стран): {full_countries_list}"
        )
        min_safe_live = 10 if len(prev_cands) >= 20 else 2
        if payload.get("totalLive", 0) >= min_safe_live or len(payload.get("whitelist") or []) >= 10:
            ok_cf = upload_to_cloudflare_via_proxy(payload, all_live, force=True)
        else:
            ok_cf = False
            print(f"[SKIP UPLOAD] Защита от просадки: найдено {payload.get('totalLive', 0)} < {min_safe_live} — оставляю прошлый здоровый пул в Cloudflare!")
        country_lines = []
        for cc in country_order:
            arr_c = payload['countries'].get(cc, [])
            if not arr_c:
                continue
            top_c = arr_c[0]
            ctags = []
            if any(x.get('geminiOk') for x in arr_c):
                ctags.append('Gemini')
            if any(x.get('ytNoAdsOk') for x in arr_c) or cc in YT_NOADS_COUNTRIES:
                ctags.append('YT без рекламы')
            ct_str = f" · {', '.join(ctags)}" if ctags else ""
            up_s = float(top_c.get('uploadMbps', 0) or 0)
            spd_str = f"{top_c.get('speedMbps', 0)}/{up_s}" if up_s > 0 else f"{top_c.get('speedMbps', 0)}"
            ping_show = top_c.get('tcpPingMs') or top_c.get('rttMs', 0)
            country_lines.append(
                f"{cflag(cc)} <b>{cname(cc).split(' (')[0]}</b>: {len(arr_c)} шт. "
                f"(до {spd_str} Мбит/с, {ping_show} мс{ct_str})"
            )
        gem_cnt = len((payload.get('tasks') or {}).get('ai_gemini') or [])
        yt_cnt = len((payload.get('tasks') or {}).get('youtube_noads') or [])
        report_to_admin_bot(
            f"<b>✅ ПК-чекер • Раунд #{round_num} ({elapsed}с)</b>\n\n"
            f"• Найдено новых: <b>+{STATS.get('ok', 0)}</b> | Очищено старых: <b>{purged_old}</b>\n"
            f"• Всего в базе: <b>{payload['totalLive']}</b> серв. ({len(payload['countries'])} стран)\n"
            f"• RU-мостов БС: <b>{len(payload.get('whitelist', []))}</b> | AI: <b>{gem_cnt}</b> | YT-NoAds: <b>{yt_cnt}</b>\n"
            f"• Cloudflare: <b>{'OK' if ok_cf else 'Ошибка'}</b>\n\n"
            f"<blockquote>" + "\n".join(country_lines[:45]) + "</blockquote>",
            new_msg=True,
            sync=True
        )


def reset_round_state(round_num: int = 1):
    global CHECKED_COUNT
    _ROUND_REVERIFYING.set()
    CHECKED_COUNT = 0
    LIVE_BY_COUNTRY.clear()
    for k in STATS:
        STATS[k] = 0
    with _PORT_LOCK:
        _RECENT_PORTS.clear()
    if round_num > 1:
        HOST_GEOIP_CACHE.clear()
        # Убиваем зависшие процессы xray.exe между раундами, чтобы Windows не забивала порты и память!
        try:
            if IS_WIN:
                subprocess.run(["taskkill", "/F", "/IM", "xray.exe"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=5)
                subprocess.run(["taskkill", "/F", "/IM", "sing-box.exe"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=5)
            else:
                subprocess.run(["pkill", "-9", "-f", "xray run -c"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=5)
        except Exception:
            pass
    _close_all_fetch_sessions()
    if round_num > 1 and round_num % 8 == 0:
        with SOURCE_STATS_LOCK:
            SOURCE_STATS.clear()
    elif round_num > 1 and round_num % 3 == 0:
        with SOURCE_STATS_LOCK:
            for st in SOURCE_STATS.values():
                st["ok"] = int(st.get("ok", 0) * 0.5)
                st["fail"] = int(st.get("fail", 0) * 0.5)
    if round_num > 1 and round_num % 6 == 0:
        with _DEAD_SOURCE_LOCK:
            _DEAD_SOURCE_URLS.clear()
    gc.collect()




# ==============================================================================
# GITHUB ACTIONS 6-SHARD GIGABIT CLUSTER + RU-TSPU FILTER + RU-HOP VERIFIER
# ==============================================================================
_CLOUD_CF_IP_RE = re.compile(r"^(104\.(1[6-9]|2[0-9]|3[01])\.|172\.(6[4-9]|7[01])\.|162\.15[89]\.|188\.114\.)")
_RKN_BLOCKED_IPS = set()


def load_rkn_blocked_ips():
    """Загружает актуальный список заблокированных РКН IP (antifilter.download) для отсева в облаке."""
    s = make_session()
    try:
        r = s.get("https://antifilter.download/list/ip.lst", timeout=8.0)
        if r.ok and len(r.text) > 1000:
            for line in r.text.splitlines():
                ip = line.strip()
                if ip and not ip.startswith("#"):
                    _RKN_BLOCKED_IPS.add(ip)
            print(f"[RKN-FILTER] Загружено {len(_RKN_BLOCKED_IPS)} заблокированных в РФ IP-адресов.")
    except Exception:
        pass
    finally:
        s.close()


_TSPU_BAD_SNI_RE = re.compile(
    r"(discord\.com|instagram\.com|facebook\.com|fbcdn\.net|twitter\.com|(^|\.)x\.com$|youtube\.com|googlevideo\.com|chatgpt\.com|openai\.com|cloudflare\.com|fuck\.rkn|proton\.me|torproject\.org|rutracker)",
    re.I,
)


def is_ru_tspu_compatible(node: dict) -> bool:
    """Строгий фильтр для облачного режима: пропускаем только протоколы, IP и SNI, реально пробивающие ТСПУ РФ."""
    proto = node.get("protocol", "")
    c = node.get("cfg") or {}
    host = str(node.get("host", "") or "").strip()
    sni = str(c.get("sni", "") or "").strip().lower()
    if not host or _CLOUD_CF_IP_RE.match(host) or host in _RKN_BLOCKED_IPS:
        return False
    if sni and _TSPU_BAD_SNI_RE.search(sni):
        return False
    # Для мобильного и домашнего интернета РФ (4G/4.5G/Wi-Fi под ТСПУ 2026) пропускаем СТРОГО VLESS Reality (TCP/gRPC/XHTTP)!
    # UDP (Hysteria2/TUIC) и обычный TLS (Trojan/VLESS+TLS/WS) массово режутся мобильными операторами РФ (МТС/Мегафон/Билайн/Теле2).
    if proto != "vless":
        return False
    if c.get("security") != "reality":
        return False
    if c.get("type", "tcp") not in ("tcp", "grpc", "xhttp"):
        return False
    if len(str(c.get("pbk") or "")) < 32:
        return False
    return True


def verify_node_via_ru_hop(node: dict, ru_hop_node: dict) -> bool:
    """Контрольный пробив зарубежного сервера изнутри РФ через живой российский RU-хоп (dialerProxy)."""
    port = free_port()
    proc = None
    cfg_path = None
    sess = make_session()
    try:
        ru_ob = build_xray_outbound(ru_hop_node)
        if not ru_ob:
            return False
        if node.get("protocol") in ("hysteria2", "tuic"):
            # Для QUIC/UDP проверяем через RU-хоп, что сам IP/домен не заблокирован в РФ на 443/TCP или порту узла
            cfg = build_temp_xray_config(port, ru_ob, use_fragment=False)
            fd, cfg_path = tempfile.mkstemp(suffix=".json")
            with os.fdopen(fd, "w", encoding="utf-8") as f:
                json.dump(cfg, f)
            proc = subprocess.Popen([XRAY_BIN, "run", "-c", cfg_path], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            if not wait_port_open(port, proc, timeout=3.5):
                return False
            import socks
            for test_p in (443, int(node.get("port", 443))):
                sk = socks.socksocket()
                sk.set_proxy(socks.SOCKS5, "127.0.0.1", port)
                sk.settimeout(3.5)
                try:
                    sk.connect((node["host"], test_p))
                    sk.close()
                    return True
                except Exception:
                    try:
                        sk.close()
                    except Exception:
                        pass
            return False

        ex_ob = build_xray_outbound(node)
        if not ex_ob:
            return False
        cfg = build_cascade_xray_config(port, ru_ob, ex_ob)
        fd, cfg_path = tempfile.mkstemp(suffix=".json")
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            json.dump(cfg, f)
        proc = subprocess.Popen([XRAY_BIN, "run", "-c", cfg_path], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        if not wait_port_open(port, proc, timeout=3.5):
            return False
        proxies = {"http": f"socks5h://127.0.0.1:{port}", "https": f"socks5h://127.0.0.1:{port}"}
        r = sess.get("https://www.gstatic.com/generate_204", proxies=proxies, timeout=4.5, allow_redirects=False)
        if r.status_code != 204:
            return False
        # Анти-16КБ тест ТСПУ РФ: скачиваем реальные 128 КБ через RU-хоп (отсекает узлы, которые зависают на 16 КБ!)
        got_bytes = 0
        for probe_url, hdrs in (
            ("https://speed.cloudflare.com/__down?bytes=131072", {}),
            ("https://dl.google.com/dl/android/studio/ide-zips/2023.1.1.26/android-studio-2023.1.1.26-linux.tar.gz", {"Range": "bytes=0-131071"}),
        ):
            try:
                rb = sess.get(probe_url, headers=hdrs, proxies=proxies, timeout=6.5, stream=True)
                if rb.status_code in (200, 206):
                    for chunk in rb.iter_content(chunk_size=16384):
                        if chunk:
                            got_bytes += len(chunk)
                        if got_bytes >= 65536:
                            break
                rb.close()
                if got_bytes >= 65536:
                    break
            except Exception:
                continue
        if got_bytes < 65536:
            return False
        ry = sess.get("https://www.youtube.com/generate_204", proxies=proxies, timeout=4.5, allow_redirects=False)
        return ry.status_code in (200, 204, 301, 302)
    except Exception:
        return False
    finally:
        sess.close()
        if proc and proc.poll() is None:
            proc.terminate()
            try:
                proc.wait(timeout=1.0)
            except Exception:
                proc.kill()
        if cfg_path:
            try:
                os.remove(cfg_path)
            except Exception:
                pass


def run_cloud_shard(shard_idx: int, total_shards: int, out_dir: str = "shard_out"):
    """Один гигабитный шард GitHub Actions: сканирует свою долю источников за ~7-9 мин и сохраняет JSON."""
    t_start = time.monotonic()
    os.makedirs(out_dir, exist_ok=True)
    ensure_xray()
    ensure_singbox()
    detect_local_public_ip()
    load_rkn_blocked_ips()
    load_source_stats()

    print(f"[SHARD {shard_idx}/{total_shards}] Старт гигабитного облачного сканирования (Linux, Batch ×48)...")
    # 1. RU-белые списки собирают шарды 0 и 1 (для запаса живых RU-мостов)
    if shard_idx in (0, 1, 2):
        ru_slice = [s for i, s in enumerate(RU_WHITELIST_SOURCES) if i % 3 == shard_idx]
        ru_raw, ru_seen = [], set()
        with concurrent.futures.ThreadPoolExecutor(max_workers=24) as ex:
            for _, nodes in ex.map(lambda it: fetch_source(it, allow_ru=True), ru_slice):
                for n in nodes:
                    if n["dedupKey"] not in ru_seen:
                        ru_seen.add(n["dedupKey"])
                        ru_raw.append(n)
        if len(ru_raw) > 500:
            random.shuffle(ru_raw)
            ru_raw = ru_raw[:500]
        if ru_raw:
            ru_checked = batch_filter_russian_nodes(ru_raw)
            wl_live = []
            with concurrent.futures.ThreadPoolExecutor(max_workers=28) as ex:
                for res in ex.map(test_ru_whitelist_node, ru_checked):
                    if res:
                        wl_live.append(res)
            wl_live.sort(key=lambda x: (-float(x.get("speedMbps", 0)), int(x.get("rttMs", 9999))))
            with STATE_LOCK:
                WHITELIST_RU_POOL[:] = wl_live[:30]
            print(f"[SHARD {shard_idx}] Найдено {len(WHITELIST_RU_POOL)} живых RU-мостов БС.")

    # 2. Распределяем Telegram, Clash YAML/sing-box JSON и страновые источники по шардам
    tg_all = []
    if shard_idx in (0, 1, 2):
        orig_chs = list(TELEGRAM_PUBLIC_CHANNELS)
        slice_chs = [c for i, c in enumerate(orig_chs) if i % 3 == shard_idx]
        TELEGRAM_PUBLIC_CHANNELS[:] = slice_chs
        tg_all, _, tg_ok, tg_m = fetch_telegram_channels_2level(allow_ru=False, max_sub_fetches=35)
        TELEGRAM_PUBLIC_CHANNELS[:] = orig_chs
        print(f"[SHARD {shard_idx}] Telegram ({tg_m}): {tg_ok}/{len(slice_chs)} кан. → +{len(tg_all)} узлов")

    cn_all = []
    cn_slice = [s for i, s in enumerate(ASIAN_AND_QUIET_FEEDS) if i % total_shards == shard_idx]
    with concurrent.futures.ThreadPoolExecutor(max_workers=32) as ex:
        for _, nodes in ex.map(lambda it: fetch_source(it, allow_ru=False), cn_slice):
            cn_all.extend(nodes)

    all_src = list(SOURCES)
    if shard_idx == 0:
        extra = discover_extra_sources(1, [])
        if extra:
            all_src = extra + all_src
    src_slice = [s for i, s in enumerate(all_src) if i % total_shards == shard_idx]
    print(f"[SHARD {shard_idx}] Качаю {len(src_slice)} страновых/Tier-1 источников + {len(cn_slice)} YAML/JSON/QUIC...")

    raw_all, seen_map = [], {}
    for n in (tg_all + cn_all):
        if not is_ru_tspu_compatible(n):
            continue
        dk = n["dedupKey"]
        if dk in seen_map:
            seen_map[dk]["seenCount"] = int(seen_map[dk].get("seenCount", 1)) + 1
            continue
        n["seenCount"] = 1
        seen_map[dk] = n
        raw_all.append(n)
    with concurrent.futures.ThreadPoolExecutor(max_workers=64) as ex:
        for _, nodes in ex.map(fetch_source, src_slice):
            for n in nodes:
                if not is_ru_tspu_compatible(n):
                    continue
                dk = n["dedupKey"]
                if dk in seen_map:
                    seen_map[dk]["seenCount"] = int(seen_map[dk].get("seenCount", 1)) + 1
                    continue
                n["seenCount"] = 1
                seen_map[dk] = n
                raw_all.append(n)

    cands = build_unrestricted_queue(raw_all)
    if len(cands) > 14000:
        cands = cands[:14000]
    print(f"[SHARD {shard_idx}] TCP/DNS префильтр для {len(cands)} ТСПУ-совместимых кандидатов...")
    tcp_alive = []
    with concurrent.futures.ThreadPoolExecutor(max_workers=400) as ex:
        for res in ex.map(tcp_prefilter_node, cands):
            if res is not None:
                tcp_alive.append(res)
    random.shuffle(tcp_alive)
    tcp_alive.sort(key=lambda n: (0 if n.get("_srcName") in ("tgproxypink_keys", "freevpnkeys_ru", "vpnkeys_me_ru", "telegavpn_pages") else 1, 0 if (n.get("cfg") or {}).get("flow") == "xtls-rprx-vision" else (1 if (n.get("cfg") or {}).get("type") in ("tcp", "grpc") else 2), 0 if n.get("_tier", 2) == 1 else 1, -get_source_priority(n.get("_srcName", ""))))
    if len(tcp_alive) > 5500:
        tcp_alive = tcp_alive[:5500]

    BATCH_SIZE = 48
    xray_cands = [n for n in tcp_alive if n.get("protocol") not in ("hysteria2", "tuic")]
    sb_cands = [n for n in tcp_alive if n.get("protocol") in ("hysteria2", "tuic")]
    batch_jobs = []
    xi, si = 0, 0
    while xi < len(xray_cands) or si < len(sb_cands):
        if si < len(sb_cands):
            batch_jobs.append(("sb", sb_cands[si:si + BATCH_SIZE]))
            si += BATCH_SIZE
        if xi < len(xray_cands):
            batch_jobs.append(("xray", xray_cands[xi:xi + BATCH_SIZE]))
            xi += BATCH_SIZE

    deadline = t_start + 510  # жёсткий бюджет 8.5 минут на шард
    def _run_cloud_batch(job):
        if time.monotonic() > deadline:
            return
        kind, chunk = job
        if kind == "sb":
            run_singbox_batch(chunk, len(tcp_alive))
        else:
            run_xray_batch(chunk, len(tcp_alive))

    print(f"[SHARD {shard_idx}] Multi-Outbound Batch ×{BATCH_SIZE} (3 параллельно): {len(xray_cands)} Xray + {len(sb_cands)} QUIC...")
    with concurrent.futures.ThreadPoolExecutor(max_workers=3) as ex:
        list(ex.map(_run_cloud_batch, batch_jobs))

    out_path = os.path.join(out_dir, f"shard_{shard_idx}.json")
    all_found = [n for arr in LIVE_BY_COUNTRY.values() for n in arr]
    with open(out_path, "w", encoding="utf-8") as f:
        json.dump({
            "shard": shard_idx,
            "nodes": all_found,
            "whitelist": list(WHITELIST_RU_POOL),
            "sourceStats": SOURCE_STATS,
            "elapsedSec": round(time.monotonic() - t_start, 1),
        }, f, ensure_ascii=False)
    print(f"[SHARD {shard_idx} ГОТОВ за {round(time.monotonic() - t_start, 1)}с] Найдено {len(all_found)} живых узлов ({len(LIVE_BY_COUNTRY)} стран) + {len(WHITELIST_RU_POOL)} RU-БС.")


def run_cloud_merge(shard_dir: str = "shard_out"):
    """Финальный джоб merge-and-bench: склейка 6 шардов + пробив через RU-хоп + 32 МБ гигабитный бенчмарк + Cloudflare."""
    t_start = time.monotonic()
    ensure_xray()
    ensure_singbox()
    detect_local_public_ip()
    load_source_stats()

    # 1. Подгружаем прошлых долгожителей из actions/cache (verified_pools.json) и быстро ревалидируем топ-100
    prev_live = load_prev_nodes()
    prev_live = [n for n in prev_live if n and n.get("dedupKey") and is_ru_tspu_compatible(n)][:120]
    if prev_live:
        print(f"[MERGE] Быстрая проверка {len(prev_live)} долгожителей из кэша...")
        with concurrent.futures.ThreadPoolExecutor(max_workers=32) as ex:
            for n, ok in ex.map(lambda x: (x, soft_reverify_saved_node(x)), prev_live):
                if ok:
                    with STATE_LOCK:
                        _add_live_node_locked(n, allow_lower_speed=True)

    # 2. Склеиваем все шарды
    shard_files = []
    for root, _, files in os.walk(shard_dir):
        for fn in sorted(files):
            if fn.startswith("shard_") and fn.endswith(".json"):
                shard_files.append(os.path.join(root, fn))
    print(f"[MERGE] Найдено {len(shard_files)} файлов шардов: {shard_files}")
    wl_merged, wl_seen = [], set()
    total_raw_nodes = 0
    for sf in shard_files:
        try:
            with open(sf, "r", encoding="utf-8") as f:
                data = json.load(f)
            for n in (data.get("nodes") or []):
                if not is_ru_tspu_compatible(n):
                    continue
                total_raw_nodes += 1
                with STATE_LOCK:
                    _add_live_node_locked(n, allow_lower_speed=False)
            for wn in (data.get("whitelist") or []):
                dk = wn.get("dedupKey")
                if dk and dk not in wl_seen:
                    wl_seen.add(dk)
                    wl_merged.append(wn)
            for sk, sv in (data.get("sourceStats") or {}).items():
                cur = SOURCE_STATS.setdefault(sk, {"ok": 0, "fail": 0})
                cur["ok"] += int(sv.get("ok", 0))
                cur["fail"] += int(sv.get("fail", 0))
        except Exception as e:
            print(f"[MERGE WARN] Ошибка чтения {sf}: {e}")

    wl_merged.sort(key=lambda x: (-float(x.get("speedMbps", 0)), int(x.get("rttMs", 9999))))
    with STATE_LOCK:
        WHITELIST_RU_POOL[:] = wl_merged[:50]
    save_source_stats()

    # 3. Строгий пробив 100% серверов изнутри РФ через живые российские RU-хопы (удаляем всё, что не открывается в РФ!)
    ru_hops = [w for w in WHITELIST_RU_POOL if w.get("protocol") == "vless" and not w.get("isCascadeOnly")][:5]
    if ru_hops:
        check_targets = []
        with STATE_LOCK:
            for cc in list(LIVE_BY_COUNTRY.keys()):
                LIVE_BY_COUNTRY[cc] = LIVE_BY_COUNTRY[cc][:6]
                for nd in LIVE_BY_COUNTRY[cc]:
                    check_targets.append((cc, nd))
        print(f"[MERGE RU-HOP] Строгий 100% пробив всех {len(check_targets)} узлов через {len(ru_hops)} российских RU-прокси...")
        ru_ok_cnt = 0
        failed_keys = set()
        def _chk_ru(item):
            cc, nd = item
            for rh in ru_hops[:5]:
                if verify_node_via_ru_hop(nd, rh):
                    nd["ruHopVerified"] = True
                    return (nd, True)
            return (nd, False)
        with concurrent.futures.ThreadPoolExecutor(max_workers=24) as ex:
            for nd, ok in ex.map(_chk_ru, check_targets):
                if ok:
                    ru_ok_cnt += 1
                else:
                    failed_keys.add(nd.get("dedupKey"))
        if failed_keys:
            with STATE_LOCK:
                for cc in list(LIVE_BY_COUNTRY.keys()):
                    LIVE_BY_COUNTRY[cc] = [n for n in LIVE_BY_COUNTRY[cc] if n.get("dedupKey") not in failed_keys]
                    if not LIVE_BY_COUNTRY[cc]:
                        del LIVE_BY_COUNTRY[cc]
        print(f"[MERGE RU-HOP] Подтверждено изнутри РФ: {ru_ok_cnt}/{len(check_targets)} (выкинуто нерабочих в РФ: {len(failed_keys)})!")

    # 4. 32 МБ гигабитный 8-поточный соло-бенчмарк (раскрывает реальные 300-1000 Мбит/с!)
    bench_top_leaders_solo(24, gigabit_mode=True)

    # Элитный 30+ Мбит/с фильтр: если в стране есть >= 2 узлов от 30 Мбит/с — выкидываем всех медленнее 30 Мбит/с!
    with STATE_LOCK:
        for cc in list(LIVE_BY_COUNTRY.keys()):
            if cc in YT_NOADS_COUNTRIES:
                continue
            arr = LIVE_BY_COUNTRY[cc]
            elite_30 = [n for n in arr if float(n.get("speedMbps", 0) or 0) >= 30.0]
            if len(elite_30) >= 2:
                LIVE_BY_COUNTRY[cc] = elite_30
            elif len(elite_30) == 1:
                LIVE_BY_COUNTRY[cc] = elite_30 + [n for n in arr if n not in elite_30][:2]
            # Для мобильной связи РФ (МТС/Мегафон/Билайн/Теле2) #1 в каждой стране всегда ставим VLESS Reality (TCP/XHTTP/gRPC), а UDP Hysteria2 ниже
            LIVE_BY_COUNTRY[cc].sort(
                key=lambda n: (
                    0 if (n.get("protocol") == "vless" and (n.get("cfg") or {}).get("security") == "reality") else (1 if n.get("protocol") in ("vless", "trojan") else 2),
                    -calc_node_score(n),
                    -float(n.get("speedMbps", 0) or 0),
                )
            )

    payload, country_order = save_snapshot()
    all_live = [n for arr in LIVE_BY_COUNTRY.values() for n in arr]
    all_live.sort(key=lambda x: (-calc_node_score(x), -float(x.get("speedMbps", 0) or 0), int(x.get("rttMs", 9999) or 9999)))
    elapsed = round(time.monotonic() - t_start, 1)

    if payload and payload.get("totalLive", 0) >= 10:
        ok_cf = upload_to_cloudflare_via_proxy(payload, all_live, force=True)
        print(f"[MERGE ГОТОВ за {elapsed}с] В базе {payload['totalLive']} серв. ({len(payload['countries'])} стран), RU-БС: {len(WHITELIST_RU_POOL)}, Cloudflare: {ok_cf}")
        country_lines = []
        for cc in country_order:
            arr_c = payload["countries"].get(cc, [])
            if not arr_c:
                continue
            top_c = arr_c[0]
            ctags = []
            if any(x.get("geminiOk") for x in arr_c):
                ctags.append("Gemini")
            if any(x.get("ytNoAdsOk") for x in arr_c):
                ctags.append("YT без рекламы")
            ct_str = f" · {', '.join(ctags)}" if ctags else ""
            up_s = float(top_c.get("uploadMbps", 0) or 0)
            spd_str = f"{top_c.get('speedMbps', 0)}/{up_s}" if up_s > 0 else f"{top_c.get('speedMbps', 0)}"
            ping_show = top_c.get("tcpPingMs") or top_c.get("rttMs", 0)
            country_lines.append(
                f"{cflag(cc)} <b>{cname(cc).split(' (')[0]}</b>: {len(arr_c)} шт. (до {spd_str} Мбит/с, {ping_show} мс{ct_str})"
            )
        gem_cnt = len((payload.get("tasks") or {}).get("ai_gemini") or [])
        yt_cnt = len((payload.get("tasks") or {}).get("youtube_noads") or [])
        report_to_admin_bot(
            f"<b>☁️ GitHub 6-Шард Кластер (1 Гбит/с • {elapsed}с)</b>\n\n"
            f"• Склеено с шардов: <b>{total_raw_nodes}</b> → в базе: <b>{payload['totalLive']}</b> серв. ({len(payload['countries'])} стран)\n"
            f"• RU-мостов БС: <b>{len(payload.get('whitelist', []))}</b> | AI: <b>{gem_cnt}</b> | YT-NoAds: <b>{yt_cnt}</b>\n"
            f"• Cloudflare: <b>{'OK' if ok_cf else 'Ошибка'}</b>\n\n"
            f"<blockquote>" + "\n".join(country_lines[:45]) + "</blockquote>",
            new_msg=True,
            sync=True,
        )
    else:
        print(f"[MERGE SKIP] Слишком мало узлов ({payload.get('totalLive', 0) if payload else 0}) — оставляю прошлый пул.")



def run_cloud_sniper():
    """90-секундный Снайпер топ-лидеров (каждые 15 мин): проверяет топ-3 каждой страны из кэша, мгновенно меняет просевшего #1 на живого #2."""
    t_start = time.monotonic()
    ensure_xray()
    ensure_singbox()
    detect_local_public_ip()

    prev_live = load_prev_nodes()
    if not prev_live:
        print("[SNIPER] Кэш пуст — ждём первого полного 6-шардового прогона.")
        return

    # Берём топ-3 по каждой стране (до 105 узлов), чтобы всегда был живой резерв #2/#3
    by_cc = {}
    for n in prev_live:
        cc = str(n.get("countryCode", "UN")).upper()
        if cc in ("UN", "RU", "BY"):
            continue
        by_cc.setdefault(cc, []).append(n)
    targets = []
    for cc, arr in by_cc.items():
        arr.sort(key=lambda x: (-calc_node_score(x), -float(x.get("speedMbps", 0) or 0)))
        targets.extend(arr[:3])
    targets = targets[:110]
    print(f"[SNIPER] Быстрая проверка {len(targets)} топ-лидеров и резервов ({len(by_cc)} стран)...")

    alive_cnt = 0
    dead_cnt = 0
    with concurrent.futures.ThreadPoolExecutor(max_workers=28) as ex:
        for nd, ok in ex.map(lambda x: (x, soft_reverify_saved_node(x)), targets):
            if ok:
                alive_cnt += 1
                with STATE_LOCK:
                    _add_live_node_locked(nd, allow_lower_speed=True)
            else:
                dead_cnt += 1

    # Подтягиваем сохранённые RU-мосты БС из verified_pools.json без потери
    try:
        if os.path.exists(OUT_JSON):
            with open(OUT_JSON, "r", encoding="utf-8") as vf:
                old_wl = json.load(vf).get("whitelist") or []
            with STATE_LOCK:
                WHITELIST_RU_POOL[:] = old_wl[:40]
    except Exception:
        pass

    # Быстрый гигабитный соло-перезамер топ-15 главных стран
    bench_top_leaders_solo(18, gigabit_mode=True)
    with STATE_LOCK:
        for cc in list(LIVE_BY_COUNTRY.keys()):
            if cc in YT_NOADS_COUNTRIES:
                continue
            arr = LIVE_BY_COUNTRY[cc]
            elite_30 = [n for n in arr if float(n.get("speedMbps", 0) or 0) >= 30.0]
            if len(elite_30) >= 2:
                LIVE_BY_COUNTRY[cc] = elite_30
    payload, _ = save_snapshot()
    if payload:
        payload["source"] = "github_checker"
    all_live = [n for arr in LIVE_BY_COUNTRY.values() for n in arr]
    elapsed = round(time.monotonic() - t_start, 1)
    if payload and payload.get("totalLive", 0) >= 15:
        ok_cf = upload_to_cloudflare_via_proxy(payload, all_live, force=True)
        print(f"[SNIPER ГОТОВ за {elapsed}с] Живых: {alive_cnt}, выкинуто просевших: {dead_cnt} | В базе: {payload['totalLive']} ({len(payload['countries'])} стран) | CF={ok_cf}")
    else:
        print(f"[SNIPER SKIP за {elapsed}с] Мало живых ({alive_cnt}) — оставляю прошлую базу.")

if __name__ == "__main__":
    if "--shard" in sys.argv:
        idx_pos = sys.argv.index("--shard")
        s_idx = int(sys.argv[idx_pos + 1])
        s_tot = int(sys.argv[sys.argv.index("--shards") + 1]) if "--shards" in sys.argv else 6
        o_dir = sys.argv[sys.argv.index("--out") + 1] if "--out" in sys.argv else "shard_out"
        run_cloud_shard(s_idx, s_tot, o_dir)
        sys.exit(0)
    if "--sniper" in sys.argv:
        run_cloud_sniper()
        sys.exit(0)
    if "--merge" in sys.argv:
        m_dir = sys.argv[sys.argv.index("--merge") + 1]
        run_cloud_merge(m_dir)
        sys.exit(0)
    print(f"Рабочая папка: {DATA_DIR} | Потоки: TCP={TCP_WORKERS}, Xray={XRAY_WORKERS} | Источников: {len(SOURCES)}")
    single_run = "--once" in sys.argv
    round_num = 1
    while True:
        try:
            reset_round_state(round_num)
            run_round(round_num)
        except KeyboardInterrupt:
            print("\nОстановлено пользователем.")
            break
        except Exception as e:
            import traceback
            print("\n[ОШИБКА РАУНДА]:", e)
            traceback.print_exc()
        if single_run:
            break
        round_num += 1
        print(f"\n>>> Пауза 45 секунд перед раундом #{round_num} (очистка TCP-портов Windows)...\n")
        time.sleep(45)
    if single_run:
        input("\nНажми Enter, чтобы закрыть окно...")
