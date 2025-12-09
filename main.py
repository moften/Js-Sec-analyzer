#!/usr/bin/env python3
# -*- coding: utf-8 -*-


import argparse
import subprocess
import json
import re
import requests
from tqdm import tqdm
from colorama import init, Fore, Style
from pathlib import Path
from urllib.parse import urljoin, urlparse
from pathlib import PurePosixPath

# init colorama
init(autoreset=True)

BANNER = r""" ... 
       ░▒▓█▓▒░░▒▓███████▓▒░░▒▓██████▓▒░░▒▓███████▓▒░░▒▓█▓▒░▒▓███████▓▒░▒▓████████▓▒░ 
       ░▒▓█▓▒░▒▓█▓▒░      ░▒▓█▓▒░░▒▓█▓▒░▒▓█▓▒░░▒▓█▓▒░▒▓█▓▒░▒▓█▓▒░░▒▓█▓▒░ ░▒▓█▓▒░     
       ░▒▓█▓▒░▒▓█▓▒░      ░▒▓█▓▒░      ░▒▓█▓▒░░▒▓█▓▒░▒▓█▓▒░▒▓█▓▒░░▒▓█▓▒░ ░▒▓█▓▒░     
       ░▒▓█▓▒░░▒▓██████▓▒░░▒▓█▓▒░      ░▒▓███████▓▒░░▒▓█▓▒░▒▓███████▓▒░  ░▒▓█▓▒░     
░▒▓█▓▒░░▒▓█▓▒░      ░▒▓█▓▒░▒▓█▓▒░      ░▒▓█▓▒░░▒▓█▓▒░▒▓█▓▒░▒▓█▓▒░        ░▒▓█▓▒░     
░▒▓█▓▒░░▒▓█▓▒░      ░▒▓█▓▒░▒▓█▓▒░░▒▓█▓▒░▒▓█▓▒░░▒▓█▓▒░▒▓█▓▒░▒▓█▓▒░        ░▒▓█▓▒░     
 ░▒▓██████▓▒░░▒▓███████▓▒░ ░▒▓██████▓▒░░▒▓█▓▒░░▒▓█▓▒░▒▓█▓▒░▒▓█▓▒░        ░▒▓█▓▒░     
                                                                                                                                                   
==========================================================      
Comprueba si existe errores con dependencias JS
Verificación de firmas y hashes en paquetes descargados
                m10sec@proton.me 
==========================================================  

"""
print(Fore.CYAN + BANNER + Style.RESET_ALL)
print(Fore.YELLOW + "[!] Katana optional. Aggressive JS/HTML scanning enabled by default." + Style.RESET_ALL)
print("    Katana: go install github.com/projectdiscovery/katana/cmd/katana@latest")
print("    Retire.js: npm install -g retire\n")


SIGN_PATH = Path("signatures.json")
if SIGN_PATH.exists():
    with open(SIGN_PATH, "r", encoding="utf-8") as fh:
        try:
            SIGNATURES = json.load(fh)
        except Exception:
            SIGNATURES = {}
else:
    SIGNATURES = {}

# API keys / secrets patterns
PATTERNS = {
    "Google reCAPTCHA": r"6[0-9A-Za-z_-]{39}",
    "AWS Access Key": r"AKIA[0-9A-Z]{16}",
    "Google API Key": r"AIza[0-9A-Za-z\-_]{35}",
    "Stripe Key": r"sk_live_[0-9a-zA-Z]{24}",
    "GitHub Token": r"gh[pousr]_[0-9a-zA-Z]{36}",
    "Slack Token": r"xox[baprs]-[0-9a-zA-Z]{10,48}"
}

def fetch_url(url, timeout=12):
    try:
        r = requests.get(url, timeout=timeout, headers={"User-Agent": "Mozilla/5.0"})
        if r.status_code == 200:
            return r.text
    except Exception:
        return ""
    return ""

def parse_script_tags(html, base_url):
    out = []
    for m in re.finditer(r'<script\b([^>]*)>', html, re.IGNORECASE | re.DOTALL):
        attrs = dict(re.findall(r'([a-zA-Z0-9_-]+)\s*=\s*[\'"]([^\'"]+)[\'"]', m.group(1)))
        src = attrs.get("src")
        if not src:
            continue
        full = urljoin(base_url, src)
        filename = PurePosixPath(urlparse(full).path).name
        # detect version in filename (jquery-3.6.0.min.js)
        mfn = re.search(r'([A-Za-z0-9_\-]+)[-\.]v?(\d+\.\d+(?:\.\d+)?)(?:\.min)?\.js$', filename)
        lib, ver = None, None
        if mfn:
            lib, ver = mfn.group(1), mfn.group(2)
        # cdnjs
        cdn = re.search(r'/ajax/libs/([^/]+)/([^/]+)/', full)
        if cdn:
            lib, ver = cdn.group(1), cdn.group(2)
        out.append({
            "src": full,
            "integrity": attrs.get("integrity"),
            "lib": lib,
            "version": ver
        })
    return out

def analyze_js(url, content):
    findings = {
        "url": url,
        "pattern_matches": [],
        "embedded_versions": []
    }
    # API key patterns
    for name, pat in PATTERNS.items():
        for m in re.finditer(pat, content):
            findings["pattern_matches"].append({"type": name, "match": m.group(0)})
    # heuristic: version: "x.y.z"
    for m in re.finditer(r'version[\'"]?\s*[:=]\s*[\'"]?(\d+\.\d+(\.\d+)?)[\'"]?', content, re.I):
        findings["embedded_versions"].append(m.group(1))
    # core-js
    if "core-js" in content:
        m = re.search(r'versions.*?version\s*[:=]\s*["\'](\d+\.\d+\.\d+)["\']', content, re.I|re.S)
        if m:
            findings["embedded_versions"].append("core-js " + m.group(1))
    return findings


def analyze_html(url, content):
    out = {"url": url, "recaptcha": [], "scripts": []}
    for m in re.finditer(PATTERNS["Google reCAPTCHA"], content):
        out["recaptcha"].append(m.group(0))
    for s in parse_script_tags(content, url):
        js_content = fetch_url(s["src"])
        js_info = analyze_js(s["src"], js_content) if js_content else {}
        s["js_findings"] = js_info
        out["scripts"].append(s)
    return out


def process_target(target):
    html = fetch_url(target)
    return {"html_findings": analyze_html(target, html)}

def main():
    p = argparse.ArgumentParser()
    p.add_argument("-u", "--url", required=True)
    args = p.parse_args()
    results = {args.url: process_target(args.url)}
    print(json.dumps(results, indent=2, ensure_ascii=False))

if __name__ == "__main__":
    main()