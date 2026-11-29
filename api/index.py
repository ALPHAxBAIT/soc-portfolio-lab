import asyncio
import email
from email import policy
import hashlib
import hmac
import secrets
import json
import os
import re
import time
from typing import Any, Dict, List, Literal, Optional
from urllib.parse import urlparse

from bs4 import BeautifulSoup
import dns.resolver
from dotenv import load_dotenv
from fastapi import FastAPI, HTTPException, Request
from fastapi.middleware.cors import CORSMiddleware
from google import genai
from google.genai import types
import httpx
from pydantic import BaseModel, Field

load_dotenv()

app = FastAPI(title="PJ Manuel — SOC Triage & Vulnerability Engine", version="1.0.0")

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_methods=["*"],
    allow_headers=["*"],
)

 # In-Memory Sliding Window Rate Limiter (20 requests / 10 mins per IP)
RATE_LIMIT_STORE: Dict[str, List[float]] = {}
RATE_LIMIT_MAX = 20
RATE_LIMIT_WINDOW = 600


def enforce_rate_limit(request: Request) -> None:
    forwarded = request.headers.get("x-forwarded-for")
    client_ip = forwarded.split(",")[0].strip() if forwarded else (request.client.host if request.client else "local")
    now = time.time()
    timestamps = [t for t in RATE_LIMIT_STORE.get(client_ip, []) if now - t < RATE_LIMIT_WINDOW]
    if len(timestamps) >= RATE_LIMIT_MAX:
        raise HTTPException(status_code=429, detail="Rate limit exceeded. Try again in a few minutes.")
    timestamps.append(now)
    RATE_LIMIT_STORE[client_ip] = timestamps


 # Helpers: IOC Defanging & Gemini Client
def defang(indicator: str) -> str:
    return (
        indicator.replace("http://", "hxxp://")
        .replace("https://", "hxxps://")
        .replace(".", "[.]")
    )


def get_gemini_client() -> Optional[genai.Client]:
    api_key = os.getenv("GEMINI_API_KEY", "").strip()
    if not api_key:
        return None
    return genai.Client(api_key=api_key)


 # Schemas
class PhishingRequest(BaseModel):
    mode: Literal["email", "url", "sms"] = "email"
    content: str = Field(..., min_length=4, max_length=25000)


class VulnRequest(BaseModel):
    mode: Literal["dependencies", "dockerfile"] = "dependencies"
    ecosystem: Literal["PyPI", "npm"] = "PyPI"
    content: str = Field(..., min_length=4, max_length=25000)


 # Health Check
@app.get("/api/health")
async def health() -> Dict[str, Any]:
    return {
        "status": "operational",
        "ai_engine": "gemini-2.5-flash" if os.getenv("GEMINI_API_KEY") else "deterministic-fallback",
        "feeds": ["OSV.dev", "abuse.ch URLhaus", "DNS/SPF/DKIM"],
    }


 # ENDPOINT 1: AI Phishing & IOC Triage Scanner
SUSPICIOUS_TLDS = {".xyz", ".top", ".zip", ".click", ".gq", ".tk", ".ml", ".work", ".support", ".cam"}
URGENCY_PATTERNS = [
    r"verify your account",
    r"suspended within 24 hours",
    r"urgent action required",
    r"unusual sign-in",
    r"password expir",
    r"wire transfer",
    r"mfa reset",
    r"confirm your identity",
]


def extract_email_signals(raw_text: str, mode: str) -> Dict[str, Any]:
    signals: Dict[str, Any] = {
        "headers": {},
        "auth_anomalies": [],
        "urls": [],
        "domains": [],
        "heuristic_flags": [],
        "base_score": 10,
    }

    body_text = raw_text

    if mode == "email":
        msg = email.message_from_string(raw_text, policy=policy.default)
        from_hdr = str(msg.get("From", ""))
        reply_to = str(msg.get("Reply-To", ""))
        return_path = str(msg.get("Return-Path", ""))
        auth_results = str(msg.get("Authentication-Results", ""))
        spf_hdr = str(msg.get("Received-SPF", ""))

        signals["headers"] = {
            "from": from_hdr or "N/A",
            "reply_to": reply_to or "N/A",
            "return_path": return_path or "N/A",
            "authentication_results": auth_results or spf_hdr or "Not present",
        }

        from_domain = re.search(r"@([A-Za-z0-9.-]+)", from_hdr)
        reply_domain = re.search(r"@([A-Za-z0-9.-]+)", reply_to)
        rp_domain = re.search(r"@([A-Za-z0-9.-]+)", return_path)

        if from_domain and reply_domain and from_domain.group(1).lower() != reply_domain.group(1).lower():
            signals["auth_anomalies"].append(
                f"Sender mismatch: From ({from_domain.group(1)}) != Reply-To ({reply_domain.group(1)})"
            )
            signals["base_score"] += 25

        if from_domain and rp_domain and from_domain.group(1).lower() != rp_domain.group(1).lower():
            signals["auth_anomalies"].append(
                f"Envelope mismatch: From ({from_domain.group(1)}) != Return-Path ({rp_domain.group(1)})"
            )
            signals["base_score"] += 20

        combined_auth = f"{auth_results} {spf_hdr}".lower()
        if "spf=fail" in combined_auth or "spf=softfail" in combined_auth:
            signals["auth_anomalies"].append("SPF validation failed")
            signals["base_score"] += 25
        if "dkim=fail" in combined_auth:
            signals["auth_anomalies"].append("DKIM signature verification failed")
            signals["base_score"] += 25
        if "dmarc=fail" in combined_auth:
            signals["auth_anomalies"].append("DMARC policy check failed")
            signals["base_score"] += 25

        if msg.is_multipart():
            parts = []
            for part in msg.walk():
                if part.get_content_type() in ("text/plain", "text/html"):
                    try:
                        parts.append(part.get_content())
                    except Exception:
                        pass
            body_text = "\n".join(parts) or raw_text
        else:
            try:
                body_text = msg.get_content() or raw_text
            except Exception:
                body_text = raw_text

    # Extract URLs from raw text + HTML anchors
    found_urls = set(re.findall(r"https?://[^\s<>\"')]+", body_text, flags=re.IGNORECASE))
    if "<a " in body_text.lower():
        soup = BeautifulSoup(body_text, "html.parser")
        for a in soup.find_all("a", href=True):
            href = a["href"].strip()
            if href.startswith(("http://", "https://")):
                found_urls.add(href)
                anchor_txt = a.get_text(strip=True)
                if anchor_txt.startswith(("http://", "https://")) and urlparse(anchor_txt).netloc != urlparse(href).netloc:
                    signals["heuristic_flags"].append(
                        f"Deceptive hyperlink: visible text '{defang(anchor_txt)}' points to '{defang(href)}'"
                    )
                    signals["base_score"] += 30

    domains = set()
    for u in found_urls:
        parsed = urlparse(u)
        host = parsed.hostname or ""
        if not host:
            continue
        domains.add(host)
        if host.startswith("xn--") or ".xn--" in host:
            signals["heuristic_flags"].append(f"IDN Punycode homoglyph domain detected: {defang(host)}")
            signals["base_score"] += 35
        if re.match(r"^\d{1,3}(\.\d{1,3}){3}$", host):
            signals["heuristic_flags"].append(f"Raw IP-literal URL used instead of domain: {defang(host)}")
            signals["base_score"] += 30
        if any(host.endswith(tld) for tld in SUSPICIOUS_TLDS):
            signals["heuristic_flags"].append(f"High-abuse TLD observed on domain: {defang(host)}")
            signals["base_score"] += 15
        if host.count(".") >= 3:
            signals["heuristic_flags"].append(f"Deep subdomain nesting ({host.count('.') + 1} labels): {defang(host)}")
            signals["base_score"] += 12

    lower_body = body_text.lower()
    matched_lures = [pat for pat in URGENCY_PATTERNS if re.search(pat, lower_body)]
    if matched_lures:
        signals["heuristic_flags"].append(f"Social engineering urgency/credential lures matched ({len(matched_lures)} patterns)")
        signals["base_score"] += min(25, len(matched_lures) * 8)

    signals["urls"] = sorted(found_urls)[:10]
    signals["domains"] = sorted(domains)[:10]
    signals["base_score"] = min(98, signals["base_score"])
    return signals


async def check_urlhaus_and_dns(urls: List[str], domains: List[str]) -> List[Dict[str, str]]:
    intel_hits: List[Dict[str, str]] = []
    async with httpx.AsyncClient(timeout=4.5) as client:
        for u in urls[:4]:
            try:
                resp = await client.post("https://urlhaus-api.abuse.ch/v1/url/", data={"url": u})
                if resp.status_code == 200:
                    data = resp.json()
                    if data.get("query_status") == "ok":
                        intel_hits.append(
                            {
                                "indicator": defang(u),
                                "source": "abuse.ch URLhaus",
                                "status": f"LISTED ({data.get('threat', 'malware_download')})",
                            }
                        )
            except Exception:
                pass

    for d in domains[:4]:
        try:
            answers = dns.resolver.resolve(d, "A", lifetime=2.0)
            ips = [r.to_text() for r in answers]
            intel_hits.append({"indicator": defang(d), "source": "DNS A-Record", "status": f"Resolves to {', '.join(ips[:2])}"})
        except Exception:
            intel_hits.append({"indicator": defang(d), "source": "DNS A-Record", "status": "NXDOMAIN / Unresolved"})

    return intel_hits


@app.post("/api/scan/phishing")
async def scan_phishing(payload: PhishingRequest, request: Request) -> Dict[str, Any]:
    enforce_rate_limit(request)
    start = time.perf_counter()

    signals = extract_email_signals(payload.content, payload.mode)
    intel_hits = await check_urlhaus_and_dns(signals["urls"], signals["domains"])

    if any("LISTED" in h["status"] for h in intel_hits):
        signals["base_score"] = max(signals["base_score"], 95)

    defanged_iocs = [
        {"type": "URL", "value": defang(u)} for u in signals["urls"]
    ] + [
        {"type": "Domain", "value": defang(d)} for d in signals["domains"]
    ]

    client = get_gemini_client()
    ai_analysis: Optional[Dict[str, Any]] = None

    if client:
        prompt = f"""
You are a Tier-2 SOC Analyst triaging a potential {payload.mode.upper()} phishing submission.
Analyze the deterministic technical signals and raw artifact below. Return ONLY valid JSON matching the requested schema.

Deterministic Signals:
{json.dumps({k: v for k, v in signals.items() if k != "urls"}, indent=2)}

Threat Intel & DNS Lookups:
{json.dumps(intel_hits, indent=2)}

Artifact Content (truncated to 4000 chars):
{payload.content[:4000]}
"""
        try:
            response = client.models.generate_content(
                model=os.getenv("GEMINI_MODEL", "gemini-2.5-flash"),
                contents=prompt,
                config=types.GenerateContentConfig(
                    response_mime_type="application/json",
                    response_schema={
                        "type": "OBJECT",
                        "properties": {
                            "verdict": {"type": "STRING", "enum": ["MALICIOUS", "SUSPICIOUS", "SAFE"]},
                            "risk_score": {"type": "INTEGER"},
                            "summary": {"type": "STRING"},
                            "mitre_techniques": {"type": "ARRAY", "items": {"type": "STRING"}},
                            "reasoning": {"type": "ARRAY", "items": {"type": "STRING"}},
                            "playbook_actions": {"type": "ARRAY", "items": {"type": "STRING"}},
                        },
                        "required": ["verdict", "risk_score", "summary", "mitre_techniques", "reasoning", "playbook_actions"],
                    },
                    temperature=0.1,
                ),
            )
            ai_analysis = json.loads(response.text)
        except Exception:
            ai_analysis = None

    if not ai_analysis:
        score = signals["base_score"]
        verdict = "MALICIOUS" if score >= 70 else ("SUSPICIOUS" if score >= 35 else "SAFE")
        mitre = ["T1566.002 - Spearphishing Link"] if signals["urls"] else ["T1566 - Phishing"]
        if any("Punycode" in f for f in signals["heuristic_flags"]):
            mitre.append("T1036.005 - Masquerading: Match Legitimate Name")
        reasons = signals["auth_anomalies"] + signals["heuristic_flags"]
        if not reasons:
            reasons = ["No SPF/DKIM mismatches, punycode domains, or urgency lures detected in deterministic pass."]
        ai_analysis = {
            "verdict": verdict,
            "risk_score": score,
            "summary": f"Deterministic triage scored artifact at {score}/100 ({verdict}) based on header authentication and URL/domain telemetry.",
            "mitre_techniques": mitre,
            "reasoning": reasons,
            "playbook_actions": [
                "Block extracted domains/URLs at Secure Email Gateway (SEG) and DNS sinkhole." if score >= 35 else "No containment required; log benign verdict.",
                "Search SIEM mail logs for additional recipients matching sender or subject.",
                "Revoke active OAuth/session tokens if any user clicked the embedded URL.",
            ],
        }

    latency_ms = round((time.perf_counter() - start) * 1000, 1)
    return {
        "verdict": ai_analysis["verdict"],
        "risk_score": ai_analysis["risk_score"],
        "summary": ai_analysis["summary"],
        "mitre_techniques": ai_analysis["mitre_techniques"],
        "reasoning": ai_analysis["reasoning"],
        "playbook_actions": ai_analysis["playbook_actions"],
        "headers": signals["headers"],
        "iocs": defanged_iocs,
        "intel_hits": intel_hits,
        "telemetry": {
            "latency_ms": latency_ms,
            "engine": "Hybrid Deterministic + Gemini 2.5 Flash" if client else "Deterministic Engine (Set GEMINI_API_KEY for LLM synthesis)",
        },
    }


 # ENDPOINT 2: AI Vulnerability & Misconfiguration Scanner
def parse_dependencies(content: str, ecosystem: str) -> List[Dict[str, str]]:
    packages: List[Dict[str, str]] = []
    if ecosystem == "PyPI":
        for raw_line in content.splitlines():
            line = raw_line.strip()
            if not line or line.startswith("#"):
                continue
            m = re.match(r"^([A-Za-z0-9_.-]+)\s*(?:==|>=|~=)\s*([A-Za-z0-9._-]+)", line)
            if m:
                packages.append({"name": m.group(1), "version": m.group(2), "ecosystem": "PyPI"})
    else:
        try:
            data = json.loads(content)
            deps = {**data.get("dependencies", {}), **data.get("devDependencies", {})}
            for pkg_name, ver in deps.items():
                clean_ver = re.sub(r"^[\^~>=<]+", "", str(ver)).strip()
                if clean_ver:
                    packages.append({"name": pkg_name, "version": clean_ver, "ecosystem": "npm"})
        except Exception:
            for line in content.splitlines():
                m = re.match(r'^\s*"([^"]+)"\s*:\s*"[\^~]?([^"]+)"', line)
                if m:
                    packages.append({"name": m.group(1), "version": m.group(2), "ecosystem": "npm"})
    return packages[:25]


async def query_osv_batch(packages: List[Dict[str, str]]) -> List[Dict[str, Any]]:
    if not packages:
        return []
    queries = [
        {"package": {"name": p["name"], "ecosystem": p["ecosystem"]}, "version": p["version"]}
        for p in packages
    ]
    findings: List[Dict[str, Any]] = []
    async with httpx.AsyncClient(timeout=8.0) as client:
        resp = await client.post("https://api.osv.dev/v1/querybatch", json={"queries": queries})
        if resp.status_code != 200:
            return []
        results = resp.json().get("results", [])

        vuln_tasks = []
        meta_map: List[Dict[str, str]] = []
        for pkg, res in zip(packages, results):
            for v in res.get("vulns", [])[:2]:
                vid = v.get("id")
                if vid and len(vuln_tasks) < 10:
                    meta_map.append({"package": pkg["name"], "installed_version": pkg["version"], "id": vid})
                    vuln_tasks.append(client.get(f"https://api.osv.dev/v1/vulns/{vid}"))

        responses = await asyncio.gather(*vuln_tasks, return_exceptions=True)
        for meta, v_resp in zip(meta_map, responses):
            if isinstance(v_resp, Exception) or v_resp.status_code != 200:
                continue
            vdata = v_resp.json()
            aliases = vdata.get("aliases", [])
            cve_id = next((a for a in aliases if a.startswith("CVE-")), meta["id"])
            fixed_version = "Latest patched release"
            for aff in vdata.get("affected", []):
                for rng in aff.get("ranges", []):
                    for ev in rng.get("events", []):
                        if "fixed" in ev:
                            fixed_version = ev["fixed"]
                            break
            db_sev = (vdata.get("database_specific") or {}).get("severity", "HIGH")
            findings.append(
                {
                    "package": meta["package"],
                    "installed_version": meta["installed_version"],
                    "vuln_id": cve_id,
                    "advisory_id": meta["id"],
                    "severity": str(db_sev).upper(),
                    "summary": vdata.get("summary") or vdata.get("details", "")[:220],
                    "fixed_version": fixed_version,
                }
            )
    return findings


DOCKERFILE_RULES = [
    (
        r"(?i)^FROM\s+\S+:latest\b",
        "Unpinned ':latest' Base Image Tag",
        "MEDIUM",
        "Pin base images to an immutable digest or explicit minor version to prevent supply-chain drift.",
    ),
    (
        r"(?i)^USER\s+root\b",
        "Container Executes as Privileged Root User",
        "HIGH",
        "Create and switch to a non-root user (e.g., 'USER appuser') to enforce least privilege.",
    ),
    (
        r"(?i)(API_KEY|SECRET|PASSWORD|TOKEN)\s*=\s*['\"]?[A-Za-z0-9_\-]{12,}",
        "Hardcoded Secret or Credential in Image Layer",
        "CRITICAL",
        "Remove secrets from Dockerfile/ENV instructions and inject them via runtime secret managers.",
    ),
    (
        r"(?i)(md5|sha1|des|rc4)",
        "Deprecated Weak Cryptographic Primitive Referenced",
        "HIGH",
        "Replace broken algorithms (MD5/SHA-1/RC4) with SHA-256/SHA-3 or AES-256-GCM.",
    ),
    (
        r"(?i)curl\s+.*\|\s*(sh|bash)",
        "Unverified Remote Script Execution via Pipe-to-Shell",
        "HIGH",
        "Download artifacts explicitly, verify SHA-256 checksums, and execute deterministically.",
    ),
]


def audit_dockerfile_static(content: str) -> List[Dict[str, Any]]:
    findings: List[Dict[str, Any]] = []
    lines = content.splitlines()
    for idx, line in enumerate(lines, start=1):
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        for pattern, title, severity, fix in DOCKERFILE_RULES:
            if re.search(pattern, stripped):
                findings.append(
                    {
                        "package": f"Line {idx}",
                        "installed_version": stripped[:60],
                        "vuln_id": "IAC-MISCONFIG",
                        "advisory_id": f"RULE-{len(findings)+1:02d}",
                        "severity": severity,
                        "summary": title,
                        "fixed_version": fix,
                    }
                )
    if not any(re.match(r"(?i)^USER\s+(?!root\b)\S+", l.strip()) for l in lines):
        findings.append(
            {
                "package": "Container Policy",
                "installed_version": "Missing non-root USER",
                "vuln_id": "CIS-DOCKER-4.1",
                "advisory_id": "RULE-USER",
                "severity": "MEDIUM",
                "summary": "No non-root USER directive found; container defaults to root privileges.",
                "fixed_version": "Add 'RUN useradd -m appuser && USER appuser' before CMD/ENTRYPOINT.",
            }
        )
    return findings


@app.post("/api/scan/vuln")
async def scan_vuln(payload: VulnRequest, request: Request) -> Dict[str, Any]:
    enforce_rate_limit(request)
    start = time.perf_counter()

    if payload.mode == "dependencies":
        parsed_pkgs = parse_dependencies(payload.content, payload.ecosystem)
        if not parsed_pkgs:
            raise HTTPException(status_code=400, detail="No pinned packages found. Use format 'package==version' or valid package.json.")
        findings = await query_osv_batch(parsed_pkgs)
        scanned_count = len(parsed_pkgs)
    else:
        findings = audit_dockerfile_static(payload.content)
        scanned_count = len([l for l in payload.content.splitlines() if l.strip() and not l.strip().startswith("#")])

    crit_high = sum(1 for f in findings if f["severity"] in ("CRITICAL", "HIGH"))
    risk_score = min(98, 12 + crit_high * 24 + (len(findings) - crit_high) * 10) if findings else 5

    client = get_gemini_client()
    ai_summary: Optional[Dict[str, Any]] = None

    if client:
        prompt = f"""
You are a Vulnerability Management & AppSec Analyst. Review the deterministic scan findings below and provide prioritized remediation guidance.
Return ONLY valid JSON matching the schema.

Mode: {payload.mode} ({payload.ecosystem})
Findings:
{json.dumps(findings, indent=2)}

Input Snippet:
{payload.content[:3000]}
"""
        try:
            resp = client.models.generate_content(
                model=os.getenv("GEMINI_MODEL", "gemini-2.5-flash"),
                contents=prompt,
                config=types.GenerateContentConfig(
                    response_mime_type="application/json",
                    response_schema={
                        "type": "OBJECT",
                        "properties": {
                            "executive_summary": {"type": "STRING"},
                            "remediation_steps": {"type": "ARRAY", "items": {"type": "STRING"}},
                            "patch_command": {"type": "STRING"},
                        },
                        "required": ["executive_summary", "remediation_steps", "patch_command"],
                    },
                    temperature=0.1,
                ),
            )
            ai_summary = json.loads(resp.text)
        except Exception:
            ai_summary = None

    if not ai_summary:
        if payload.mode == "dependencies" and findings:
            upgrades = " ".join(f"{f['package']}>={f['fixed_version']}" for f in findings if f["fixed_version"] != "Latest patched release")
            cmd = f"pip install --upgrade {upgrades}" if payload.ecosystem == "PyPI" and upgrades else "npm audit fix"
        elif payload.mode == "dockerfile":
            cmd = "USER appuser  # Enforce non-root execution & move secrets to runtime ENV"
        else:
            cmd = "# No vulnerable packages matched in OSV.dev"

        ai_summary = {
            "executive_summary": f"Audited {scanned_count} items and identified {len(findings)} security issue(s) ({crit_high} Critical/High).",
            "remediation_steps": [
                f"Upgrade {f['package']} ({f['installed_version']}) to {f['fixed_version']} to resolve {f['vuln_id']}."
                for f in findings[:5]
            ]
            or ["All inspected dependencies matched clean baselines in OSV.dev."],
            "patch_command": cmd,
        }

    latency_ms = round((time.perf_counter() - start) * 1000, 1)
    return {
        "risk_score": risk_score,
        "scanned_count": scanned_count,
        "finding_count": len(findings),
        "findings": findings,
        "executive_summary": ai_summary["executive_summary"],
        "remediation_steps": ai_summary["remediation_steps"],
        "patch_command": ai_summary["patch_command"],
        "telemetry": {
            "latency_ms": latency_ms,
            "source": "OSV.dev Batch API + Gemini 2.5 Flash" if payload.mode == "dependencies" else "Static IaC Policy Engine + Gemini 2.5 Flash",
        },
    }
# ---------------------------------------------------------------------------
# ENDPOINT 3: Cryptographic Protocols & Hamming(7,4) Error-Correction Lab
# ---------------------------------------------------------------------------
class CryptoEccRequest(BaseModel):
    data_bits: str = Field(default="1011", pattern=r"^[01]{4}$")
    flip_bit_index: int = Field(default=0, ge=0, le=7)
    message: str = Field(
        default="SOC-ALERT-2026: Isolated host 10.24.18.9 after anomalous outbound TLS beacon.",
        min_length=1,
        max_length=2000,
    )
    tampered_message: Optional[str] = Field(default=None, max_length=2000)
    secret_key: str = Field(default="adu-soc-hmac-key-2026", min_length=4, max_length=128)


@app.post("/api/lab/crypto-ecc")
async def run_crypto_ecc_lab(payload: CryptoEccRequest, request: Request) -> Dict[str, Any]:
    enforce_rate_limit(request)
    start = time.perf_counter()

    # 1. Hamming(7,4) Encoding
    d = [int(b) for b in payload.data_bits]  # d1, d2, d3, d4
    p1 = d[0] ^ d[1] ^ d[3]
    p2 = d[0] ^ d[2] ^ d[3]
    p3 = d[1] ^ d[2] ^ d[3]
    encoded = [p1, p2, d[0], p3, d[1], d[2], d[3]]

    # 2. Optional Single-Bit Channel Noise Injection (1-indexed positions 1..7)
    received = encoded.copy()
    if 1 <= payload.flip_bit_index <= 7:
        received[payload.flip_bit_index - 1] ^= 1

    # 3. Syndrome Calculation (s3 s2 s1 in binary = error position)
    s1 = received[0] ^ received[2] ^ received[4] ^ received[6]
    s2 = received[1] ^ received[2] ^ received[5] ^ received[6]
    s3 = received[3] ^ received[4] ^ received[5] ^ received[6]
    error_pos = (s3 << 2) | (s2 << 1) | s1

    corrected = received.copy()
    if 1 <= error_pos <= 7:
        corrected[error_pos - 1] ^= 1

    recovered_bits = f"{corrected[2]}{corrected[4]}{corrected[5]}{corrected[6]}"

    # 4. SHA-256 & HMAC-SHA256 Integrity Verification
    key_bytes = payload.secret_key.encode("utf-8")
    orig_bytes = payload.message.encode("utf-8")
    sha256_digest = hashlib.sha256(orig_bytes).hexdigest()
    hmac_tag = hmac.new(key_bytes, orig_bytes, hashlib.sha256).hexdigest()

    candidate_msg = payload.tampered_message if payload.tampered_message is not None else payload.message
    candidate_bytes = candidate_msg.encode("utf-8")
    candidate_sha256 = hashlib.sha256(candidate_bytes).hexdigest()
    candidate_hmac = hmac.new(key_bytes, candidate_bytes, hashlib.sha256).hexdigest()
    mac_valid = hmac.compare_digest(hmac_tag, candidate_hmac)

    latency_ms = round((time.perf_counter() - start) * 1000, 2)
    return {
        "hamming": {
            "input_nibble": payload.data_bits,
            "bit_labels": ["p1", "p2", "d1", "p3", "d2", "d3", "d4"],
            "encoded_bits": encoded,
            "received_bits": received,
            "flipped_position": payload.flip_bit_index,
            "syndrome_bits": f"{s3}{s2}{s1}",
            "detected_error_position": error_pos,
            "corrected_bits": corrected,
            "recovered_nibble": recovered_bits,
            "recovery_success": recovered_bits == payload.data_bits,
        },
        "crypto": {
            "sha256_original": sha256_digest,
            "hmac_sha256_tag": hmac_tag,
            "candidate_sha256": candidate_sha256,
            "candidate_hmac": candidate_hmac,
            "integrity_verified": mac_valid,
            "nonce_sample_hex": secrets.token_hex(12),
        },
        "protocols": [
            {
                "layer": "Symmetric AEAD",
                "primitive": "AES-256-GCM / ChaCha20-Poly1305",
                "security_goal": "Confidentiality + Authenticity (IND-CCA2)",
                "soc_relevance": "Protects telemetry at rest and in transit with hardware-accelerated authenticated tags.",
            },
            {
                "layer": "Asymmetric Key Exchange",
                "primitive": "ECDHE (Curve25519) vs. RSA-2048",
                "security_goal": "Forward Secrecy & Ephemeral Key Agreement",
                "soc_relevance": "Curve25519 provides 128-bit security with 32-byte keys and constant-time resistance to side channels.",
            },
            {
                "layer": "Transport & Network",
                "primitive": "TLS 1.3 & IPsec (ESP + IKEv2)",
                "security_goal": "Channel Encryption & Anti-Replay Protection",
                "soc_relevance": "Eliminates legacy RSA static key transport, SHA-1, and CBC padding-oracle suites.",
            },
            {
                "layer": "Message Authentication",
                "primitive": "HMAC-SHA256",
                "security_goal": "Cryptographic Integrity & Sender Authenticity",
                "soc_relevance": "Detects single-bit log tampering in SIEM pipelines where raw hashes alone fail.",
            },
        ],
        "telemetry": {
            "latency_ms": latency_ms,
            "engine": "Python Standard Crypto + Hamming(7,4) Syndrome Engine",
        },
    }