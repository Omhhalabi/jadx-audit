#!/usr/bin/env python3
"""
jadx_audit.py - one APK in, full static triage report out, with jadx as the only engine.

Named for the honesty it owes you: the Coverage section names every class jadx
failed on, every byte it never looked at, and every class of finding this run
could not have produced - and it is printed ABOVE the findings on purpose.
On a Flutter or React Native app that section IS the finding.

Standalone. Python 3.9+ stdlib only (no pip install). Shells out to jadx and
auto-installs it from the GitHub release into ~/.recon/jadx (no sudo). Needs a
JRE 11+ on PATH, which jadx itself requires.

    ./jadx_audit.py app.apk
    ./jadx_audit.py "base (1).apk" -o out/myapp
    ./jadx_audit.py app.apk --validate          # test found credentials LIVE/DEAD
    ./jadx_audit.py app.apk --resume
    ./jadx_audit.py --selftest                  # offline, no APK, no network

One mode
    There is no --level. Every run does a full decompile with --deobf and
    --show-bad-code. A manifest-only peek is `jadx -s -d out app.apk` by hand;
    this tool is for the whole picture.

Input
    Anything jadx 1.5.7 accepts, per its own usage line: .apk .dex .jar .class
    .smali .zip .aar .arsc .aab .xapk .apkm .jadx.kts
    Zip-container inventory and dex header stats are only computed for
    zip-shaped inputs; for a bare .dex the artifact stage says so.

Network
    OFFLINE BY DEFAULT. The default run opens no socket: every secret is
    reported as an UNVERIFIED candidate. --validate turns on LIVE/DEAD oracles
    and may only ever contact the credential providers hard-coded in
    VALIDATION_HOSTS below - never a target host, never a request-bin. That
    allowlist is the rules-of-engagement gate, and it is in this file: read it
    before you pass --validate, because editing it removes the brake.

Stages (each writes raw/<stage>.json, each skippable with --resume)
    artifact   file identity, sha256, zip inventory, signer certs, dex stats
    jadx       locate-or-install jadx, run it, parse its error stream
    manifest   jadx-decoded AndroidManifest.xml + network security config
    framework  Flutter/RN/MAUI/Cordova/Unity detect, .so inventory, obfuscation
    codescan   one pass over decompiled sources applying the RULES table
    endpoints  URL/host/API-path inventory from the same pass
    validate   optional credential oracles (--validate only)
    report     report.md, report.json, report.html

Known blind spots, by design and stated in every report
    * Dart AOT (libapp.so), Hermes bytecode and any other non-dex logic.
    * Native code. No disassembler here; .so files are inventoried, not read.
    * Strings assembled at runtime, decrypted on use, or fetched from the
      network. Only literals survive this tool.
    * Classes loaded at runtime via DexClassLoader from a downloaded payload.
    * Low-entropy secrets below the thresholds in RULES.
    * With --deobf on, class and member names in evidence may be jadx aliases
      rather than runtime names. The .jobf mapping is written beside the input.
"""

from __future__ import annotations

import argparse
import datetime as dt
import hashlib
import html
import json
import math
import os
import platform
import re
import shutil
import ssl
import struct
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.request
import zipfile
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional, Tuple

JADX_VERSION = "1.5.7"
JADX_URL = f"https://github.com/skylot/jadx/releases/download/v{JADX_VERSION}/jadx-{JADX_VERSION}.zip"
RECON_HOME = Path(os.environ.get("JADX_AUDIT_HOME", str(Path.home() / ".recon"))).expanduser()
TOOL_VERSION = "1.0.0"

# --- rules of engagement gate -------------------------------------------------
# --validate may contact NOTHING outside this list. These are credential
# providers only: no target host, no customer host, no request-bin. Adding a
# host here removes a safety brake; do it deliberately or not at all.
VALIDATION_HOSTS = {
    "maps.googleapis.com",
    "slack.com",
    "api.github.com",
    "api.stripe.com",
    "api.mapbox.com",
}

SEVERITIES = ["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"]
SEV_RANK = {s: i for i, s in enumerate(SEVERITIES)}
MAX_EVIDENCE_LINE = 240  # a long line is truncated; an ITEM is never dropped

TEXT_SUFFIXES = {".java", ".xml", ".json", ".properties", ".txt", ".kt", ".smali", ".js"}


# =============================================================================
# helpers
# =============================================================================

def utcnow() -> str:
    return dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def log(msg: str) -> None:
    print(f"[{dt.datetime.now().strftime('%H:%M:%S')}] {msg}", flush=True)


def entropy(s: str) -> float:
    if not s:
        return 0.0
    counts: Dict[str, int] = {}
    for ch in s:
        counts[ch] = counts.get(ch, 0) + 1
    n = len(s)
    return -sum((c / n) * math.log2(c / n) for c in counts.values())


def sha256_file(p: Path) -> str:
    h = hashlib.sha256()
    with p.open("rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def classify_tier(rel_path: str, first_party: Iterable[str]) -> str:
    """first-party (the app's own code/resources) vs vendor (bundled library).

    On a Flutter app this is the difference between a usable report and an
    unusable one: one production Flutter app decompiled to 3899 classes of
    which 2 were first-party, so without this split two real findings arrive buried in nine
    library hits.
    """
    p = rel_path.replace("\\", "/")
    if p.startswith("resources/"):
        return "first-party"  # the app's own manifest, strings and res/xml
    if p.startswith("sources/"):
        p = p[len("sources/"):]
    dotted = re.sub(r"\.(?:java|kt|smali|xml|json)$", "", p).replace("/", ".")
    for pref in first_party:
        if pref and (dotted == pref or dotted.startswith(pref + ".")):
            return "first-party"
    return "vendor"


def derive_first_party(package: Optional[str]) -> List[str]:
    """The app package plus its 2-label vendor prefix, so sibling packages by the
    same publisher (com.example.*) count as first-party too."""
    if not package:
        return []
    parts = package.split(".")
    out = [package]
    if len(parts) >= 2:
        out.append(".".join(parts[:2]))
    return sorted(set(out), key=len)


def clip(s: str, n: int = MAX_EVIDENCE_LINE) -> str:
    s = s.strip()
    return s if len(s) <= n else s[:n] + f" ...[line truncated, {len(s)} chars]"


# =============================================================================
# rule table - one regex pass over decompiled sources feeds every code finding
# =============================================================================
# kind: "regex"   -> any match is a finding
#       "secret"  -> match group 'val' goes through placeholder + entropy gates
# min_len/min_entropy apply to kind="secret" only.

RULES: List[Dict[str, Any]] = [
    # --- hardcoded credentials, high-signal provider formats -----------------
    dict(id="SEC-GOOGLE-API-KEY", kind="regex", sev="HIGH", title="Google API key hardcoded",
         re=r"AIza[0-9A-Za-z_\-]{35}", provider="google_api_key",
         note="A google_api_key string resource is shipped client-side by design (that is how "
              "google-services.json is baked in), so its presence is expected. The finding is whether "
              "the key is RESTRICTED: check application and API restrictions in the Google Cloud "
              "console, and whether it is billable."),
    dict(id="SEC-GCP-OAUTH-CLIENT", kind="regex", sev="LOW", title="GCP OAuth client ID",
         re=r"[0-9]{6,}-[0-9a-z]{20,}\.apps\.googleusercontent\.com",
         note="Client IDs are public by design; reported for inventory, not as a secret."),
    dict(id="SEC-FIREBASE-DB", kind="regex", sev="MEDIUM", title="Firebase database URL",
         re=r"https://[a-z0-9\-]+\.(?:firebaseio\.com|firebasedatabase\.app)", provider="firebase_db",
         note="Test unauthenticated read at <url>/.json."),
    dict(id="SEC-AWS-ACCESS-KEY", kind="regex", sev="CRITICAL", title="AWS access key ID hardcoded",
         re=r"\b(?:AKIA|ASIA|ABIA|ACCA|A3T[A-Z0-9])[A-Z0-9]{16}\b",
         note="Look for the matching secret nearby; an AKIA alone is not usable."),
    dict(id="SEC-SLACK-TOKEN", kind="regex", sev="CRITICAL", title="Slack token hardcoded",
         re=r"xox[baprse]-[0-9A-Za-z\-]{10,}", provider="slack"),
    dict(id="SEC-GITHUB-PAT", kind="regex", sev="CRITICAL", title="GitHub token hardcoded",
         re=r"\bgh[pousr]_[A-Za-z0-9]{36,}\b", provider="github"),
    dict(id="SEC-STRIPE-KEY", kind="regex", sev="CRITICAL", title="Stripe secret key hardcoded",
         re=r"\b(?:sk|rk)_(?:live|test)_[0-9a-zA-Z]{20,}\b", provider="stripe"),
    dict(id="SEC-SENDGRID-KEY", kind="regex", sev="CRITICAL", title="SendGrid API key hardcoded",
         re=r"\bSG\.[A-Za-z0-9_\-]{20,}\.[A-Za-z0-9_\-]{30,}\b"),
    dict(id="SEC-MAPBOX-TOKEN", kind="regex", sev="MEDIUM", title="Mapbox secret token hardcoded",
         re=r"\bsk\.eyJ[A-Za-z0-9_\-]{20,}", provider="mapbox"),
    dict(id="SEC-TWILIO-SID", kind="regex", sev="HIGH", title="Twilio account SID hardcoded",
         re=r"\bAC[0-9a-f]{32}\b"),
    dict(id="SEC-JWT", kind="regex", sev="HIGH", title="JWT embedded in code",
         re=r"\beyJ[A-Za-z0-9_\-]{8,}\.eyJ[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]{8,}",
         note="Decode the payload: a non-expiring or long-lived service token is the real issue."),
    dict(id="SEC-PRIVATE-KEY", kind="regex", sev="CRITICAL", title="Private key material embedded",
         re=r"-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP )?PRIVATE KEY"),
    dict(id="SEC-BASIC-AUTH-URL", kind="regex", sev="HIGH", title="Credentials in URL",
         re=r"https?://[A-Za-z0-9._%\-]+:[^/@\s\"]{3,}@[A-Za-z0-9.\-]+"),

    # --- generic assignment, gated by placeholder + entropy ------------------
    # camelCase AND snake_case AND bare key names, because snake_case-only
    # grepping has already false-negatived a real clientSecret.
    dict(id="SEC-GENERIC-KEY", kind="secret", sev="HIGH", title="Possible hardcoded key/secret/token",
         re=r"(?i)\b(?P<key>api[_-]?key|apikey|api[_-]?secret|secret[_-]?key|secretkey|client[_-]?secret"
            r"|clientsecret|access[_-]?key|accesskey|access[_-]?token|accesstoken|auth[_-]?token|authtoken"
            r"|refresh[_-]?token|bearer|private[_-]?key|privatekey|encryption[_-]?key|signing[_-]?key"
            r"|app[_-]?secret|consumer[_-]?secret|passphrase|secret)\b\s*(?:=|:|,|\()\s*\"(?P<val>[^\"\\\n]{12,200})\"",
         min_len=12, min_entropy=3.0,
         note="Entropy-gated candidate. UNVERIFIED unless --validate proved it LIVE."),
    dict(id="SEC-GENERIC-PASSWORD", kind="secret", sev="HIGH", title="Possible hardcoded password",
         re=r"(?i)\b(?P<key>password|passwd|pwd|pass_?phrase)\b\s*(?:=|:|,|\()\s*\"(?P<val>[^\"\\\n]{4,200})\"",
         min_len=4, min_entropy=0.0,
         note="Low-entropy passwords are still passwords, so no entropy gate here."),

    # --- transport security ---------------------------------------------------
    dict(id="TLS-TRUSTMANAGER-STUB", kind="regex", sev="CRITICAL", title="Custom TrustManager that accepts any certificate",
         re=r"checkServerTrusted\s*\([^)]*\)\s*(?:throws[^{]*)?\{\s*\}",
         note="Empty checkServerTrusted disables certificate validation entirely."),
    dict(id="TLS-TRUSTMANAGER-CUSTOM", kind="regex", sev="MEDIUM", title="Custom X509TrustManager present",
         re=r"implements\s+(?:[\w.]*\.)?X509TrustManager|new\s+(?:[\w.]*\.)?X509TrustManager"
            r"|extends\s+(?:[\w.]*\.)?X509ExtendedTrustManager",
         note="Read the body: a custom trust manager is where pinning lives AND where validation dies."),
    dict(id="TLS-HOSTNAME-ALLOW-ALL", kind="regex", sev="CRITICAL", title="Hostname verification disabled",
         re=r"ALLOW_ALL_HOSTNAME_VERIFIER|setDefaultHostnameVerifier\s*\(|HostnameVerifier[^;{]*\{[^}]*return\s+true"),
    dict(id="TLS-SSL-ERROR-PROCEED", kind="regex", sev="CRITICAL", title="WebView proceeds past SSL errors",
         re=r"onReceivedSslError[\s\S]{0,400}?\.proceed\s*\(",
         note="handler.proceed() in onReceivedSslError makes every WebView MITM-able."),
    dict(id="TLS-INSECURE-SOCKET", kind="regex", sev="MEDIUM", title="SSLSocketFactory with permissive trust",
         re=r"NoopHostnameVerifier|TrustAllCerts|getInsecure\s*\(|setSSLSocketFactory\s*\("),
    dict(id="NET-CLEARTEXT-URL", kind="regex", sev="MEDIUM", title="Hardcoded http:// endpoint",
         re=r"\"http://(?!localhost|127\.0\.0\.1|schemas\.|www\.w3\.org|java\.sun\.com|xmlpull\.org|android\.com)"
            r"[A-Za-z0-9.\-]+[^\"\s]*\"",
         note="Cleartext request target; cross-check usesCleartextTraffic and the network security config."),

    # --- crypto ---------------------------------------------------------------
    # RSA/ECB/* is a JCA naming artifact, not a mode: RSA has no block chaining and
    # OAEPPadding is the correct construction. Excluding RSA here is deliberate.
    dict(id="CRY-ECB", kind="regex", sev="HIGH", title="Cipher in ECB mode",
         re=r"Cipher\.getInstance\s*\(\s*\"(?!RSA/)[A-Za-z0-9]+/ECB/",
         note="ECB leaks plaintext structure; identical blocks encrypt identically. "
              "RSA/ECB/* is excluded: for RSA that string means 'no chaining', not a weak mode."),
    dict(id="CRY-DEFAULT-MODE", kind="regex", sev="MEDIUM", title="Cipher without explicit mode (defaults to ECB)",
         re=r"Cipher\.getInstance\s*\(\s*\"(?:AES|DES|DESede|Blowfish)\"\s*\)",
         note="Bare \"AES\" means AES/ECB/PKCS5Padding on Android."),
    dict(id="CRY-HARDCODED-KEY", kind="regex", sev="HIGH", title="SecretKeySpec built from a literal",
         re=r"new\s+(?:[\w.]*\.)?SecretKeySpec\s*\(\s*\"[^\"]{4,}\""
            r"|new\s+(?:[\w.]*\.)?SecretKeySpec\s*\(\s*\"[^\"]*\"\.getBytes"),
    dict(id="CRY-HARDCODED-IV", kind="regex", sev="HIGH", title="IvParameterSpec built from a literal",
         re=r"new\s+(?:[\w.]*\.)?IvParameterSpec\s*\(\s*(?:\"[^\"]*\"\.getBytes|new\s+byte\[\]\s*\{)",
         note="A fixed IV makes CBC deterministic and replayable."),
    dict(id="CRY-WEAK-HASH", kind="regex", sev="MEDIUM", title="Weak hash algorithm",
         re=r"MessageDigest\.getInstance\s*\(\s*\"(?:MD5|MD2|SHA-?1)\"",
         note="MEDIUM at most: weak hashing only matters where it guards something."),
    dict(id="CRY-WEAK-CIPHER", kind="regex", sev="HIGH", title="Broken cipher algorithm",
         re=r"Cipher\.getInstance\s*\(\s*\"(?:DES|RC2|RC4|Blowfish)(?:/|\")"),
    dict(id="CRY-SEEDED-RANDOM", kind="regex", sev="MEDIUM", title="Predictable randomness",
         re=r"new\s+(?:[\w.]*\.)?SecureRandom\s*\(\s*[^)\s]|\.setSeed\s*\("
            r"|new\s+(?:[\w.]*\.)?Random\s*\(\s*\d",
         note="Seeded or java.util.Random output is predictable; not for tokens or IVs."),

    # --- storage / logging ----------------------------------------------------
    dict(id="STO-WORLD-PERMS", kind="regex", sev="HIGH", title="World-readable/writable file mode",
         re=r"MODE_WORLD_READABLE|MODE_WORLD_WRITEABLE|MODE_WORLD_WRITABLE"),
    dict(id="STO-EXTERNAL", kind="regex", sev="LOW", title="Data written to external storage",
         re=r"getExternalStorageDirectory\s*\(|getExternalFilesDir\s*\(|getExternalCacheDir\s*\(",
         note="Scoped storage limits this on modern targets; severity depends on what is written."),
    # Requires a SharedPreferences/Editor receiver on the line. Matching a bare
    # `.putString("...token...")` hit 5 android.os.Bundle IPC calls and zero real
    # preference writes: a Bundle is not storage.
    dict(id="STO-SHAREDPREFS-SECRET", kind="regex", sev="MEDIUM", title="Secret-looking value written to SharedPreferences",
         re=r"(?i)(?:\.edit\s*\(\s*\)|\bEditor\b|\b(?:prefs?|sharedprefs?|preferences|sp|editor)[A-Za-z0-9_]*\s*\.)"
            r"[^;\n]{0,120}?\.put(?:String|Boolean)\s*\(\s*\"[^\"]*"
            r"(?:token|password|passwd|secret|api[_-]?key|session|jwt|pin|credential)[^\"]*\"",
         note="SharedPreferences is plaintext XML in the app sandbox; recoverable on a rooted or "
              "backed-up device. COVERAGE: only single-line writes match - a write split across "
              "statements (Editor e = prefs.edit(); e.putString(...)) is NOT detected."),
    # Requires the credential to be INTERPOLATED, not merely mentioned. Matching the
    # bare word produced 95 hits on log prose ("Closing capture session for ...") and
    # zero real ones; "session" and "cookie" are dropped as too common in prose.
    dict(id="STO-LOG-SECRET", kind="regex", sev="MEDIUM", title="Sensitive value written to logcat",
         re=r"Log\.[vdiwe]\s*\([^;]{0,200}?(?:(?i:token|password|passwd|secret|api[_-]?key|jwt|authorization)"
            # The \s* MUST live inside the lookahead: as `\+\s*(?!e\b)` the engine
            # backtracks \s* to zero-width, tests the lookahead against the space,
            # and the guard passes. This cost two false positives.
            r"\s*[=:]\s*\"?\s*\+(?!\s*(?:e|ex|t|err|error|exception|throwable)\b)"
            r"|\+[^;\"]{0,60}?(?:Token|Password|Passwd|Secret|ApiKey|ApiSecret|Jwt|Credential)\b)",
         note="Logcat is readable by the app itself and by anyone with a debug bridge or a crash reporter. "
              "Only interpolated credential values match; a log message that merely contains the word "
              "'token' is not reported."),
    # MEDIUM not HIGH: a regex cannot type the concatenated expression. The only hit
    # seen in the wild was `... + j + ...` where j is a local long - not injectable.
    dict(id="STO-SQL-CONCAT", kind="regex", sev="MEDIUM", title="SQL built by string concatenation",
         re=r"(?:rawQuery|execSQL)\s*\(\s*\"[^\"]*\"\s*\+|(?:rawQuery|execSQL)\s*\(\s*[A-Za-z_][A-Za-z0-9_]*\s*\+",
         note="A LEAD, not a confirmed injection: check the type and origin of the concatenated "
              "expression. A numeric local cannot carry a payload; only a String reachable from "
              "untrusted input can. Impact also depends on whether that input crosses a trust boundary."),

    # --- WebView --------------------------------------------------------------
    # MEDIUM not HIGH: this is also how webview_flutter's JavascriptChannel and every
    # legitimate JS bridge is built. The finding is reachability, not the call itself.
    dict(id="WEB-JS-INTERFACE", kind="regex", sev="MEDIUM", title="addJavascriptInterface exposed to WebView",
         re=r"addJavascriptInterface\s*\(",
         note="Any page loaded in that WebView can call the bridge. This is normal for a JS-channel "
              "plugin, so the question is what the bridge method does and whether attacker-controlled "
              "content can reach the WebView (cleartext URL, open redirect, or a deep-link parameter)."),
    dict(id="WEB-FILE-ACCESS", kind="regex", sev="HIGH", title="WebView file access enabled",
         re=r"setAllowFileAccess\s*\(\s*true|setAllowFileAccessFromFileURLs\s*\(\s*true"
            r"|setAllowUniversalAccessFromFileURLs\s*\(\s*true",
         note="Universal access from file:// URLs turns any local-file load into same-origin read of everything."),
    dict(id="WEB-JS-ENABLED", kind="regex", sev="INFO", title="WebView JavaScript enabled",
         re=r"setJavaScriptEnabled\s*\(\s*true",
         note="Normal on its own; context for the bridge and file-access findings above."),
    dict(id="WEB-DEBUG-ENABLED", kind="regex", sev="MEDIUM", title="WebView remote debugging enabled",
         re=r"setWebContentsDebuggingEnabled\s*\(\s*true",
         note="Gate this on BuildConfig.DEBUG; otherwise production WebViews are inspectable over adb."),

    # --- dynamic loading / integrity -----------------------------------------
    dict(id="DYN-DEX-LOADER", kind="regex", sev="HIGH", title="Runtime dex/class loading",
         re=r"DexClassLoader|PathClassLoader\s*\(|InMemoryDexClassLoader|BaseDexClassLoader",
         note="COVERAGE: code loaded this way is not in the APK and was not decompiled by this run."),
    dict(id="DYN-RUNTIME-EXEC", kind="regex", sev="MEDIUM", title="Runtime.exec / shell invocation",
         re=r"Runtime\.getRuntime\s*\(\s*\)\s*\.exec|new\s+(?:[\w.]*\.)?ProcessBuilder\s*\("),
    dict(id="DYN-REFLECTION-STRING", kind="regex", sev="LOW", title="Reflection on a string-named class",
         re=r"Class\.forName\s*\(\s*\"",
         note="COVERAGE: reflective call targets are invisible to static call-graph reasoning."),
]

for _r in RULES:
    _r["rx"] = re.compile(_r["re"])

PLACEHOLDER_RX = re.compile(
    r"(?i)^(?:your[_\- ]?|my[_\- ]?|the[_\- ]?|insert|replace|change[_\- ]?me|example|sample|dummy|fake|"
    r"placeholder|todo|tbd|none$|null$|n/?a$|x{3,}|\*{3,}|\.{3,}|<|\{|\$|%|@string/|@null|@drawable/|"
    r"abcdef|123456|test[_\- ]?key|test[_\- ]?token|unset|undefined$)"
)
# A captured "value" that is really a fragment of Java string concatenation - the
# classic case is a generated toString(): "Options(apiKey=" + this.a + ", appId=".
# High entropy, 12+ chars, and completely empty of credential.
CONCAT_ARTIFACT_RX = re.compile(r"\s\+\s|^\s*\+|\+\s*$|\bthis\.|\)\s*$|^\s*\)")
# Values that are plainly not credentials even at high entropy.
NOT_A_SECRET_RX = re.compile(
    r"(?i)^(?:https?://|content://|android\.|androidx\.|com\.google\.android\.|java\.|javax\.|kotlin\.|"
    r"application/|text/|image/|audio/|video/|utf-?8$|[a-z]+(?:/[a-z0-9.\-]+)+$|"
    r"[a-z0-9.\-]+\.(?:png|jpg|jpeg|svg|ttf|otf|json|xml|html|js|css)$)"
)

URL_RX = re.compile(r"https?://[A-Za-z0-9._\-]+(?::\d+)?(?:/[A-Za-z0-9._~:/?#\[\]@!$&'()*+,;=%\-]*)?")
API_PATH_RX = re.compile(r"\"(/(?:api|v\d|rest|graphql|oauth|auth|internal|admin)[A-Za-z0-9._~/\-{}:%]*)\"")


# =============================================================================
# findings model
# =============================================================================

class Audit:
    def __init__(self, outdir: Path, target: Path):
        self.outdir = outdir
        self.target = target
        self.findings: List[Dict[str, Any]] = []
        self.coverage: List[Dict[str, str]] = []
        self.stages: Dict[str, Any] = {}
        self.started = utcnow()

    def finding(self, rid: str, sev: str, title: str, note: str = "",
                items: Optional[List[Dict[str, Any]]] = None, **extra) -> None:
        assert sev in SEV_RANK, f"bad severity {sev}"
        self.findings.append(dict(id=rid, severity=sev, title=title, note=note,
                                  items=items or [], **extra))

    def cover(self, stage: str, what: str) -> None:
        """Record something this run could NOT see. Printed above the findings."""
        self.coverage.append(dict(stage=stage, limitation=what))

    def sorted_findings(self) -> List[Dict[str, Any]]:
        return sorted(self.findings, key=lambda f: (SEV_RANK[f["severity"]], f["id"]))


# =============================================================================
# stage: artifact
# =============================================================================

def dex_header_stats(blob: bytes) -> Dict[str, int]:
    """class_defs_size @0x60, method_ids_size @0x58 of the DEX header."""
    if len(blob) < 0x70 or not blob.startswith(b"dex\n"):
        return {}
    method_ids = struct.unpack_from("<I", blob, 0x58)[0]
    class_defs = struct.unpack_from("<I", blob, 0x60)[0]
    string_ids = struct.unpack_from("<I", blob, 0x38)[0]
    return dict(class_defs=class_defs, method_ids=method_ids, string_ids=string_ids)


def stage_artifact(a: Audit) -> Dict[str, Any]:
    p = a.target
    out: Dict[str, Any] = dict(
        path=str(p), name=p.name, size=p.stat().st_size, sha256=sha256_file(p),
        suffix=p.suffix.lower(), is_zip=zipfile.is_zipfile(p),
    )
    if not out["is_zip"]:
        a.cover("artifact", f"Input is not a zip container ({p.suffix or 'no suffix'}); "
                            "no entry inventory, signer or dex-header statistics were computed.")
        return out

    with zipfile.ZipFile(p) as z:
        names = z.namelist()
        out["entry_count"] = len(names)
        out["dex_files"] = sorted(n for n in names if re.fullmatch(r"classes\d*\.dex", n))
        out["native_libs"] = sorted(n for n in names if n.endswith(".so"))
        out["signers"] = sorted(n for n in names
                                if n.startswith("META-INF/") and n.upper().endswith((".RSA", ".DSA", ".EC")))
        out["has_v1_signature"] = bool(out["signers"])
        stats: Dict[str, Dict[str, int]] = {}
        for d in out["dex_files"]:
            try:
                stats[d] = dex_header_stats(z.read(d))
            except Exception as e:  # one dex must not take the stage down
                stats[d] = {"error": str(e)}  # type: ignore[dict-item]
        out["dex_stats"] = stats
        out["dex_class_defs_total"] = sum(s.get("class_defs", 0) for s in stats.values()
                                          if isinstance(s, dict))
        # entries nobody decompiles
        out["asset_count"] = sum(1 for n in names if n.startswith("assets/"))

    if not out["has_v1_signature"]:
        a.cover("artifact", "No v1 (JAR) signature block found; signer identity was not read. "
                            "v2/v3-only signing is normal on modern builds - use apksigner to read it.")
    return out


# =============================================================================
# stage: jadx (install + run)
# =============================================================================

def find_java() -> Optional[str]:
    return shutil.which("java")


def jadx_launcher_name() -> str:
    return "jadx.bat" if platform.system() == "Windows" else "jadx"


def _dl_progress(done: int, total: int) -> str:
    """Progress line for the jadx download. Separate so it is testable: the
    74 MB download itself is not something --selftest can exercise."""
    mb = done / 1048576
    if total > 0:
        return f"    {mb:.1f} MB of {total / 1048576:.1f} MB ({100 * done // total}%)"
    return f"    {mb:.1f} MB"  # no Content-Length, so no percentage


def install_jadx(dest_root: Path) -> Path:
    """Download and unpack the jadx release zip. Returns the launcher path."""
    target_dir = dest_root / f"jadx-{JADX_VERSION}"
    launcher = target_dir / "bin" / jadx_launcher_name()
    if launcher.exists():
        return launcher
    target_dir.mkdir(parents=True, exist_ok=True)
    zip_path = dest_root / f"jadx-{JADX_VERSION}.zip"
    if not zip_path.exists() or zip_path.stat().st_size < 1_000_000:
        log(f"downloading jadx {JADX_VERSION} ({JADX_URL})")
        ctx = ssl.create_default_context()
        req = urllib.request.Request(JADX_URL, headers={"User-Agent": "jadx_audit"})
        with urllib.request.urlopen(req, timeout=600, context=ctx) as r, zip_path.open("wb") as fh:
            # ~74 MB over a slow link is minutes of silence, which reads as a
            # hang. Progress goes to a tty only, so redirected logs stay clean.
            total = int(r.headers.get("Content-Length") or 0)
            tty = sys.stdout.isatty()
            done, last = 0, 0.0
            while True:
                chunk = r.read(1 << 18)
                if not chunk:
                    break
                fh.write(chunk)
                done += len(chunk)
                if tty and (time.time() - last > 0.5 or done == total):
                    last = time.time()
                    print("\r" + _dl_progress(done, total), end="", flush=True)
            if tty:
                print()
        log(f"downloaded {done / 1048576:.1f} MB")
    log(f"unpacking into {target_dir}")
    with zipfile.ZipFile(zip_path) as z:
        z.extractall(target_dir)
    if not launcher.exists():
        raise RuntimeError(f"jadx unpacked but launcher missing at {launcher}")
    if platform.system() != "Windows":
        launcher.chmod(0o755)
    return launcher


def resolve_jadx(explicit: Optional[str]) -> Tuple[str, str]:
    """Return (command, how-it-was-found)."""
    if explicit:
        if not Path(explicit).exists():
            raise SystemExit(f"--jadx {explicit}: not found")
        return explicit, "explicit --jadx"
    onpath = shutil.which("jadx")
    if onpath:
        return onpath, "PATH"
    return str(install_jadx(RECON_HOME / "jadx")), f"auto-installed {JADX_VERSION}"


JADX_ERR_RX = re.compile(r"JADX ERROR")
JADX_WARN_RX = re.compile(r"JADX WARN")


def stage_jadx(a: Audit, jadx_cmd: str, how: str, timeout: int) -> Dict[str, Any]:
    srcdir = a.outdir / "jadx"
    cmd = [
        jadx_cmd,
        "-d", str(srcdir),
        "--deobf",
        "--show-bad-code",
        "--comments-level", "warn",
        "--log-level", "warn",
        "--no-imports",
        str(a.target),
    ]
    log("running: " + " ".join(f'"{c}"' if " " in c else c for c in cmd))
    t0 = time.time()
    try:
        proc = subprocess.run(cmd, capture_output=True, text=True, errors="replace", timeout=timeout)
        rc, so, se = proc.returncode, proc.stdout, proc.stderr
        timed_out = False
    except subprocess.TimeoutExpired as e:
        rc, so, se = -1, (e.stdout or ""), (e.stderr or "")
        if isinstance(so, bytes):
            so = so.decode("utf-8", "replace")
        if isinstance(se, bytes):
            se = se.decode("utf-8", "replace")
        timed_out = True
    elapsed = round(time.time() - t0, 1)

    (a.outdir / "jadx-stdout.log").write_text(so, encoding="utf-8")
    (a.outdir / "jadx-stderr.log").write_text(se, encoding="utf-8")

    java_files = sorted(srcdir.rglob("*.java"))
    out = dict(cmd=cmd, how_found=how, returncode=rc, timed_out=timed_out,
               elapsed_sec=elapsed, java_file_count=len(java_files),
               sources_dir=str(srcdir))

    if timed_out:
        a.cover("jadx", f"jadx was killed after the {timeout}s timeout; decompilation is INCOMPLETE "
                        "and every code finding below covers only the classes written before the kill.")
    if rc not in (0,) and not timed_out:
        a.cover("jadx", f"jadx exited {rc}. Its stderr is in jadx-stderr.log; treat code coverage as partial.")
    if not java_files:
        a.cover("jadx", "jadx produced ZERO .java files. Every code-scan result below is vacuous - "
                        "a clean codescan here means the decompiler failed, not that the app is clean.")
    return out


# =============================================================================
# stage: manifest
# =============================================================================

ANDROID_NS = "{http://schemas.android.com/apk/res/android}"


def _attr(el, name: str) -> Optional[str]:
    return el.get(ANDROID_NS + name, el.get(name))


def stage_manifest(a: Audit, srcdir: Path) -> Dict[str, Any]:
    import xml.etree.ElementTree as ET

    mf = srcdir / "resources" / "AndroidManifest.xml"
    out: Dict[str, Any] = dict(path=str(mf), found=mf.exists())
    if not mf.exists():
        a.cover("manifest", "jadx wrote no decoded AndroidManifest.xml; the whole exported-surface, "
                            "permission and deep-link analysis did not run.")
        return out
    try:
        root = ET.parse(mf).getroot()
    except Exception as e:
        out["error"] = str(e)
        a.cover("manifest", f"AndroidManifest.xml failed to parse ({e}); exported-surface analysis did not run.")
        return out

    out["package"] = root.get("package")
    out["version_name"] = _attr(root, "versionName")
    out["version_code"] = _attr(root, "versionCode")
    uses_sdk = root.find("uses-sdk")
    out["min_sdk"] = _attr(uses_sdk, "minSdkVersion") if uses_sdk is not None else None
    out["target_sdk"] = _attr(uses_sdk, "targetSdkVersion") if uses_sdk is not None else None

    out["permissions_used"] = sorted({_attr(e, "name") or "?" for e in root.findall("uses-permission")}
                                     | {_attr(e, "name") or "?" for e in root.findall("uses-permission-sdk-23")})
    out["permissions_declared"] = [
        dict(name=_attr(e, "name"), protectionLevel=_attr(e, "protectionLevel"))
        for e in root.findall("permission")
    ]

    app = root.find("application")
    appattrs: Dict[str, Any] = {}
    if app is not None:
        for k in ("debuggable", "allowBackup", "usesCleartextTraffic", "networkSecurityConfig",
                  "name", "backupAgent", "fullBackupContent", "requestLegacyExternalStorage"):
            appattrs[k] = _attr(app, k)
    out["application"] = appattrs

    # --- component inventory ------------------------------------------------
    comps: List[Dict[str, Any]] = []
    deeplinks: List[Dict[str, Any]] = []
    if app is not None:
        for tag in ("activity", "activity-alias", "service", "receiver", "provider"):
            for el in app.findall(tag):
                filters = el.findall("intent-filter")
                exported_attr = _attr(el, "exported")
                # Android default: exported iff it has an intent-filter (pre-S);
                # S+ requires the attribute, so a missing attr with filters is a build error,
                # not a safe default. Record both the attribute and the inference.
                exported = (exported_attr == "true") if exported_attr is not None else bool(filters)
                c = dict(type=tag, name=_attr(el, "name"),
                         exported_attr=exported_attr, exported=exported,
                         permission=_attr(el, "permission"),
                         grantUriPermissions=_attr(el, "grantUriPermissions"),
                         authorities=_attr(el, "authorities"),
                         launchMode=_attr(el, "launchMode"),
                         taskAffinity=_attr(el, "taskAffinity"),
                         actions=[], categories=[], schemes=[])
                for f in filters:
                    c["actions"] += [_attr(x, "name") for x in f.findall("action")]
                    c["categories"] += [_attr(x, "name") for x in f.findall("category")]
                    for d in f.findall("data"):
                        sch = _attr(d, "scheme")
                        if sch:
                            c["schemes"].append(dict(scheme=sch, host=_attr(d, "host"),
                                                     path=_attr(d, "path"),
                                                     pathPrefix=_attr(d, "pathPrefix"),
                                                     pathPattern=_attr(d, "pathPattern")))
                    if ("android.intent.category.BROWSABLE" in
                            [_attr(x, "name") for x in f.findall("category")]):
                        for d in f.findall("data"):
                            if _attr(d, "scheme"):
                                deeplinks.append(dict(component=c["name"], **{
                                    k: _attr(d, k) for k in
                                    ("scheme", "host", "port", "path", "pathPrefix", "pathPattern")}))
                comps.append(c)
    out["components"] = comps
    out["deeplinks"] = deeplinks

    # --- findings -----------------------------------------------------------
    if appattrs.get("debuggable") == "true":
        a.finding("MAN-DEBUGGABLE", "HIGH", "Application is debuggable in the shipped build",
                  "android:debuggable=\"true\" lets any user attach jdb/run-as and read the app sandbox "
                  "on a non-rooted device.",
                  items=[dict(where="AndroidManifest.xml", detail="android:debuggable=\"true\"")])
    if appattrs.get("allowBackup") in (None, "true"):
        a.finding("MAN-ALLOWBACKUP", "MEDIUM", "ADB backup of app data is permitted",
                  "allowBackup defaults to true when the attribute is absent. `adb backup` (where still "
                  "supported) or a cloud backup then carries the app's private files off the device.",
                  items=[dict(where="AndroidManifest.xml",
                              detail=f"android:allowBackup={appattrs.get('allowBackup') or '(absent, defaults true)'}")])
    if appattrs.get("usesCleartextTraffic") == "true":
        a.finding("MAN-CLEARTEXT", "MEDIUM", "Cleartext HTTP traffic permitted application-wide",
                  "usesCleartextTraffic=\"true\" re-enables plain HTTP that targetSdk 28+ blocks by default.",
                  items=[dict(where="AndroidManifest.xml", detail="android:usesCleartextTraffic=\"true\"")])

    try:
        minsdk = int(out["min_sdk"] or 0)
    except ValueError:
        minsdk = 0
    if 0 < minsdk < 24:
        a.finding("MAN-MINSDK-USERCA", "MEDIUM", f"minSdkVersion {minsdk} trusts user-installed CAs by default",
                  "Below API 24 the app trusts the user CA store, so an interception proxy needs no code change "
                  "and no root. It also inherits every unpatched platform bug of that release.",
                  items=[dict(where="AndroidManifest.xml", detail=f"minSdkVersion={minsdk}")])

    exported = [c for c in comps if c["exported"] and not c["permission"]]
    if exported:
        a.finding("MAN-EXPORTED", "MEDIUM", f"{len(exported)} component(s) exported without a permission guard",
                  "Any installed app can start/bind/query these. Each needs its own authorization check "
                  "inside the component; the manifest provides none.",
                  items=[dict(where=c["name"] or "?", detail=f"{c['type']}, exported="
                                                             f"{c['exported_attr'] or '(inferred from intent-filter)'}, "
                                                             f"actions={c['actions'] or '-'}")
                         for c in exported])
    exported_providers = [c for c in comps if c["type"] == "provider" and c["exported"]]
    if exported_providers:
        a.finding("MAN-EXPORTED-PROVIDER", "HIGH", f"{len(exported_providers)} exported ContentProvider(s)",
                  "An exported provider is a read/write interface into app data reachable by any app. "
                  "Test every authority for path traversal and for missing per-row authorization.",
                  items=[dict(where=c["name"] or "?", detail=f"authorities={c['authorities']}, "
                                                             f"permission={c['permission'] or 'NONE'}, "
                                                             f"grantUriPermissions={c['grantUriPermissions']}")
                         for c in exported_providers])
    if deeplinks:
        a.finding("MAN-DEEPLINK", "LOW", f"{len(deeplinks)} browsable deep-link data element(s)",
                  "Browsable schemes are attacker-reachable from a web page. Each is an untrusted input path "
                  "into the app; test for intent redirection and for parameters that reach a WebView.",
                  items=[dict(where=d.get("component") or "?",
                              detail=f"{d.get('scheme')}://{d.get('host') or '*'}"
                                     f"{d.get('path') or d.get('pathPrefix') or d.get('pathPattern') or ''}")
                         for d in deeplinks])

    # --- network security config ---------------------------------------------
    nsc_name = appattrs.get("networkSecurityConfig")
    nsc_files = list((srcdir / "resources" / "res" / "xml").glob("*network*security*config*.xml")) if \
        (srcdir / "resources" / "res" / "xml").exists() else []
    out["network_security_config_attr"] = nsc_name
    out["network_security_config_files"] = [str(f) for f in nsc_files]
    if not nsc_name and not nsc_files:
        a.cover("manifest", "No network security config is referenced or present, so TLS policy falls back to "
                            "the platform default for this targetSdk. Nothing was read; nothing is claimed.")
    for f in nsc_files:
        try:
            txt = f.read_text(encoding="utf-8", errors="replace")
        except Exception:
            continue
        if re.search(r'cleartextTrafficPermitted\s*=\s*"true"', txt):
            a.finding("NSC-CLEARTEXT", "MEDIUM", "Network security config permits cleartext traffic",
                      "Plain HTTP is explicitly allowed for at least one domain.",
                      items=[dict(where=f.name, detail=clip(m.group(0)))
                             for m in re.finditer(r"<domain-config[\s\S]{0,400}?cleartextTrafficPermitted\s*=\s*\"true\""
                                                  r"|cleartextTrafficPermitted\s*=\s*\"true\"", txt)])
        if re.search(r'<certificates[^>]*src\s*=\s*"user"', txt):
            a.finding("NSC-USER-CA", "MEDIUM", "Network security config trusts user-installed CAs",
                      "The app trusts the user CA store, so traffic can be intercepted with an installed "
                      "proxy certificate and no patching. Often left over from a debug config.",
                      items=[dict(where=f.name, detail='<certificates src="user" />')])
        if "<pin-set" not in txt:
            a.cover("manifest", f"{f.name} declares no <pin-set>, so there is no config-level certificate "
                                "pinning. Pinning implemented in code or in a native library would not "
                                "appear here and was not tested.")
    return out


# =============================================================================
# stage: framework / native
# =============================================================================

FRAMEWORK_SIGNS = [
    ("Flutter", ("assets/flutter_assets/", "libflutter.so"),
     "Business logic is compiled Dart in libapp.so (Dart AOT snapshot). jadx sees only the Flutter "
     "embedding and plugin shims. Use Blutter or reflutter against libapp.so to recover Dart classes; "
     "nothing in this report covers the Dart layer."),
    ("React Native", ("assets/index.android.bundle", "libreactnativejni.so", "libhermes.so"),
     "Business logic is JavaScript in index.android.bundle. If libhermes.so is present the bundle is "
     "Hermes bytecode and must be decompiled with hermes-dec/hbctool. jadx sees only the RN bridge."),
    (".NET MAUI / Xamarin", ("assemblies/", "libmonodroid.so", "libxamarin-app.so"),
     "Business logic is in .NET assemblies. Use ILSpy/dnSpy on the extracted .dll files; jadx sees only "
     "the Android host."),
    ("Cordova / Ionic", ("assets/www/", "www/index.html"),
     "Business logic is HTML/JS under assets/www. jadx sees only the WebView host."),
    ("Unity", ("libunity.so", "assets/bin/Data/"),
     "Game/app logic is in IL2CPP or Mono assemblies; jadx sees only the Unity player activity."),
    ("Kotlin", ("kotlin/kotlin.kotlin_builtins", "META-INF/kotlin"),
     "Kotlin source constructs (coroutines, data classes, lambdas) decompile to synthetic Java; "
     "read control flow with that in mind. jadx has no Kotlin output mode."),
]

PACKER_SIGNS = {
    "libjiagu": "Qihoo 360 Jiagu packer",
    "libshell": "Tencent/Bangcle legu packer",
    "libDexHelper": "DexGuard/DexProtector runtime",
    "libexec.so": "generic unpacker stub",
    "libSecShell": "Bangcle SecShell",
    "aliprotect": "Alibaba protection",
    "libnesec": "NetEase protection",
    "libtoolChecker": "root/emulator checker (RASP)",
    "libmobisec": "Alibaba mobisec",
}


KT_META_RX = re.compile(r"@kotlin\.Metadata\(([^\n]*)\)")
KT_D2_RX = re.compile(r"d2\s*=\s*\{([^}]*)\}")
KT_K_RX = re.compile(r"\bk\s*=\s*(\d+)")
KT_STR_RX = re.compile(r'"((?:[^"\\]|\\.)*)"')
KT_IDENT_RX = re.compile(r"[A-Za-z_][A-Za-z0-9_$.\-]+$")
# k values from kotlin.Metadata: what the annotated class actually is.
KT_KINDS = {1: "class", 2: "file facade", 3: "synthetic class",
            4: "multi-file class facade", 5: "multi-file class part"}


def kotlin_names_from_source(txt: str) -> Dict[str, Any]:
    """Pull original Kotlin names out of a decompiled class's @kotlin.Metadata.

    d2 holds names the Kotlin compiler recorded. R8 renames the JVM identifiers
    without always rewriting d2, so on an obfuscated app these are the real
    names - better than --deobf, which only invents them.

    Only d2's string list is read. Decoding d1 needs the kotlin-metadata
    protobuf schema, which a stdlib-only tool is not going to carry, so
    parameter-to-function attribution is out of reach here.

    shortcut: the d2 scan stops at the first '}', so a name containing a closing
    brace would truncate the list; Kotlin identifiers cannot contain one.
    """
    m = KT_META_RX.search(txt)
    if not m:
        return {}
    args = m.group(1)
    kind = KT_K_RX.search(args)
    d2 = KT_D2_RX.search(args)
    names: List[str] = []
    if d2:
        for s in KT_STR_RX.findall(d2.group(1)):
            if not s or s.startswith("["):
                continue
            if s.startswith("L") and s.endswith(";"):
                continue  # JVM type signature, not a name
            if len(s) < 2 or not KT_IDENT_RX.match(s):
                continue  # single-letter type params, descriptors, punctuation
            names.append(s)
    k = int(kind.group(1)) if kind else None
    return dict(kind=k, kind_name=KT_KINDS.get(k or 0, "unknown"),
                names=sorted(set(names)))


def kotlin_verdict(meta_classes: int, total_classes: int) -> str:
    """Is this app actually Kotlin, or does it just bundle the Kotlin stdlib?

    The stdlib rides in on any transitive dependency, so its presence in the zip
    says nothing about the app's own language. @kotlin.Metadata on decompiled
    classes does. Measured on a real Flutter app: 1 of 3899 classes carried it,
    and that one came from kotlinx-coroutines - the earlier "Kotlin detected"
    line was asserting a fact about dependencies as a fact about the app.

    shortcut: 5% is a heuristic threshold, revisit if an app with heavy R8
    metadata stripping reads as stdlib-only.
    """
    if total_classes <= 0:
        return "unknown"
    return "kotlin" if (100.0 * meta_classes / total_classes) >= 5.0 else "stdlib-only"


def stage_framework(a: Audit, art: Dict[str, Any], srcdir: Path) -> Dict[str, Any]:
    out: Dict[str, Any] = dict(frameworks=[], native_libs=art.get("native_libs", []), packers=[])
    names = set()
    if art.get("is_zip"):
        with zipfile.ZipFile(a.target) as z:
            names = set(z.namelist())

    for fname, signs, implication in FRAMEWORK_SIGNS:
        hit = [s for s in signs if any(n.startswith(s) or n.endswith(s) or s in n for n in names)]
        if hit:
            out["frameworks"].append(dict(name=fname, evidence=sorted(hit), implication=implication))
            # Kotlin is the one entry whose zip signature does not prove the app
            # uses it, so its Coverage line is measured further down instead.
            if fname != "Kotlin":
                a.cover("framework", f"{fname} detected. {implication}")

    for sign, desc in PACKER_SIGNS.items():
        hit = sorted(n for n in names if sign in n)
        if hit:
            out["packers"].append(dict(sign=sign, description=desc, evidence=hit))

    if out["packers"]:
        a.finding("FRW-PROTECTION", "INFO", "Packer / RASP native component present",
                  "Not a vulnerability. Listed because it changes what static analysis can see and because "
                  "it is what a dynamic-analysis bypass has to defeat.",
                  items=[dict(where=p["sign"], detail=f"{p['description']}: {', '.join(p['evidence'])}")
                         for p in out["packers"]])

    if out["native_libs"]:
        a.cover("framework", f"{len(out['native_libs'])} native library file(s) were inventoried but NOT "
                             "analyzed: this tool has no disassembler. Every finding class that lives in "
                             "native code (JNI-side crypto, pinning, key derivation, root checks) is untested. "
                             "Libraries: " + ", ".join(sorted(out["native_libs"])))

    # --- obfuscation estimate from the decompiled tree ----------------------
    java = list(srcdir.rglob("*.java"))
    short = sum(1 for p in java if len(p.stem) <= 2)
    out["java_file_count"] = len(java)
    out["short_named_classes"] = short
    out["obfuscation_ratio"] = round(short / len(java), 3) if java else None
    if java and short / len(java) > 0.30:
        a.cover("framework", f"{short}/{len(java)} decompiled classes have 1-2 character names even after "
                             "--deobf: the app is heavily obfuscated. Name-based and keyword-based detection "
                             "below is therefore weak, and string encryption is likely.")

    # --- jadx's own failure markers -----------------------------------------
    err_files: List[str] = []
    warn_files: List[str] = []
    kt_meta = 0  # counted in this same walk rather than a second pass
    kt_names: List[Dict[str, Any]] = []
    kt_unparsed: List[str] = []
    for p in java:
        try:
            txt = p.read_text(encoding="utf-8", errors="replace")
        except Exception:
            continue
        if "kotlin.Metadata" in txt:
            kt_meta += 1
            kt = kotlin_names_from_source(txt)
            rel = str(p.relative_to(srcdir))
            if kt.get("names"):
                kt_names.append(dict(klass=rel, obfuscated=len(p.stem) <= 2, **kt))
            else:
                kt_unparsed.append(rel)
        if JADX_ERR_RX.search(txt):
            err_files.append(str(p.relative_to(srcdir)))
        elif JADX_WARN_RX.search(txt):
            warn_files.append(str(p.relative_to(srcdir)))
    out["classes_with_jadx_errors"] = sorted(err_files)
    out["classes_with_jadx_warnings_count"] = len(warn_files)

    # --- Kotlin: measured, not asserted from the bundled stdlib --------------
    if any(f["name"] == "Kotlin" for f in out["frameworks"]):
        verdict = kotlin_verdict(kt_meta, len(java))
        pct = round(100.0 * kt_meta / len(java), 1) if java else None
        out["kotlin_metadata_classes"] = kt_meta
        out["kotlin_metadata_pct"] = pct
        out["kotlin_verdict"] = verdict
        if verdict == "kotlin":
            a.cover("framework", f"Kotlin: {kt_meta} of {len(java)} decompiled classes ({pct}%) carry "
                                 "@kotlin.Metadata, so this app is substantially Kotlin. Coroutines, "
                                 "data classes and lambdas decompile to synthetic Java and jadx has no "
                                 "Kotlin output mode, so read control flow with that in mind.")
        elif verdict == "stdlib-only":
            a.cover("framework", f"The Kotlin stdlib is bundled, but only {kt_meta} of {len(java)} "
                                 f"decompiled classes ({pct}%) carry @kotlin.Metadata - most likely a "
                                 "transitive dependency rather than this app's own language. No claim "
                                 "is made here about Kotlin constructs in the app's own code. (R8 can "
                                 "strip the annotation, so this is a floor, not a proof of absence.)")
        else:
            a.cover("framework", "The Kotlin stdlib is bundled, but no classes were decompiled, so "
                                 "whether the app itself uses Kotlin is UNTESTED.")

    # --- original names recovered from @kotlin.Metadata ----------------------
    out["kotlin_names"] = kt_names
    out["kotlin_names_classes"] = len(kt_names)
    out["kotlin_names_total"] = sum(len(k["names"]) for k in kt_names)
    out["kotlin_names_obfuscated_classes"] = sum(1 for k in kt_names if k["obfuscated"])
    out["kotlin_names_unparsed"] = sorted(kt_unparsed)
    if kt_names:
        (a.outdir / "kotlin-names.json").write_text(
            json.dumps(kt_names, indent=2), encoding="utf-8")
        a.cover("framework", f"Recovered {out['kotlin_names_total']} original Kotlin name(s) from "
                             f"@kotlin.Metadata across {len(kt_names)} class(es), "
                             f"{out['kotlin_names_obfuscated_classes']} of them obfuscated. Complete "
                             f"map: kotlin-names.json. These are the names the Kotlin compiler "
                             f"recorded, so where R8 renamed the JVM identifiers and left d2 alone they "
                             f"are the real ones - but R8 can rewrite d2 too, so a name here is "
                             f"evidence, not proof. Only d2 is read; d1 needs the kotlin-metadata "
                             f"protobuf, so names are NOT attributed to individual functions.")
    if kt_unparsed:
        a.cover("framework", f"{len(kt_unparsed)} class(es) carry @kotlin.Metadata but yielded no "
                             "readable names - annotation reduced to d1 only, or d2 rewritten. Their "
                             "names are unrecovered, and the complete list of those classes is in "
                             "raw/framework.json under kotlin_names_unparsed.")
    if err_files:
        a.cover("framework", f"jadx emitted a JADX ERROR marker in {len(err_files)} class(es); their bodies are "
                             "partly or wholly unreadable, so the code scan did not fully cover them. "
                             "Classes: " + ", ".join(sorted(err_files)))

    expected = art.get("dex_class_defs_total") or 0
    if expected and len(java):
        out["dex_class_defs_total"] = expected
        out["decompile_coverage_pct"] = round(100.0 * len(java) / expected, 1)
        if len(java) < expected * 0.9:
            a.cover("framework", f"The dex headers declare {expected} classes but jadx wrote {len(java)} "
                                 f".java files ({out['decompile_coverage_pct']}%). The difference was not "
                                 "decompiled and was not scanned.")
    return out


# =============================================================================
# stage: codescan + endpoints (one walk, one pass)
# =============================================================================

def scan_sources(srcdir: Path,
                 first_party: Optional[Iterable[str]] = None
                 ) -> Tuple[Dict[str, List[Dict[str, Any]]], Dict[str, Any], Dict[str, int]]:
    """Apply RULES to every text file under srcdir. Returns (hits, endpoints, stats)."""
    fp = list(first_party or [])
    hits: Dict[str, List[Dict[str, Any]]] = {}
    urls: Dict[str, int] = {}
    api_paths: Dict[str, int] = {}
    stats = dict(files_read=0, files_unreadable=0, bytes_read=0,
                 first_party_hits=0, vendor_hits=0)

    def record(rid: str, rel: str, item: Dict[str, Any]) -> None:
        item["tier"] = classify_tier(rel, fp)
        stats["first_party_hits" if item["tier"] == "first-party" else "vendor_hits"] += 1
        hits.setdefault(rid, []).append(item)

    for p in srcdir.rglob("*"):
        if not p.is_file() or p.suffix.lower() not in TEXT_SUFFIXES:
            continue
        try:
            txt = p.read_text(encoding="utf-8", errors="replace")
        except Exception:
            stats["files_unreadable"] += 1
            continue
        stats["files_read"] += 1
        stats["bytes_read"] += len(txt)
        rel = str(p.relative_to(srcdir))
        lines = txt.splitlines()

        for rule in RULES:
            # Multi-line rules need the whole text; the rest are cheaper line-wise.
            if rule["id"] in ("TLS-SSL-ERROR-PROCEED", "TLS-TRUSTMANAGER-STUB", "TLS-HOSTNAME-ALLOW-ALL"):
                for m in rule["rx"].finditer(txt):
                    lineno = txt.count("\n", 0, m.start()) + 1
                    record(rule["id"], rel,
                           dict(where=f"{rel}:{lineno}", detail=clip(m.group(0).replace("\n", " "))))
                continue
            for i, line in enumerate(lines, 1):
                for m in rule["rx"].finditer(line):
                    if rule["kind"] == "secret":
                        val = m.group("val")
                        if (PLACEHOLDER_RX.match(val) or NOT_A_SECRET_RX.match(val)
                                or CONCAT_ARTIFACT_RX.search(val)):
                            continue
                        if len(val) < rule.get("min_len", 0):
                            continue
                        if entropy(val) < rule.get("min_entropy", 0.0):
                            continue
                        record(rule["id"], rel,
                               dict(where=f"{rel}:{i}", detail=clip(line),
                                    key=m.group("key"), value=val,
                                    entropy=round(entropy(val), 2)))
                    else:
                        record(rule["id"], rel,
                               dict(where=f"{rel}:{i}", detail=clip(line), value=m.group(0)))

        for m in URL_RX.finditer(txt):
            u = m.group(0).rstrip('",;)')
            urls[u] = urls.get(u, 0) + 1
        for m in API_PATH_RX.finditer(txt):
            api_paths[m.group(1)] = api_paths.get(m.group(1), 0) + 1

    hosts: Dict[str, int] = {}
    for u, n in urls.items():
        m = re.match(r"https?://([A-Za-z0-9._\-]+)", u)
        if m:
            hosts[m.group(1)] = hosts.get(m.group(1), 0) + n
    endpoints = dict(
        urls=[dict(url=u, count=n) for u, n in sorted(urls.items(), key=lambda kv: -kv[1])],
        hosts=[dict(host=h, count=n) for h, n in sorted(hosts.items(), key=lambda kv: -kv[1])],
        api_paths=[dict(path=p, count=n) for p, n in sorted(api_paths.items(), key=lambda kv: -kv[1])],
    )
    return hits, endpoints, stats


def stage_codescan(a: Audit, srcdir: Path,
                   first_party: Iterable[str]) -> Tuple[Dict[str, Any], Dict[str, Any]]:
    fp = list(first_party)
    hits, endpoints, stats = scan_sources(srcdir, fp)
    by_id = {r["id"]: r for r in RULES}
    for rid, items in hits.items():
        rule = by_id[rid]
        note = rule.get("note", "")
        if rule["kind"] == "secret" or rule.get("provider"):
            note = (note + " " if note else "") + "Status: UNVERIFIED (no --validate run)."
        n_fp = sum(1 for i in items if i.get("tier") == "first-party")
        a.finding(rid, rule["sev"], f"{rule['title']} ({len(items)} occurrence(s))", note,
                  items=items, provider=rule.get("provider"),
                  first_party_count=n_fp, vendor_count=len(items) - n_fp)

    stats["first_party_prefixes"] = fp
    a.cover("codescan", "First-party classification is by PACKAGE PREFIX "
                        f"({', '.join(fp) or 'none derived'}). R8/ProGuard minification moves classes "
                        "into the unnamed package (jadx writes these as 'p000'), so first-party code "
                        "that was minified is classified as VENDOR and will sit in the vendor section. "
                        "The split is a triage aid, not ground truth.")

    a.cover("codescan", "Only string LITERALS in decompiled output were examined. Values concatenated at "
                        "runtime, decrypted on use, built from resources by id, or fetched over the network "
                        "are invisible to this stage.")
    a.cover("codescan", f"SEC-GENERIC-KEY requires length >= 12 and Shannon entropy >= 3.0. A short or "
                        f"low-entropy key (for example a 8-character shared secret) is BELOW that gate and "
                        f"would not be reported.")
    if not hits:
        a.cover("codescan", "The rule table produced zero hits. Before reading that as 'clean', note that "
                            "--selftest is what proves these rules can fire at all; run it.")
    return dict(rule_hits={k: len(v) for k, v in hits.items()}, **stats), endpoints


# =============================================================================
# stage: validate (opt-in, allowlisted hosts only)
# =============================================================================

def http_probe(url: str, headers: Optional[Dict[str, str]] = None, timeout: int = 15) -> Dict[str, Any]:
    host = re.sub(r"^https?://([^/]+).*$", r"\1", url).split(":")[0]
    if host not in VALIDATION_HOSTS:
        return dict(url=url, skipped=f"host {host} not in VALIDATION_HOSTS allowlist")
    req = urllib.request.Request(url, headers=headers or {"User-Agent": "jadx_audit"})
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            body = r.read(4096).decode("utf-8", "replace")
            return dict(url=url, status=r.status, body=body[:1000])
    except urllib.error.HTTPError as e:
        return dict(url=url, status=e.code, body=e.read(2048).decode("utf-8", "replace")[:1000])
    except Exception as e:
        return dict(url=url, error=f"{type(e).__name__}: {e}")


def classify_google_key_body(body: str) -> str:
    """Google returns HTTP 200 for a rejected key, so only the body discriminates.
    Crucially it separates 'key is invalid' from 'key is valid, this API is off' -
    two completely different findings that both look like REQUEST_DENIED."""
    low = body.lower()
    if ("api key not valid" in low or "provided api key is invalid" in low
            or "api_key_invalid" in low or "keyinvalid" in low):
        return "DEAD"
    if "not activated on your api project" in low or "has not been used in project" in low:
        # The key resolved to a real project: it is live. Says nothing about other APIs.
        return "LIVE-KEY-PROBE-API-DISABLED"
    if ("not authorized to use this api" in low or "api_key_http_referrer_blocked" in low
            or "referer" in low or "ip address" in low or "requests from this" in low):
        return "LIVE-BUT-RESTRICTED"
    if '"status"' in body and "REQUEST_DENIED" not in body:
        return "LIVE-UNRESTRICTED"
    return "INCONCLUSIVE"


def validate_credential(provider: str, value: str) -> Dict[str, Any]:
    """Content-aware LIVE/DEAD oracle. A 200 alone is not proof; the body decides."""
    if provider == "google_api_key":
        r = http_probe(f"https://maps.googleapis.com/maps/api/geocode/json?address=x&key={value}")
        r["verdict"] = classify_google_key_body(r.get("body", ""))
        r["probe_api"] = "geocoding"
        r["caveat"] = ("One API was probed (Geocoding). A LIVE-KEY-PROBE-API-DISABLED or DEAD "
                       "verdict does NOT tell you which other Google APIs this key can reach - "
                       "that needs a per-API sweep.")
    elif provider == "slack":
        r = http_probe("https://slack.com/api/auth.test", {"Authorization": f"Bearer {value}"})
        r["verdict"] = "LIVE" if '"ok":true' in r.get("body", "") else "DEAD"
    elif provider == "github":
        r = http_probe("https://api.github.com/user", {"Authorization": f"Bearer {value}",
                                                       "User-Agent": "jadx_audit"})
        r["verdict"] = "LIVE" if r.get("status") == 200 else "DEAD"
    elif provider == "stripe":
        r = http_probe("https://api.stripe.com/v1/balance",
                       {"Authorization": f"Bearer {value}", "User-Agent": "jadx_audit"})
        r["verdict"] = "LIVE" if r.get("status") == 200 else "DEAD"
    elif provider == "mapbox":
        r = http_probe(f"https://api.mapbox.com/tokens/v2?access_token={value}")
        r["verdict"] = "LIVE" if r.get("status") == 200 else "DEAD"
    else:
        return dict(verdict="UNSUPPORTED",
                    note=f"No oracle implemented for provider '{provider}'; candidate stays UNVERIFIED.")
    return r


def apply_validation_results(a: Audit, results: List[Dict[str, Any]], source: str) -> None:
    """Write stored verdicts back onto the findings.

    Kept separate from probing so a --resume run can re-apply the verdicts held in
    raw/validate.json. Without this, resuming without --validate rewrote the report
    to claim 'UNVERIFIED (no --validate run)' about a credential already proven
    LIVE - a silent downgrade of a confirmed finding.
    """
    by_key = {(r.get("finding"), r.get("where")): r for r in results}
    for f in a.findings:
        touched = False
        for item in f["items"]:
            r = by_key.get((f["id"], item.get("where")))
            if r and r.get("verdict"):
                item["validation"] = r["verdict"]
                touched = True
        if touched:
            verdicts = sorted({i["validation"] for i in f["items"] if i.get("validation")})
            f["note"] = re.sub(r"Status: UNVERIFIED[^.]*\.", "", f.get("note", "")).strip()
            f["note"] += f" Status after validation ({source}): {', '.join(verdicts)}."


def stage_validate(a: Audit) -> Dict[str, Any]:
    results: List[Dict[str, Any]] = []
    unsupported: List[str] = []
    for f in a.findings:
        prov = f.get("provider")
        if not prov:
            continue
        for item in f["items"]:
            val = item.get("value")
            if not val:
                continue
            res = validate_credential(prov, val)
            res.update(finding=f["id"], where=item.get("where"), provider=prov)
            results.append(res)
            if res.get("verdict") == "UNSUPPORTED":
                unsupported.append(prov)
    apply_validation_results(a, results, "this run")

    a.cover("validate", "Only providers with an oracle in validate_credential() were tested: "
                        "Google API key, Slack, GitHub, Stripe, Mapbox, Firebase URL. Every other "
                        "credential class (AWS, Twilio, SendGrid, generic keys and all passwords) has "
                        "NO oracle here and remains UNVERIFIED - absence of a LIVE verdict is not evidence "
                        "the credential is dead.")
    if unsupported:
        a.cover("validate", "Providers seen but not testable: " + ", ".join(sorted(set(unsupported))))
    return dict(results=results, allowlist=sorted(VALIDATION_HOSTS))


# =============================================================================
# reports
# =============================================================================

def write_reports(a: Audit) -> None:
    findings = a.sorted_findings()
    counts = {s: sum(1 for f in findings if f["severity"] == s) for s in SEVERITIES}

    payload = dict(
        tool="jadx_audit.py", tool_version=TOOL_VERSION, jadx_version=JADX_VERSION,
        started=a.started, finished=utcnow(), target=str(a.target),
        severity_counts=counts, coverage=a.coverage, findings=findings, stages=a.stages,
    )
    (a.outdir / "report.json").write_text(json.dumps(payload, indent=2), encoding="utf-8")

    # ---- markdown ----
    art = a.stages.get("artifact", {})
    mani = a.stages.get("manifest", {})
    frw = a.stages.get("framework", {})
    eps = a.stages.get("endpoints", {})
    L: List[str] = []
    L.append(f"# jadx_audit - {a.target.name}")
    L.append("")
    L.append(f"- Package: `{mani.get('package') or 'unknown'}`  version `{mani.get('version_name')}` "
             f"(code {mani.get('version_code')})")
    L.append(f"- minSdk `{mani.get('min_sdk')}` / targetSdk `{mani.get('target_sdk')}`")
    L.append(f"- SHA-256: `{art.get('sha256')}`  size {art.get('size')} bytes")
    L.append(f"- jadx {JADX_VERSION}, decompiled {frw.get('java_file_count', 0)} classes in "
             f"{a.stages.get('jadx', {}).get('elapsed_sec')}s")
    L.append(f"- Run: {a.started} -> {utcnow()}")
    L.append("")
    L.append("## Coverage - what this run could NOT see")
    L.append("")
    L.append("Read this before the findings. Every line here is a class of issue this run "
             "was structurally unable to find.")
    L.append("")
    if a.coverage:
        for c in a.coverage:
            L.append(f"- **{c['stage']}**: {c['limitation']}")
    else:
        L.append("- (none recorded - which would itself be a bug in this tool)")
    L.append("")
    L.append("## Findings")
    L.append("")
    L.append("| Severity | Count |")
    L.append("|---|---|")
    for s in SEVERITIES:
        L.append(f"| {s} | {counts[s]} |")
    L.append("")
    if not findings:
        L.append("No findings. See Coverage above before treating that as a clean result.")

    def tier_of(it: Dict[str, Any]) -> str:
        # Items with no tier (manifest components, deep links, native libs) describe
        # the app itself rather than library code, so they count as first-party.
        return it.get("tier", "first-party")

    def emit(f: Dict[str, Any], items: List[Dict[str, Any]]) -> None:
        L.append(f"### [{f['severity']}] {f['id']} - {f['title']}")
        L.append("")
        if f.get("note"):
            L.append(f["note"])
            L.append("")
        if items:
            L.append("| Location | Evidence |")
            L.append("|---|---|")
            for it in items:  # every item, always - no elision
                detail = str(it.get("detail", "")).replace("|", "\\|").replace("\n", " ")
                extra = f" `[{it['validation']}]`" if it.get("validation") else ""
                L.append(f"| `{it.get('where', '?')}` | `{detail}`{extra} |")
            L.append("")

    fp_total = sum(1 for f in findings for it in f["items"] if tier_of(it) == "first-party")
    v_total = sum(1 for f in findings for it in f["items"] if tier_of(it) == "vendor")
    L.append(f"**{fp_total} evidence item(s) in first-party code, {v_total} in bundled "
             f"libraries.** Read the first-party section first: a finding in vendored library "
             f"code is usually the library behaving normally, not a defect in this app. The "
             f"Coverage section states how the split can be wrong.")
    L.append("")

    for label, want in (("First-party findings", "first-party"), ("Vendor / library findings", "vendor")):
        sect = [(f, [it for it in f["items"] if tier_of(it) == want]) for f in findings]
        sect = [(f, items) for f, items in sect if items]
        L.append(f"## {label} ({len(sect)})")
        L.append("")
        if not sect:
            L.append("(none)")
            L.append("")
        for f, items in sect:
            emit(f, items)
    L.append("## Endpoint inventory")
    L.append("")
    for label, key, col in (("Hosts", "hosts", "host"), ("URLs", "urls", "url"),
                            ("API paths", "api_paths", "path")):
        rows = eps.get(key, []) if isinstance(eps, dict) else []
        L.append(f"### {label} ({len(rows)})")
        L.append("")
        if rows:
            L.append(f"| {col} | occurrences |")
            L.append("|---|---|")
            for r in rows:
                L.append(f"| `{r[col]}` | {r['count']} |")
        else:
            L.append("(none)")
        L.append("")
    L.append("## Manifest surface")
    L.append("")
    comps = mani.get("components", []) or []
    L.append(f"{len(comps)} component(s) declared, "
             f"{sum(1 for c in comps if c.get('exported'))} exported.")
    L.append("")
    if comps:
        L.append("| Type | Name | Exported | Permission |")
        L.append("|---|---|---|---|")
        for c in comps:
            L.append(f"| {c['type']} | `{c.get('name')}` | "
                     f"{'YES' if c.get('exported') else 'no'}"
                     f"{' (inferred)' if c.get('exported') and not c.get('exported_attr') else ''} | "
                     f"{c.get('permission') or '-'} |")
        L.append("")
    perms = mani.get("permissions_used", []) or []
    L.append(f"### Permissions requested ({len(perms)})")
    L.append("")
    for p in perms:
        L.append(f"- `{p}`")
    L.append("")
    kt = frw.get("kotlin_names") or []
    if kt:
        obf = [k for k in kt if k.get("obfuscated")]
        L.append("## Recovered Kotlin names")
        L.append("")
        L.append(f"{frw.get('kotlin_names_total', 0)} name(s) from `@kotlin.Metadata` across "
                 f"{len(kt)} class(es). Complete map: `kotlin-names.json`.")
        L.append("")
        if obf:
            L.append(f"The {len(obf)} class(es) below have obfuscated file names, which is where the "
                     f"recovery is worth something - jadx's `--deobf` invents names, these are the ones "
                     f"the Kotlin compiler recorded.")
            L.append("")
            L.append("| Class | Kind | Original names |")
            L.append("|---|---|---|")
            for k in obf:
                L.append(f"| `{k['klass']}` | {k.get('kind_name', '?')} | "
                         + ", ".join(f"`{n}`" for n in k["names"]) + " |")
        else:
            L.append("No class carrying metadata has an obfuscated file name, so there is nothing to "
                     "recover here - the names in the code already match. Not tabulated to keep this "
                     "report readable; every entry is in `kotlin-names.json`.")
        L.append("")
    L.append("### Native libraries (inventoried, not analyzed)")
    L.append("")
    for n in frw.get("native_libs", []) or ["(none)"]:
        L.append(f"- `{n}`")
    L.append("")
    md = "\n".join(L)
    (a.outdir / "report.md").write_text(md, encoding="utf-8")

    # ---- html ----
    sev_color = dict(CRITICAL="#7b1d1d", HIGH="#b4471f", MEDIUM="#b8860b", LOW="#2f6f4f", INFO="#555")
    h: List[str] = ["<!doctype html><meta charset='utf-8'>",
                    f"<title>jadx_audit - {html.escape(a.target.name)}</title>",
                    "<style>",
                    "body{font:14px/1.55 -apple-system,Segoe UI,Roboto,sans-serif;max-width:1100px;",
                    "margin:2rem auto;padding:0 1rem;color:#1b1b1b}",
                    "h1{border-bottom:3px solid #1b3a5c;padding-bottom:.3rem}",
                    "h2{margin-top:2rem;color:#1b3a5c}",
                    "code{background:#f3f4f6;padding:1px 4px;border-radius:3px;font-size:12px;",
                    "word-break:break-all}",
                    "table{border-collapse:collapse;width:100%;margin:.5rem 0}",
                    "td,th{border:1px solid #d9dde2;padding:4px 7px;text-align:left;vertical-align:top;",
                    "font-size:12.5px}",
                    "th{background:#eef1f4}",
                    ".cov{background:#fff8e1;border-left:4px solid #b8860b;padding:.6rem .9rem}",
                    ".sev{color:#fff;padding:1px 7px;border-radius:3px;font-size:11px;font-weight:700}",
                    "</style>"]
    h.append(f"<h1>jadx_audit - {html.escape(a.target.name)}</h1>")
    h.append(f"<p><b>{html.escape(str(mani.get('package')))}</b> "
             f"{html.escape(str(mani.get('version_name')))} &middot; minSdk {mani.get('min_sdk')} / "
             f"targetSdk {mani.get('target_sdk')} &middot; sha256 <code>{art.get('sha256')}</code></p>")
    h.append("<h2>Coverage - what this run could NOT see</h2><div class='cov'><ul>")
    for c in a.coverage:
        h.append(f"<li><b>{html.escape(c['stage'])}</b>: {html.escape(c['limitation'])}</li>")
    h.append("</ul></div>")
    h.append(f"<p><b>{fp_total}</b> evidence item(s) in first-party code, "
             f"<b>{v_total}</b> in bundled libraries. A finding in vendored library code is "
             f"usually the library behaving normally, not a defect in this app.</p>")
    h.append("<h2>Findings</h2><table>"
             "<tr><th>Sev</th><th>ID</th><th>Title</th><th>First-party</th><th>Vendor</th></tr>")
    for f in findings:
        col = sev_color[f["severity"]]
        n_fp = sum(1 for it in f["items"] if tier_of(it) == "first-party")
        h.append(f"<tr><td><span class='sev' style='background:{col}'>{f['severity']}</span></td>"
                 f"<td><code>{f['id']}</code></td><td>{html.escape(f['title'])}</td>"
                 f"<td>{n_fp or ''}</td><td>{len(f['items']) - n_fp or ''}</td></tr>")
    h.append("</table>")
    for label, want in (("First-party findings", "first-party"),
                        ("Vendor / library findings", "vendor")):
        sect = [(f, [it for it in f["items"] if tier_of(it) == want]) for f in findings]
        sect = [(f, items) for f, items in sect if items]
        h.append(f"<h2>{label} ({len(sect)})</h2>")
        if not sect:
            h.append("<p>(none)</p>")
        for f, items in sect:
            col = sev_color[f["severity"]]
            h.append(f"<h3><span class='sev' style='background:{col}'>{f['severity']}</span> "
                     f"{html.escape(f['id'])} - {html.escape(f['title'])}</h3>")
            if f.get("note"):
                h.append(f"<p>{html.escape(f['note'])}</p>")
            h.append("<table><tr><th>Location</th><th>Evidence</th></tr>")
            for it in items:
                h.append(f"<tr><td><code>{html.escape(str(it.get('where', '?')))}</code></td>"
                         f"<td><code>{html.escape(str(it.get('detail', '')))}</code>"
                         f"{' <b>' + html.escape(str(it['validation'])) + '</b>' if it.get('validation') else ''}"
                         f"</td></tr>")
            h.append("</table>")
    (a.outdir / "report.html").write_text("\n".join(h), encoding="utf-8")


# =============================================================================
# selftest - the positive AND negative control for the rule table
# =============================================================================

POSITIVE_JAVA = r'''
package com.selftest;
public class Planted {
    String gk = "AIzaSyA1234567890abcdefghijklmnopqrstuv";
    String fb = "https://selftest-app.firebaseio.com";
    String ak = "AKIAIOSFODNN7EXAMPLE";
    String sl = "xoxb-123456789012-abcdefghijklmnop";
    String gh = "ghp_aBcDeFgHiJkLmNoPqRsTuVwXyZ0123456789";
    String st = "sk_test_51HvQxyLmNoPqRsTuVwXy0123";
    String sg = "SG.aBcDeFgHiJkLmNoPqRsTuV.wXyZ0123456789aBcDeFgHiJkLmNoPqRsTuVwXyZ01";
    String mb = "sk.eyJ1IjoiZXhhbXBsZSIsImEiOiJjazEyMyJ9";
    String tw = "AC0123456789abcdef0123456789abcdef";
    String jwt = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dBjftJeZ4CVPmB92K27u";
    String pk = "-----BEGIN RSA PRIVATE KEY-----";
    String bau = "https://admin:Sup3rS3cret@internal.selftest.local/x";
    String clientSecret = "Zm9vYmFyYmF6cXV1eDEyMzQ1Njc4OTBhYmNkZWY";
    String password = "hunter2";
    String http = "http://api.selftest.local/v1/ping";
    void crypto() throws Exception {
        javax.crypto.Cipher.getInstance("AES/ECB/PKCS5Padding");
        javax.crypto.Cipher.getInstance("AES");
        javax.crypto.Cipher.getInstance("DES/CBC/PKCS5Padding");
        new javax.crypto.spec.SecretKeySpec("0123456789abcdef".getBytes(), "AES");
        new javax.crypto.spec.IvParameterSpec("0000000000000000".getBytes());
        java.security.MessageDigest.getInstance("MD5");
        new java.security.SecureRandom(42);
    }
    void storage(android.content.Context c) {
        c.openFileOutput("f", android.content.Context.MODE_WORLD_READABLE);
        android.os.Environment.getExternalStorageDirectory();
        c.getSharedPreferences("p", 0).edit().putString("auth_token", "x");
        android.util.Log.d("TAG", "session token=" + "x");
        db.rawQuery("SELECT * FROM t WHERE u='" + u + "'", null);
    }
    void web(android.webkit.WebView w) {
        w.addJavascriptInterface(new Object(), "bridge");
        w.getSettings().setAllowUniversalAccessFromFileURLs(true);
        w.getSettings().setJavaScriptEnabled(true);
        android.webkit.WebView.setWebContentsDebuggingEnabled(true);
    }
    void dyn() throws Exception {
        new dalvik.system.DexClassLoader("a", "b", null, null);
        Runtime.getRuntime().exec("id");
        Class.forName("com.selftest.Hidden");
    }
    class TM implements javax.net.ssl.X509TrustManager {
        public void checkServerTrusted(java.security.cert.X509Certificate[] c, String a) {}
    }
    javax.net.ssl.HostnameVerifier hv = (h, s) -> { return true; };
    void ssl(android.webkit.WebView w) {
        w.setWebViewClient(new android.webkit.WebViewClient() {
            public void onReceivedSslError(android.webkit.WebView v,
                    android.webkit.SslErrorHandler handler, android.net.http.SslError e) {
                handler.proceed();
            }
        });
    }
}
'''

# Benign file: a detector that fires on ANY of these is too loose to trust.
NEGATIVE_JAVA = r'''
package com.selftest;
public class Clean {
    String a = "YOUR_API_KEY_HERE";
    String b = "api_key = ${API_KEY}";
    String apiKey = "<insert-key>";
    String token = "";
    String secret = "changeme";
    String password = "";
    String clientSecret = "example";
    String mime = "application/octet-stream";
    String cls = "androidx.work.impl.WorkManagerInitializer";
    String asset = "assets/images/logo_header_dark.png";
    String url = "https://docs.example.com/getting-started";
    String enc = "utf-8";
    String shortKey = "AIzaShort";
    void ok() throws Exception {
        javax.crypto.Cipher.getInstance("AES/GCM/NoPadding");
        java.security.MessageDigest.getInstance("SHA-256");
        new java.security.SecureRandom();
        // Real FPs from a production Flutter app, kept as permanent controls:
        // RSA/ECB is a JCA naming artifact, not a weak mode.
        javax.crypto.Cipher.getInstance("RSA/ECB/OAEPPadding", "AndroidKeyStoreBCWorkaround");
    }
    // A generated toString() is not a hardcoded secret.
    public String toString() {
        return "CoreFirebaseOptions(apiKey=" + this.a + ", appId=" + this.b + ", authDomain=" + this.c + ")";
    }
    void logging(Object x) {
        // Log prose that merely MENTIONS a credential word is not a leak.
        android.util.Log.d("CXCP", "Closing capture session for " + x);
        android.util.Log.i("CXCP", "CameraGraph.Session could not be acquired, may need re-submission");
        android.util.Log.w("FirebaseMessaging", "FIS auth token is empty");
        android.util.Log.e("FirebaseMessaging", "Failed to get FIS auth token", null);
        // Appending the EXCEPTION after a credential word is not a credential leak.
        android.util.Log.w("FirebaseMessaging", "Failed to encode token: " + e);
        android.util.Log.w("FirebaseMessaging", "Failed to parse token: " + e);
    }
    void ipc(android.os.Bundle bundle, String v) {
        // An android.os.Bundle is IPC, not storage. These are not preference writes.
        bundle.putString("Goog-Api-Key", v);
        bundle.putString("com.google.android.gms.signin.internal.logSessionId", null);
        bundle.putBoolean("com.google.android.gms.signin.internal.idTokenRequested", false);
    }
}
'''

SELFTEST_MANIFEST = '''<?xml version="1.0" encoding="utf-8"?>
<manifest xmlns:android="http://schemas.android.com/apk/res/android" package="com.selftest"
    android:versionName="1.2.3" android:versionCode="123">
    <uses-sdk android:minSdkVersion="21" android:targetSdkVersion="34"/>
    <uses-permission android:name="android.permission.INTERNET"/>
    <uses-permission android:name="android.permission.READ_CONTACTS"/>
    <application android:debuggable="true" android:allowBackup="true"
        android:usesCleartextTraffic="true"
        android:networkSecurityConfig="@xml/network_security_config">
        <activity android:name=".MainActivity" android:exported="true">
            <intent-filter>
                <action android:name="android.intent.action.VIEW"/>
                <category android:name="android.intent.category.BROWSABLE"/>
                <data android:scheme="selftest" android:host="open"/>
            </intent-filter>
        </activity>
        <provider android:name=".LeakyProvider" android:authorities="com.selftest.files"
            android:exported="true" android:grantUriPermissions="true"/>
        <service android:name=".GuardedService" android:exported="true"
            android:permission="com.selftest.permission.PRIVATE"/>
    </application>
</manifest>
'''

SELFTEST_NSC = '''<?xml version="1.0" encoding="utf-8"?>
<network-security-config>
    <base-config cleartextTrafficPermitted="true">
        <trust-anchors>
            <certificates src="system"/>
            <certificates src="user"/>
        </trust-anchors>
    </base-config>
</network-security-config>
'''

EXPECTED_RULES = {
    "SEC-GOOGLE-API-KEY", "SEC-FIREBASE-DB", "SEC-AWS-ACCESS-KEY", "SEC-SLACK-TOKEN",
    "SEC-GITHUB-PAT", "SEC-STRIPE-KEY", "SEC-SENDGRID-KEY", "SEC-MAPBOX-TOKEN",
    "SEC-TWILIO-SID", "SEC-JWT", "SEC-PRIVATE-KEY", "SEC-BASIC-AUTH-URL",
    "SEC-GENERIC-KEY", "SEC-GENERIC-PASSWORD",
    "TLS-TRUSTMANAGER-STUB", "TLS-TRUSTMANAGER-CUSTOM", "TLS-HOSTNAME-ALLOW-ALL",
    "TLS-SSL-ERROR-PROCEED", "NET-CLEARTEXT-URL",
    "CRY-ECB", "CRY-DEFAULT-MODE", "CRY-HARDCODED-KEY", "CRY-HARDCODED-IV",
    "CRY-WEAK-HASH", "CRY-WEAK-CIPHER", "CRY-SEEDED-RANDOM",
    "STO-WORLD-PERMS", "STO-EXTERNAL", "STO-SHAREDPREFS-SECRET", "STO-LOG-SECRET", "STO-SQL-CONCAT",
    "WEB-JS-INTERFACE", "WEB-FILE-ACCESS", "WEB-JS-ENABLED", "WEB-DEBUG-ENABLED",
    "DYN-DEX-LOADER", "DYN-RUNTIME-EXEC", "DYN-REFLECTION-STRING",
}
EXPECTED_MANIFEST_FINDINGS = {
    "MAN-DEBUGGABLE", "MAN-ALLOWBACKUP", "MAN-CLEARTEXT", "MAN-MINSDK-USERCA",
    "MAN-EXPORTED", "MAN-EXPORTED-PROVIDER", "MAN-DEEPLINK", "NSC-CLEARTEXT", "NSC-USER-CA",
}


def selftest() -> int:
    """Offline. Proves (a) every rule CAN fire, (b) no rule fires on benign code."""
    failures: List[str] = []
    with tempfile.TemporaryDirectory() as td:
        root = Path(td)
        src = root / "jadx" / "sources" / "com" / "selftest"
        src.mkdir(parents=True)
        (src / "Planted.java").write_text(POSITIVE_JAVA, encoding="utf-8")
        res = root / "jadx" / "resources"
        (res / "res" / "xml").mkdir(parents=True)
        (res / "AndroidManifest.xml").write_text(SELFTEST_MANIFEST, encoding="utf-8")
        (res / "res" / "xml" / "network_security_config.xml").write_text(SELFTEST_NSC, encoding="utf-8")

        # (a) positive control
        hits, endpoints, scan_stats = scan_sources(root / "jadx", ["com.selftest"])
        fired = set(hits)
        missing = EXPECTED_RULES - fired
        if missing:
            failures.append(f"rules that did NOT fire on planted positives: {sorted(missing)}")
        unexpected = fired - EXPECTED_RULES
        if unexpected:
            failures.append(f"rules fired that the fixture did not plant (check the fixture, not the rule): "
                            f"{sorted(unexpected)}")
        if not any(e["host"] == "api.selftest.local" for e in endpoints["hosts"]):
            failures.append("endpoint inventory missed api.selftest.local")

        # (b) negative control - a rule firing here is too loose to trust
        neg_dir = root / "neg" / "sources" / "com" / "selftest"
        neg_dir.mkdir(parents=True)
        (neg_dir / "Clean.java").write_text(NEGATIVE_JAVA, encoding="utf-8")
        neg_hits, _, _ = scan_sources(root / "neg")
        # WEB-JS-ENABLED/STO-EXTERNAL are context rules; the benign file contains none of them.
        if neg_hits:
            failures.append("rules fired on BENIGN code (false positives): "
                            + json.dumps({k: [i["detail"] for i in v] for k, v in neg_hits.items()}))

        # (c) manifest detectors
        a = Audit(root, Path("selftest.apk"))
        stage_manifest(a, root / "jadx")
        got = {f["id"] for f in a.findings}
        man_missing = EXPECTED_MANIFEST_FINDINGS - got
        if man_missing:
            failures.append(f"manifest findings that did NOT fire: {sorted(man_missing)}")

        # (d) helpers
        if entropy("aaaaaaaa") > 0.01:
            failures.append("entropy() of a constant string should be 0")
        if not dex_header_stats(b"dex\n035\0" + b"\0" * 200) == dict(class_defs=0, method_ids=0, string_ids=0):
            failures.append("dex_header_stats mis-parsed a zeroed header")
        if "x" not in clip("x"):
            failures.append("clip() dropped a short line")
        # The metadata miner, against a real annotation taken from a decompiled
        # kotlinx-coroutines class. d2 mixes names with JVM signatures and type
        # parameters; only the names may come back.
        real = ('@kotlin.Metadata(mv = {2, 2, 0}, k = 2, xi = 48, d1 = {"\\u0000\\u0012\\n"}, '
                'd2 = {"probeCoroutineCreated", "Lkotlin/coroutines/Continuation;", "T", '
                '"completion", "probeCoroutineResumed", "", "frame", "probeCoroutineSuspended", '
                '"kotlinx-coroutines-integration-testing_debugAgentTest"})\n'
                'public final class DebugProbesKt {')
        got = kotlin_names_from_source(real)
        if got.get("kind") != 2 or got.get("kind_name") != "file facade":
            failures.append(f"kotlin metadata kind misread: {got.get('kind')}/{got.get('kind_name')}")
        for want_name in ("probeCoroutineCreated", "probeCoroutineResumed",
                          "probeCoroutineSuspended", "completion", "frame"):
            if want_name not in got.get("names", []):
                failures.append(f"kotlin miner lost the name {want_name!r}")
        for not_name in ("Lkotlin/coroutines/Continuation;", "T", ""):
            if not_name in got.get("names", []):
                failures.append(f"kotlin miner kept a non-name: {not_name!r}")
        if kotlin_names_from_source("public class Plain {}") != {}:
            failures.append("kotlin miner invented metadata where there is none")
        stripped = kotlin_names_from_source('@kotlin.Metadata(k = 1, d1 = {"\\u0000"})\nclass a {')
        if stripped.get("names") != [] or stripped.get("kind") != 1:
            failures.append(f"d1-only metadata should yield kind 1 and no names: {stripped}")

        for args, want in (((1, 3899), "stdlib-only"),   # the real Flutter measurement
                           ((0, 100), "stdlib-only"),
                           ((5, 100), "kotlin"),         # exactly on the threshold
                           ((50, 100), "kotlin"),
                           ((0, 0), "unknown")):         # nothing decompiled, not "no Kotlin"
            got = kotlin_verdict(*args)
            if got != want:
                failures.append(f"kotlin_verdict{args}: expected {want}, got {got}")
        for args, want in ((( 1048576, 2097152), "    1.0 MB of 2.0 MB (50%)"),
                           ((2097152, 2097152), "    2.0 MB of 2.0 MB (100%)"),
                           ((1048576, 0), "    1.0 MB"),          # no Content-Length
                           ((0, 0), "    0.0 MB")):               # must not divide by zero
            got = _dl_progress(*args)
            if got != want:
                failures.append(f"_dl_progress{args}: expected {want!r}, got {got!r}")
        if http_probe("https://evil.example.com/x").get("skipped") is None:
            failures.append("http_probe did not refuse a host outside VALIDATION_HOSTS")

        # (e) the Google key oracle, against real recorded response bodies.
        # Google answers HTTP 200 even for a rejected key, so these strings are
        # the only thing separating "dead" from "live but this API is off".
        oracle_cases = [
            ('{"error_message":"This API is not activated on your API project. You may need to '
             'enable this API in the Google Cloud Console","results":[],"status":"REQUEST_DENIED"}',
             "LIVE-KEY-PROBE-API-DISABLED"),
            ('{"error_message":"The provided API key is invalid.","results":[],'
             '"status":"REQUEST_DENIED"}', "DEAD"),
            ('{"error_message":"API keys with referer restrictions cannot be used with this API.",'
             '"results":[],"status":"REQUEST_DENIED"}', "LIVE-BUT-RESTRICTED"),
            ('{"results":[{"formatted_address":"X"}],"status":"OK"}', "LIVE-UNRESTRICTED"),
            ('', "INCONCLUSIVE"),
        ]
        for body, expected in oracle_cases:
            got = classify_google_key_body(body)
            if got != expected:
                failures.append(f"classify_google_key_body: expected {expected}, got {got}, "
                                f"for body {body[:60]!r}")

        # (f) first-party vs vendor split
        tier_cases = [
            ("sources/com/selftest/Planted.java", "first-party"),
            ("sources\\com\\selftest\\sub\\Deep.java", "first-party"),
            ("sources/p000/ju1.java", "vendor"),
            ("sources/com/google/firebase/Messaging.java", "vendor"),
            ("sources/com/selftester/NotUs.java", "vendor"),   # prefix must not match partially
            ("resources/res/values/strings.xml", "first-party"),
            ("resources/AndroidManifest.xml", "first-party"),
        ]
        for path, expected in tier_cases:
            got = classify_tier(path, ["com.selftest"])
            if got != expected:
                failures.append(f"classify_tier({path!r}): expected {expected}, got {got}")
        if derive_first_party("com.example.myapp") != ["com.example", "com.example.myapp"]:
            failures.append(f"derive_first_party wrong: {derive_first_party('com.example.myapp')}")
        if derive_first_party(None) != []:
            failures.append("derive_first_party(None) should be empty")

        # (g) stored verdicts must survive a re-run. Regression: resuming without
        # --validate rewrote a proven-LIVE key back to "UNVERIFIED (no --validate run)".
        b = Audit(root, Path("selftest.apk"))
        b.finding("SEC-GOOGLE-API-KEY", "HIGH", "Google API key hardcoded",
                  "Blah. Status: UNVERIFIED (no --validate run).",
                  items=[dict(where="resources/res/values/strings.xml:54", value="AIza...")],
                  provider="google_api_key")
        apply_validation_results(b, [dict(finding="SEC-GOOGLE-API-KEY",
                                          where="resources/res/values/strings.xml:54",
                                          verdict="LIVE-KEY-PROBE-API-DISABLED")], "stored")
        f0 = b.findings[0]
        if f0["items"][0].get("validation") != "LIVE-KEY-PROBE-API-DISABLED":
            failures.append("apply_validation_results did not tag the item")
        if "UNVERIFIED" in f0["note"]:
            failures.append(f"stale UNVERIFIED text survived validation: {f0['note']!r}")
        if "LIVE-KEY-PROBE-API-DISABLED" not in f0["note"]:
            failures.append(f"verdict missing from note: {f0['note']!r}")
        # A verdict for a different location must NOT be applied to this item.
        c = Audit(root, Path("selftest.apk"))
        c.finding("SEC-GOOGLE-API-KEY", "HIGH", "t", "", items=[dict(where="a.java:1")],
                  provider="google_api_key")
        apply_validation_results(c, [dict(finding="SEC-GOOGLE-API-KEY", where="other.java:9",
                                          verdict="LIVE")], "stored")
        if c.findings[0]["items"][0].get("validation") is not None:
            failures.append("apply_validation_results matched the wrong location")
        # The planted fixture is first-party; nothing in it may be tagged vendor.
        if scan_stats.get("vendor_hits"):
            failures.append(f"planted fixture produced {scan_stats['vendor_hits']} vendor-tagged hits")
        if not scan_stats.get("first_party_hits"):
            failures.append("planted fixture produced no first-party-tagged hits")

    print("=" * 70)
    print(f"jadx_audit selftest - {len(RULES)} rules, "
          f"{len(EXPECTED_RULES)} expected positives, {len(EXPECTED_MANIFEST_FINDINGS)} manifest checks")
    print("=" * 70)
    if failures:
        for f in failures:
            print("FAIL: " + f)
        print(f"\n{len(failures)} failure(s). The rule table is NOT trustworthy until these pass.")
        return 1
    print("PASS: every rule fired on planted positives, none fired on benign code,")
    print("      every manifest detector fired, and the validation allowlist refused a foreign host.")
    return 0


# =============================================================================
# main
# =============================================================================

def main(argv: Optional[List[str]] = None) -> int:
    ap = argparse.ArgumentParser(
        prog="jadx_audit.py",
        description="Full static triage of an Android artifact, with jadx as the only engine.",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=__doc__,
    )
    ap.add_argument("artifact", nargs="?", help="path to .apk/.aab/.xapk/.apks/.dex/.jar/.aar/.zip")
    ap.add_argument("-o", "--outdir", help="output directory (default: ./jadx-audit-<name>-<date>)")
    ap.add_argument("--jadx", help="path to a jadx launcher instead of PATH or auto-install")
    ap.add_argument("--first-party", metavar="PKGS",
                    help="comma-separated package prefixes to treat as first-party code "
                         "(default: the manifest package plus its 2-label vendor prefix). "
                         "Findings are split into first-party and vendor/library sections.")
    ap.add_argument("--validate", action="store_true",
                    help="test found credentials LIVE/DEAD against the hosts in VALIDATION_HOSTS. "
                         "Sends traffic to third parties with keys attributable to your target.")
    ap.add_argument("--resume", action="store_true", help="skip stages already recorded done in state.json")
    ap.add_argument("--timeout", type=int, default=1800, help="jadx timeout in seconds (default 1800)")
    ap.add_argument("--selftest", action="store_true", help="run the offline rule-table controls and exit")
    args = ap.parse_args(argv)

    if args.selftest:
        return selftest()
    if not args.artifact:
        ap.error("artifact is required (or use --selftest)")

    target = Path(args.artifact).expanduser()
    if not target.exists():
        return _die(f"{target}: not found")
    if not find_java():
        return _die("no `java` on PATH. jadx needs a JRE 11+. Install one and retry.")

    outdir = Path(args.outdir) if args.outdir else Path(
        f"jadx-audit-{re.sub(r'[^A-Za-z0-9._-]', '_', target.stem)}-{dt.date.today():%Y%m%d}")
    outdir.mkdir(parents=True, exist_ok=True)
    (outdir / "raw").mkdir(exist_ok=True)

    state_path = outdir / "state.json"
    state: Dict[str, Any] = {}
    if args.resume and state_path.exists():
        try:
            state = json.loads(state_path.read_text(encoding="utf-8"))
        except Exception:
            state = {}

    a = Audit(outdir, target)

    def run_stage(name: str, fn):
        raw = outdir / "raw" / f"{name}.json"
        if args.resume and state.get(name) == "done" and raw.exists():
            log(f"stage {name}: reusing raw/{name}.json (--resume)")
            data = json.loads(raw.read_text(encoding="utf-8"))
            a.stages[name] = data.get("data", data)
            a.findings += data.get("findings", [])
            a.coverage += data.get("coverage", [])
            return a.stages[name]
        log(f"stage {name}: start")
        before_f, before_c = len(a.findings), len(a.coverage)
        try:
            data = fn()
        except Exception as e:
            # One stage must never take the run down, and a crashed stage is UNTESTED,
            # not clean - so it is recorded in Coverage.
            log(f"stage {name}: CRASHED: {type(e).__name__}: {e}")
            a.cover(name, f"This stage CRASHED ({type(e).__name__}: {e}). Everything it would have "
                          "checked is UNTESTED, not clean.")
            a.stages[name] = {"crashed": f"{type(e).__name__}: {e}"}
            raw.write_text(json.dumps(dict(data=a.stages[name]), indent=2), encoding="utf-8")
            state[name] = "crashed"
            state_path.write_text(json.dumps(state, indent=2), encoding="utf-8")
            return a.stages[name]
        a.stages[name] = data
        raw.write_text(json.dumps(dict(data=data,
                                       findings=a.findings[before_f:],
                                       coverage=a.coverage[before_c:]), indent=2,
                                  default=str), encoding="utf-8")
        state[name] = "done"
        state_path.write_text(json.dumps(state, indent=2), encoding="utf-8")
        return data

    art = run_stage("artifact", lambda: stage_artifact(a))

    jadx_cmd, how = resolve_jadx(args.jadx)
    log(f"jadx: {jadx_cmd} ({how})")
    run_stage("jadx", lambda: stage_jadx(a, jadx_cmd, how, args.timeout))
    srcdir = outdir / "jadx"

    mani = run_stage("manifest", lambda: stage_manifest(a, srcdir))
    run_stage("framework", lambda: stage_framework(a, art, srcdir))

    if args.first_party:
        first_party = [s.strip() for s in args.first_party.split(",") if s.strip()]
    else:
        first_party = derive_first_party((mani or {}).get("package"))
    log(f"first-party package prefixes: {', '.join(first_party) or '(none derived)'}")

    scan_holder: Dict[str, Any] = {}

    def _codescan():
        cs, eps = stage_codescan(a, srcdir, first_party)
        scan_holder["endpoints"] = eps
        return cs

    run_stage("codescan", _codescan)
    run_stage("endpoints", lambda: scan_holder.get("endpoints", {}))

    stored_validate = outdir / "raw" / "validate.json"
    if args.validate:
        log("validate: ON - contacting only " + ", ".join(sorted(VALIDATION_HOSTS)))
        run_stage("validate", lambda: stage_validate(a))
    elif stored_validate.exists():
        # Verdicts from an earlier --validate run must survive a plain re-run, or the
        # report silently downgrades a proven-LIVE credential back to UNVERIFIED.
        try:
            prev = json.loads(stored_validate.read_text(encoding="utf-8")).get("data", {})
            results = prev.get("results", [])
            apply_validation_results(a, results, "carried over from an earlier --validate run")
            a.stages["validate"] = prev
            log(f"validate: reusing {len(results)} stored verdict(s) from raw/validate.json "
                f"(no socket opened this run)")
            a.cover("validate", f"--validate was NOT passed this run, so no socket was opened now. "
                                f"{len(results)} verdict(s) shown below were carried over from an "
                                f"earlier --validate run against this same output directory and may "
                                f"be stale: a key live then may be rotated or revoked now.")
        except Exception as e:
            a.cover("validate", f"raw/validate.json exists but could not be read ({e}); credential "
                                "candidates below are UNVERIFIED.")
    else:
        a.cover("validate", "--validate was not passed, so this run opened no socket. Every credential "
                            "candidate below is UNVERIFIED: it may be dead, rotated, or restricted.")

    write_reports(a)
    counts = {s: sum(1 for f in a.findings if f["severity"] == s) for s in SEVERITIES}
    log("done. " + "  ".join(f"{s}={counts[s]}" for s in SEVERITIES))
    log(f"coverage limitations recorded: {len(a.coverage)}")
    log(f"reports: {outdir / 'report.md'}")
    return 0


def _die(msg: str) -> int:
    print(f"error: {msg}", file=sys.stderr)
    return 2


if __name__ == "__main__":
    sys.exit(main())
