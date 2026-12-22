"""Static scan of an Android APK for post-quantum and classical cryptography.

The APK is only read, never installed or run. Nothing here proves a feature is
switched on: a name in the code shows the code is shipped, not that it is used.

What it reports
  * manifest: package name, version, SDK levels (from the binary AndroidManifest.xml)
  * signing: the certificate(s) that sign the APK and their key algorithm
    (v1 META-INF/*.RSA|*.EC|*.DSA, and the v2/v3 APK Signing Block)
  * libraries: known crypto / messaging libraries detected by class path or .so name
  * terms: post-quantum and classical algorithm names found in DEX and native code
"""
from __future__ import annotations

import hashlib
import io
import re
import struct
import subprocess
import tempfile
import urllib.request
import zipfile
from pathlib import Path

MAX_APK_BYTES = 300 * 1024 * 1024        # download cap
MAX_ENTRY_BYTES = 200 * 1024 * 1024      # per DEX / .so read cap (zip-bomb guard)
MAX_TOTAL_READ = 1200 * 1024 * 1024      # total uncompressed bytes we will read

# Short tokens such as "pq3" or "hqc" are left out: they also occur as obfuscated
# identifiers in minified code (17 "pq3" hits in Signal 8.37.3, which has no PQ3).
PQ_TERMS = {
    "ML-KEM / Kyber": rb"kyber|ml[-_]?kem|mlkem",
    "X-Wing": rb"x[-_]?wing",
    "sntrup761": rb"sntrup",
    "Classic McEliece": rb"mceliece",
    "FrodoKEM": rb"frodokem",
    "ML-DSA / Dilithium": rb"dilithium|ml[-_]?dsa|mldsa",
    "SLH-DSA / SPHINCS+": rb"sphincs|slh[-_]?dsa",
    "Falcon / FN-DSA": rb"fn[-_]?dsa|falcon512|falcon1024|falcon-512|falcon-1024",
    "PQXDH": rb"pqxdh",
    "SPQR / Triple Ratchet": rb"\bspqr\b|sparse[_ ]?post[_ ]?quantum|triple[_ ]?ratchet",
    "liboqs": rb"liboqs|openquantumsafe",
    "libcrux": rb"libcrux",
}
CLASSICAL_TERMS = {
    "X25519 / Curve25519": rb"x25519|curve25519",
    "Ed25519": rb"ed25519",
    "P-256 / secp256r1": rb"secp256r1|prime256v1|p-256",
    "RSA": rb"rsa/ecb|rsa/none|sha256withrsa|rsassa|rsa-oaep|rsa_pkcs1",
    "Finite-field DH": rb"diffiehellman|dh_compute_key|\bdh2048\b",
}
LIBRARIES = {
    # name: (patterns in DEX/class paths or .so file names, note)
    "libsignal": ([rb"org/signal/libsignal", rb"libsignal_jni"], "Signal Protocol library (PQXDH and SPQR in recent versions)"),
    "Bouncy Castle PQC": ([rb"org/bouncycastle/pqc"], "Java crypto library; its pqc package has ML-KEM/ML-DSA"),
    "Bouncy Castle": ([rb"org/bouncycastle/crypto"], "Java crypto library"),
    "matrix-rust-sdk / vodozemac": ([rb"libmatrix_sdk_ffi", rb"org/matrix/rustcomponents", rb"vodozemac"], "Matrix Olm/Megolm in Rust"),
    "libolm": ([rb"libolm\.so", rb"org/matrix/olm"], "Legacy Matrix Olm library (C++)"),
    "OpenMLS": ([rb"openmls"], "Messaging Layer Security (RFC 9420)"),
    "Wire core-crypto": ([rb"libcore_crypto_ffi", rb"com/wire/crypto"], "Wire's MLS/Proteus library"),
    "libsodium": ([rb"libsodium", rb"com/goterl/lazysodium", rb"org/libsodium"], "Classical NaCl-style crypto"),
    "TDLib / Telegram native": ([rb"libtmessages", rb"org/telegram/tgnet", rb"libtdjni"], "Telegram MTProto"),
    "Conscrypt / BoringSSL": ([rb"libconscrypt", rb"org/conscrypt"], "TLS provider; may offer ML-KEM hybrids for transport"),
    "liboqs": ([rb"liboqs", rb"org/openquantumsafe"], "Open Quantum Safe library"),
    "SimpleX core": ([rb"libsimplex", rb"chat/simplex/common"], "SimpleX (Haskell core)"),
    "WebRTC": ([rb"libjingle_peerconnection", rb"org/webrtc"], "Calls; DTLS-SRTP transport"),
}


def download(url: str, ua: str, dest: Path) -> dict:
    if not url.lower().startswith("https://"):
        raise ValueError("APK link must start with https://")
    req = urllib.request.Request(url, headers={"User-Agent": ua, "Accept": "application/vnd.android.package-archive,*/*"})
    h = hashlib.sha256()
    n = 0
    with urllib.request.urlopen(req, timeout=60) as r, dest.open("wb") as f:
        final = r.geturl()
        if not final.lower().startswith("https://"):
            raise ValueError("APK link redirected to a non-https address")
        declared = int(r.headers.get("Content-Length") or 0)
        if declared > MAX_APK_BYTES:
            raise ValueError(f"APK is {declared/1e6:.0f} MB; the limit is {MAX_APK_BYTES/1e6:.0f} MB")
        while True:
            chunk = r.read(1 << 20)
            if not chunk:
                break
            n += len(chunk)
            if n > MAX_APK_BYTES:
                raise ValueError(f"APK is larger than {MAX_APK_BYTES/1e6:.0f} MB")
            h.update(chunk)
            f.write(chunk)
    return {"bytes": n, "sha256": h.hexdigest(), "final_url": final}


# ------------------------------------------------------------ binary AndroidManifest.xml
ATTR_IDS = {0x0101021B: "versionCode", 0x0101021C: "versionName", 0x0101020C: "minSdkVersion", 0x01010270: "targetSdkVersion"}


def _strings(buf: bytes, off: int) -> list[str]:
    _t, hsize, _size, count, _styles, flags, s_start, _st = struct.unpack_from("<HHIIIIII", buf, off)
    utf8 = bool(flags & 0x100)
    offs = struct.unpack_from(f"<{count}I", buf, off + hsize)
    base = off + s_start
    out = []
    for o in offs:
        p = base + o
        try:
            if utf8:
                n = buf[p]; p += 2 if n & 0x80 else 1           # char length
                n = buf[p]
                if n & 0x80:
                    n = ((n & 0x7F) << 8) | buf[p + 1]; p += 2
                else:
                    p += 1
                out.append(buf[p:p + n].decode("utf-8", "replace"))
            else:
                n = struct.unpack_from("<H", buf, p)[0]; p += 2
                if n & 0x8000:
                    n = ((n & 0x7FFF) << 16) | struct.unpack_from("<H", buf, p)[0]; p += 2
                out.append(buf[p:p + 2 * n].decode("utf-16-le", "replace"))
        except Exception:  # noqa: BLE001
            out.append("")
    return out


def parse_manifest(buf: bytes) -> dict:
    res: dict = {}
    if len(buf) < 8 or struct.unpack_from("<H", buf, 0)[0] != 0x0003:
        return {"error": "not a binary manifest"}
    strings: list[str] = []
    resmap: list[int] = []
    off = struct.unpack_from("<H", buf, 2)[0]
    while off + 8 <= len(buf):
        ctype, _hs, csize = struct.unpack_from("<HHI", buf, off)
        if csize == 0:
            break
        if ctype == 0x0001:
            strings = _strings(buf, off)
        elif ctype == 0x0180:
            resmap = list(struct.unpack_from(f"<{(csize - 8) // 4}I", buf, off + 8))
        elif ctype == 0x0102:
            name_i = struct.unpack_from("<I", buf, off + 20)[0]
            a_start, a_size, a_count = struct.unpack_from("<HHH", buf, off + 24)
            tag = strings[name_i] if name_i < len(strings) else ""
            if tag in ("manifest", "uses-sdk"):
                for i in range(a_count):
                    a = off + 16 + a_start + i * a_size
                    _ns, an, raw, _sz, _r0, dtype, data = struct.unpack_from("<IIIHBBI", buf, a)
                    key = strings[an] if an < len(strings) else ""
                    if an < len(resmap) and resmap[an] in ATTR_IDS:
                        key = ATTR_IDS[resmap[an]]
                    if key not in ("package", "versionCode", "versionName", "minSdkVersion", "targetSdkVersion"):
                        continue
                    if dtype == 0x03 and raw != 0xFFFFFFFF and raw < len(strings):
                        res[key] = strings[raw]
                    elif dtype == 0x03 and data < len(strings):
                        res[key] = strings[data]
                    elif dtype in (0x10, 0x11):
                        res[key] = data
            if tag == "application":
                break
        off += csize
    return res


# ------------------------------------------------------------ signing certificates
def _cert_info(der: bytes) -> dict:
    p = subprocess.run(["openssl", "x509", "-inform", "DER", "-noout", "-text", "-fingerprint", "-sha256"],
                       input=der, capture_output=True, timeout=20)
    t = p.stdout.decode("utf-8", "replace")
    pk = re.search(r"Public Key Algorithm:\s*(\S+)", t)
    bits = re.search(r"Public-Key:\s*\((\d+) bit", t)
    sig = re.search(r"Signature Algorithm:\s*(\S+)", t)
    subj = re.search(r"Subject:\s*(.+)", t)
    fp = re.search(r"Fingerprint=([0-9A-F:]+)", t)
    return {k: v for k, v in {
        "public_key": pk.group(1) if pk else None,
        "key_bits": int(bits.group(1)) if bits else None,
        "signature_algorithm": sig.group(1) if sig else None,
        "subject": subj.group(1).strip()[:160] if subj else None,
        "sha256": fp.group(1).replace(":", "").lower() if fp else None,
        "sha1": hashlib.sha1(der).hexdigest(),
    }.items() if v is not None}


def _lp(buf: bytes, p: int) -> tuple[bytes, int]:
    n = struct.unpack_from("<I", buf, p)[0]
    return buf[p + 4:p + 4 + n], p + 4 + n


def signing_block_certs(path: Path) -> dict:
    """Certificates from the APK Signature Scheme v2/v3 block (found before the central directory)."""
    data = path.read_bytes() if path.stat().st_size < MAX_APK_BYTES + 1 else b""
    eocd = data.rfind(b"PK\x05\x06")
    if eocd < 0:
        return {}
    cd_off = struct.unpack_from("<I", data, eocd + 16)[0]
    if data[cd_off - 16:cd_off] != b"APK Sig Block 42":
        return {}
    size = struct.unpack_from("<Q", data, cd_off - 24)[0]
    start = cd_off - size - 8
    p, end = start + 8, cd_off - 24
    found: dict = {}
    while p + 12 <= end:
        n = struct.unpack_from("<Q", data, p)[0]
        bid = struct.unpack_from("<I", data, p + 8)[0]
        val = data[p + 12:p + 8 + n]
        scheme = {0x7109871A: "v2", 0xF05368C0: "v3", 0x1B93AD61: "v3.1"}.get(bid)
        if scheme:
            try:
                signers, _ = _lp(val, 0)
                q = 0
                certs = []
                while q < len(signers):
                    signer, q = _lp(signers, q)
                    signed, _ = _lp(signer, 0)
                    _digests, r = _lp(signed, 0)
                    cert_seq, _ = _lp(signed, r)
                    c = 0
                    while c < len(cert_seq):
                        der, c = _lp(cert_seq, c)
                        certs.append(_cert_info(der))
                found[scheme] = certs
            except Exception as e:  # noqa: BLE001
                found[scheme] = [{"error": f"{type(e).__name__}"}]
        p += 8 + n
    return found


# ------------------------------------------------------------ main scan
HOST_IN_CODE = re.compile(rb"https?://([a-z0-9](?:[a-z0-9-]{0,62}\.)+[a-z]{2,24})(?=[/:\"'\s\x00?]|$)")
HOST_NOISE = re.compile(r"(^|\.)(schemas\.android\.com|w3\.org|apache\.org|xmlpull\.org|ns\.adobe\.com|purl\.org|example\.(com|org|net)|"
                        r"localhost|github\.com|googlesource\.com|json-schema\.org|xml\.org|xmlsoap\.org|ietf\.org|mozilla\.org|"
                        r"openid\.net|opensource\.org|creativecommons\.org|unicode\.org|ogp\.me)$")


def scan_apk(url: str, ua: str, keep: Path | None = None, local: Path | None = None) -> dict:
    """Static scan. With keep, the APK is saved there (for running it in an emulator).
    With local, an APK already on disk is scanned instead of downloading url."""
    res: dict = {"url": url, "ok": False}
    with tempfile.TemporaryDirectory(prefix="apk-") as td:
        apk = keep or Path(td) / "app.apk"
        try:
            if local:
                apk = local
                h = hashlib.sha256(local.read_bytes()).hexdigest()
                res["download"] = {"bytes": local.stat().st_size, "sha256": h}
            else:
                res["download"] = download(url, ua, apk)
            z = zipfile.ZipFile(apk)
        except zipfile.BadZipFile:
            res["error"] = "The file is not an APK (not a zip archive). Split bundles (.apks/.xapk) are not supported."
            return res
        except Exception as e:  # noqa: BLE001
            res["error"] = f"{type(e).__name__}: {e}"[:200]
            return res
        names = z.namelist()
        if "AndroidManifest.xml" not in names:
            res["error"] = "No AndroidManifest.xml: this is not an APK"
            return res
        res["manifest"] = parse_manifest(z.read("AndroidManifest.xml")[:5_000_000])

        # signing
        sig: dict = {}
        v1 = [n for n in names if re.match(r"META-INF/[^/]+\.(RSA|EC|DSA)$", n, re.I)]
        if v1:
            pem =subprocess.run(["openssl", "pkcs7", "-inform", "DER", "-print_certs"], input=z.read(v1[0]), capture_output=True, timeout=20).stdout
            certs = []
            for block in re.findall(rb"-----BEGIN CERTIFICATE-----.+?-----END CERTIFICATE-----", pem, re.S):
                der = subprocess.run(["openssl", "x509", "-outform", "DER"], input=block, capture_output=True, timeout=20).stdout
                certs.append(_cert_info(der))
            sig["v1"] = certs
        try:
            sig.update(signing_block_certs(apk))
        except Exception as e:  # noqa: BLE001
            sig["error"] = f"{type(e).__name__}"
        res["signing"] = sig

        # code: DEX and native libraries
        dex = [n for n in names if re.match(r"classes\d*\.dex$", n)]
        so = [n for n in names if n.startswith("lib/") and n.endswith(".so")]
        res["files"] = {"dex": len(dex), "native_libs": len(so), "abis": sorted({n.split("/")[1] for n in so if n.count("/") >= 2})}
        # Which TLS implementation does the app carry? An app with no TLS library of its own can only use
        # Android's built-in one (Conscrypt). This is independent evidence for the hello fingerprints.
        TLS_LIBS = {"conscrypt (bundled copy)": r"libconscrypt_jni", "boringssl/openssl (libssl)": r"libssl|libcrypto",
                    "cronet (Chromium)": r"libcronet", "fizz/mvfst (Meta)": r"libfizz|libmvfst|libliger|libproxygen",
                    "libsignal (BoringSSL inside)": r"libsignal_jni", "rustls/ring": r"libring|librustls",
                    "core-crypto (Wire)": r"libcore_crypto"}
        res["tls_libs"] = {k: sorted({n.split("/")[-1] for n in so if re.search(p, n.split("/")[-1], re.I)}) for k, p in TLS_LIBS.items()}
        res["tls_libs"] = {k: v for k, v in res["tls_libs"].items() if v}
        res["native_lib_names"] = sorted({n.split("/")[-1] for n in so})[:200]
        res["mlkem_group_name_in_native"] = []   # files that contain the TLS group name string, i.e. a TLS stack that knows the hybrid
        pq = {k: {"dex": 0, "native": 0, "examples": []} for k in PQ_TERMS}
        cl = {k: {"dex": 0, "native": 0} for k in CLASSICAL_TERMS}
        libs: dict = {}
        hosts: dict = {}
        so_names = "\n".join(so).encode()
        for lib, (pats, note) in LIBRARIES.items():
            if any(re.search(p, so_names, re.I) for p in pats):
                libs[lib] = {"note": note, "found_in": ["native library name"]}
        total = 0
        # read one ABI's .so files only (they are copies for other CPUs)
        abi = "arm64-v8a" if any(n.startswith("lib/arm64-v8a/") for n in so) else (res["files"]["abis"][0] if res["files"]["abis"] else "")
        targets = [(n, "dex") for n in dex] + [(n, "native") for n in so if n.startswith(f"lib/{abi}/")]
        for n, kind in targets:
            info = z.getinfo(n)
            if info.file_size > MAX_ENTRY_BYTES or total + info.file_size > MAX_TOTAL_READ:
                res.setdefault("skipped", []).append(n)
                continue
            total += info.file_size
            with z.open(n) as f:
                blob = f.read(MAX_ENTRY_BYTES)
            low = blob.lower()
            for k, pat in PQ_TERMS.items():
                c = len(re.findall(pat, low))
                if c:
                    pq[k][kind] += c
                    if len(pq[k]["examples"]) < 3:
                        pq[k]["examples"].append(n)
            for k, pat in CLASSICAL_TERMS.items():
                c = len(re.findall(pat, low))
                if c:
                    cl[k][kind] += c
            if kind == "native" and (b"x25519mlkem768" in low or b"x25519_mlkem768" in low or b"secp256r1mlkem768" in low):
                res["mlkem_group_name_in_native"].append(n.split("/")[-1])
            for hm in HOST_IN_CODE.finditer(low):
                h = hm.group(1).decode()
                if not HOST_NOISE.search(h):
                    hosts[h] = hosts.get(h, 0) + 1
            if kind == "dex":
                for lib, (pats, note) in LIBRARIES.items():
                    if any(re.search(p, blob, re.I) for p in pats):
                        libs.setdefault(lib, {"note": note, "found_in": []})
                        if "dex" not in libs[lib]["found_in"]:
                            libs[lib]["found_in"].append("dex")
        res["bytes_scanned"] = total
        res["libraries"] = libs
        res["pq_terms"] = {k: v for k, v in pq.items() if v["dex"] or v["native"]}
        res["classical_terms"] = {k: v for k, v in cl.items() if v["dex"] or v["native"]}
        # server names written in the code (https:// links), most frequent first
        res["hosts_in_code"] = [h for h, _ in sorted(hosts.items(), key=lambda kv: (-kv[1], kv[0]))[:40]]
        res["ok"] = True
    return res


if __name__ == "__main__":
    import json
    import sys
    print(json.dumps(scan_apk(sys.argv[1], "e2ee-pq-tracker/0.1"), indent=1))
