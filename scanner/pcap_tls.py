"""Read TLS and QUIC handshakes from a pcap file, in pure Python.

For each connection it reports the server name (SNI), the key-exchange groups the
client offered, and the group the server picked. These parts of the handshake are
not encrypted: in TCP they are plain bytes, and in QUIC the Initial packets use keys
anyone can derive from the packet itself (RFC 9001 section 5.2).

Also reports TCP connections that never started TLS (an app's own protocol) and
DNS answers, so connections without a server name still get one.
"""
from __future__ import annotations

import hashlib
import struct
from collections import defaultdict

try:
    from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    from cryptography.hazmat.primitives import hashes, hmac
    HAVE_CRYPTO = True
except ImportError:          # QUIC decoding is skipped without the cryptography package
    HAVE_CRYPTO = False

HRR_RANDOM = bytes.fromhex("cf21ad74e59a6111be1d8c021e65b891c2a211167abb8c5e079e09e2c8a8339c")
QUIC_V1_SALT = bytes.fromhex("38762cf7f55934b34d179ae6a4c80cadccbb7f0a")
MAX_STREAM = 64 * 1024


# ---------------------------------------------------------------- packets
def packets(path):
    with open(path, "rb") as f:
        head = f.read(24)
        if len(head) < 24:
            return
        magic = head[:4]
        endian = "<" if magic in (b"\xd4\xc3\xb2\xa1", b"\x4d\x3c\xb2\xa1") else ">"
        nano = magic in (b"\x4d\x3c\xb2\xa1", b"\xa1\xb2\x3c\x4d")
        link = struct.unpack(endian + "I", head[20:24])[0]
        while True:
            h = f.read(16)
            if len(h) < 16:
                return
            ts, frac, incl, _ = struct.unpack(endian + "IIII", h)
            data = f.read(incl)
            yield ts + frac / (1e9 if nano else 1e6), link, data


def ip_layer(link: int, p: bytes):
    """Return (version, src, dst, proto, l4 payload) or None."""
    if link == 1:            # Ethernet
        off, et = 14, struct.unpack(">H", p[12:14])[0]
        while et == 0x8100 and len(p) >= off + 4:          # VLAN
            et = struct.unpack(">H", p[off + 2:off + 4])[0]
            off += 4
    elif link == 113:        # Linux cooked v1
        off, et = 16, struct.unpack(">H", p[14:16])[0]
    elif link == 276:        # Linux cooked v2
        off, et = 20, struct.unpack(">H", p[0:2])[0]
    elif link in (101, 12):  # raw IP
        off, et = 0, (0x0800 if p and p[0] >> 4 == 4 else 0x86DD)
    else:
        return None
    if et == 0x0800 and len(p) >= off + 20:
        ihl = (p[off] & 15) * 4
        total = struct.unpack(">H", p[off + 2:off + 4])[0]
        return 4, ".".join(map(str, p[off + 12:off + 16])), ".".join(map(str, p[off + 16:off + 20])), p[off + 9], p[off + ihl:off + total]
    if et == 0x86DD and len(p) >= off + 40:
        plen = struct.unpack(">H", p[off + 4:off + 6])[0]
        src = ":".join(f"{struct.unpack('>H', p[off + 8 + i:off + 10 + i])[0]:x}" for i in range(0, 16, 2))
        dst = ":".join(f"{struct.unpack('>H', p[off + 24 + i:off + 26 + i])[0]:x}" for i in range(0, 16, 2))
        return 6, src, dst, p[off + 6], p[off + 40:off + 40 + plen]
    return None


# ---------------------------------------------------------------- TLS handshake parsing
def _exts(b: bytes, i: int):
    if i + 2 > len(b):
        return {}
    end = i + 2 + struct.unpack(">H", b[i:i + 2])[0]
    i += 2
    out = {}
    while i + 4 <= min(end, len(b)):
        t, n = struct.unpack(">HH", b[i:i + 4])
        out.setdefault(t, b[i + 4:i + 4 + n])
        i += 4 + n
    return out


def _grease(v: int) -> bool:
    return 0x0A0A <= v <= 0xFAFA and (v & 0x0F0F) == 0x0A0A


def _fingerprint(body: bytes, ex: dict) -> dict:
    """Which TLS stack sent this ClientHello? Cipher suites, extension order, ALPN and GREASE use
    identify the library (Android's built-in Conscrypt, Chromium/Cronet, Meta's Fizz, BoringSSL in
    libsignal, ...) independently of the key-exchange groups. Like JA4, but kept readable."""
    try:
        i = 2 + 32
        i += 1 + body[i]
        n = struct.unpack(">H", body[i:i + 2])[0]
        ciphers = [struct.unpack(">H", body[i + 2 + j:i + 4 + j])[0] for j in range(0, n, 2)]
        i += 2 + n
        i += 1 + body[i]
        end = i + 2 + struct.unpack(">H", body[i:i + 2])[0]
        i += 2
        order = []
        while i + 4 <= min(end, len(body)):
            t, m = struct.unpack(">HH", body[i:i + 4])
            order.append(t)
            i += 4 + m
    except (IndexError, struct.error):
        return {}
    alpn = []
    if 16 in ex and len(ex[16]) > 2:
        b, j = ex[16], 2
        while j < len(b):
            m = b[j]
            alpn.append(b[j + 1:j + 1 + m].decode("ascii", "replace"))
            j += 1 + m
    sig_algs = []
    if 13 in ex and len(ex[13]) >= 2:
        b = ex[13]
        sig_algs = [struct.unpack(">H", b[j:j + 2])[0] for j in range(2, 2 + struct.unpack(">H", b[:2])[0], 2)]
    c = [x for x in ciphers if not _grease(x)]
    o = [x for x in order if not _grease(x)]
    raw = ",".join(f"{x:04x}" for x in c) + "|" + ",".join(f"{x:04x}" for x in o) + "|" + ",".join(f"{x:04x}" for x in sig_algs)
    return {"ciphers": c, "ext_order": o, "sig_algs": sig_algs, "alpn": alpn,
            "grease": any(_grease(x) for x in ciphers + order), "hash": hashlib.sha256(raw.encode()).hexdigest()[:12]}


def parse_client_hello(body: bytes) -> dict:
    try:
        i = 2 + 32
        i += 1 + body[i]
        i += 2 + struct.unpack(">H", body[i:i + 2])[0]
        i += 1 + body[i]
        ex = _exts(body, i)
    except (IndexError, struct.error):
        return {}
    r = {"sni": "", "groups": [], "key_shares": [], "versions": [], "fp": _fingerprint(body, ex)}
    if 0 in ex and len(ex[0]) > 5:
        n = struct.unpack(">H", ex[0][3:5])[0]
        r["sni"] = ex[0][5:5 + n].decode("ascii", "replace")
    if 10 in ex:
        g = ex[10]
        r["groups"] = [struct.unpack(">H", g[j:j + 2])[0] for j in range(2, 2 + struct.unpack(">H", g[:2])[0], 2)]
    if 51 in ex:
        k, j = ex[51], 2
        while j + 4 <= len(k):
            grp, n = struct.unpack(">HH", k[j:j + 4])
            r["key_shares"].append(grp)
            j += 4 + n
    if 43 in ex:
        v = ex[43]
        r["versions"] = [struct.unpack(">H", v[j:j + 2])[0] for j in range(1, 1 + v[0], 2)]
    return r


def parse_server_hello(body: bytes) -> dict:
    try:
        random = body[2:34]
        i = 34
        i += 1 + body[i]
        i += 3
        ex = _exts(body, i)
    except (IndexError, struct.error):
        return {}
    r = {"version": struct.unpack(">H", body[:2])[0], "selected": None, "hrr": random == HRR_RANDOM}
    if 43 in ex and len(ex[43]) >= 2:
        r["version"] = struct.unpack(">H", ex[43][:2])[0]
    if 51 in ex and len(ex[51]) >= 2:
        r["selected"] = struct.unpack(">H", ex[51][:2])[0]
    return r


def handshakes(stream: bytes, records: bool = True):
    """Yield (type, body) of handshake messages. records=False for QUIC CRYPTO data."""
    hs = bytearray()
    if records:
        i = 0
        while i + 5 <= len(stream):
            ct, ln = stream[i], struct.unpack(">H", stream[i + 3:i + 5])[0]
            if ct not in (20, 21, 22, 23) or stream[i + 1] != 3:
                break
            if ct == 22:
                hs += stream[i + 5:i + 5 + ln]
            if ct in (20, 23):               # encryption has started
                break
            i += 5 + ln
    else:
        hs = bytearray(stream)
    j = 0
    while j + 4 <= len(hs):
        t, n = hs[j], int.from_bytes(hs[j + 1:j + 4], "big")
        if j + 4 + n > len(hs):
            yield t, bytes(hs[j + 4:])        # truncated, still usable for the first fields
            return
        yield t, bytes(hs[j + 4:j + 4 + n])
        j += 4 + n


# ---------------------------------------------------------------- QUIC Initial decryption (RFC 9001)
def _hkdf_extract(salt, ikm):
    h = hmac.HMAC(salt, hashes.SHA256())
    h.update(ikm)
    return h.finalize()


def _expand_label(secret, label, length):
    full = b"tls13 " + label
    info = struct.pack(">H", length) + bytes([len(full)]) + full + b"\x00"
    out, t, c = b"", b"", 1
    while len(out) < length:
        h = hmac.HMAC(secret, hashes.SHA256())
        h.update(t + info + bytes([c]))
        t = h.finalize()
        out += t
        c += 1
    return out[:length]


def _varint(b, i):
    first = b[i]
    n = 1 << (first >> 6)
    v = first & 0x3F
    for k in range(1, n):
        v = (v << 8) | b[i + k]
    return v, i + n


def quic_keys(dcid: bytes, server: bool):
    init = _hkdf_extract(QUIC_V1_SALT, dcid)
    sec = _expand_label(init, b"server in" if server else b"client in", 32)
    return _expand_label(sec, b"quic key", 16), _expand_label(sec, b"quic iv", 12), _expand_label(sec, b"quic hp", 16)


def quic_initials(datagram: bytes, dcid_for_keys: bytes | None, server: bool):
    """Yield (dcid, crypto_frames[(offset, data)]) for each v1 Initial packet in a datagram."""
    i = 0
    while i + 7 < len(datagram):
        first = datagram[i]
        if not first & 0x80:
            return
        version = datagram[i + 1:i + 5]
        if version != b"\x00\x00\x00\x01":
            return
        ptype = (first >> 4) & 3
        j = i + 5
        dl = datagram[j]
        dcid = datagram[j + 1:j + 1 + dl]
        j += 1 + dl
        sl = datagram[j]
        j += 1 + sl
        if ptype == 0:
            tl, j = _varint(datagram, j)
            j += tl
        length, j = _varint(datagram, j)
        end = j + length
        if ptype != 0:
            i = end
            continue
        key_dcid = dcid_for_keys if (server and dcid_for_keys) else dcid
        key, iv, hp = quic_keys(key_dcid, server)
        pn_off = j
        sample = datagram[pn_off + 4:pn_off + 20]
        if len(sample) < 16:
            return
        enc = Cipher(algorithms.AES(hp), modes.ECB()).encryptor()
        mask = enc.update(sample) + enc.finalize()
        f0 = first ^ (mask[0] & 0x0F)
        pn_len = (f0 & 3) + 1
        pn = bytes(a ^ b for a, b in zip(datagram[pn_off:pn_off + pn_len], mask[1:1 + pn_len]))
        header = bytes([f0]) + datagram[i + 1:pn_off] + pn
        nonce = (int.from_bytes(iv, "big") ^ int.from_bytes(pn, "big")).to_bytes(12, "big")
        try:
            plain = AESGCM(key).decrypt(nonce, datagram[pn_off + pn_len:end], header)
        except Exception:  # noqa: BLE001
            i = end
            continue
        frames, k = [], 0
        try:
            while k < len(plain):
                ft = plain[k]
                if ft == 0x00 or ft == 0x01:
                    k += 1
                elif ft in (0x02, 0x03):
                    k += 1
                    _, k = _varint(plain, k)
                    _, k = _varint(plain, k)
                    rc, k = _varint(plain, k)
                    _, k = _varint(plain, k)
                    for _ in range(rc):
                        _, k = _varint(plain, k)
                        _, k = _varint(plain, k)
                    if ft == 0x03:
                        for _ in range(3):
                            _, k = _varint(plain, k)
                elif ft == 0x06:
                    off, k = _varint(plain, k + 1)
                    ln, k = _varint(plain, k)
                    frames.append((off, plain[k:k + ln]))
                    k += ln
                else:
                    break
        except IndexError:
            pass
        yield dcid, frames
        i = end


def _assemble(pieces: dict) -> bytes:
    out = bytearray()
    for off in sorted(pieces):
        if off > len(out):
            break
        d = pieces[off]
        out += d[len(out) - off:]
        if len(out) > MAX_STREAM:
            break
    return bytes(out)


# ---------------------------------------------------------------- main analysis
def parse_dns(payload: bytes):
    """Yield (name, ip) from a DNS response."""
    def name(b, i, depth=0):
        labels = []
        while i < len(b) and depth < 20:
            n = b[i]
            if n == 0:
                return ".".join(labels), i + 1
            if n & 0xC0 == 0xC0:
                ptr = struct.unpack(">H", b[i:i + 2])[0] & 0x3FFF
                rest, _ = name(b, ptr, depth + 1)
                return ".".join(labels + ([rest] if rest else [])), i + 2
            labels.append(b[i + 1:i + 1 + n].decode("ascii", "replace"))
            i += 1 + n
        return ".".join(labels), i
    try:
        if not payload[2] & 0x80:
            return
        qd, an = struct.unpack(">HH", payload[4:8])
        i = 12
        qname = ""
        for _ in range(qd):
            qname, i = name(payload, i)
            i += 4
        for _ in range(an):
            _, i = name(payload, i)
            t, _c, _ttl, ln = struct.unpack(">HHIH", payload[i:i + 10])
            i += 10
            if t == 1 and ln == 4:
                yield qname, ".".join(map(str, payload[i:i + 4]))
            elif t == 28 and ln == 16:
                yield qname, ":".join(f"{struct.unpack('>H', payload[i + k:i + k + 2])[0]:x}" for k in range(0, 16, 2))
            i += ln
    except (IndexError, struct.error):
        return


def analyse(path) -> dict:
    tcp = defaultdict(lambda: {"isn": None, "data": {}, "size": 0})   # (src,sport,dst,dport) -> segments
    syns = {}                                                         # client flow -> (dst, dport)
    names: dict = {}
    quic_c = defaultdict(dict)       # (client, cport, server, sport) -> crypto pieces
    quic_s = defaultdict(dict)
    quic_dcid = {}
    for _ts, link, p in packets(path):
        ipl = ip_layer(link, p)
        if not ipl:
            continue
        _v, src, dst, proto, l4 = ipl
        if proto == 6 and len(l4) >= 20:
            sp, dp, seq = struct.unpack(">HHI", l4[:8])
            flags = l4[13]
            doff = (l4[12] >> 4) * 4
            key = (src, sp, dst, dp)
            st = tcp[key]
            if flags & 0x02:
                st["isn"] = seq
                if not flags & 0x10:
                    syns[key] = (dst, dp)
                continue
            pay = l4[doff:]
            if pay and st["isn"] is not None and st["size"] < MAX_STREAM:
                off = (seq - st["isn"] - 1) & 0xFFFFFFFF
                if off < MAX_STREAM and off not in st["data"]:
                    st["data"][off] = pay
                    st["size"] += len(pay)
        elif proto == 17 and len(l4) >= 8:
            sp, dp = struct.unpack(">HH", l4[:4])
            pay = l4[8:]
            if sp == 53:
                for n, ip in parse_dns(pay):
                    names.setdefault(ip, n)
            elif HAVE_CRYPTO and (dp == 443 or sp == 443) and pay and pay[0] & 0x80:
                server = sp == 443
                flow = (dst, dp, src, sp) if server else (src, sp, dst, dp)
                if not server and flow not in quic_dcid and len(pay) > 6:
                    quic_dcid[flow] = pay[6:6 + pay[5]]
                try:
                    for _dcid, frames in quic_initials(pay, quic_dcid.get(flow), server):
                        for off, d in frames:
                            (quic_s if server else quic_c)[flow].setdefault(off, d)
                except (IndexError, ValueError):
                    pass

    conns = []
    tls_flows = set()
    for key, st in tcp.items():
        if not st["data"] or key not in syns:
            continue
        stream = _assemble(st["data"])
        if len(stream) < 6 or stream[0] != 0x16:
            continue
        ch = next((parse_client_hello(b) for t, b in handshakes(stream) if t == 1), None)
        if not ch:
            continue
        tls_flows.add(key)
        src, sp, dst, dp = key
        back = tcp.get((dst, dp, src, sp))
        sh, kx = {}, None
        if back and back["data"]:
            for t, b in handshakes(_assemble(back["data"])):
                if t == 2:
                    sh = parse_server_hello(b)
                elif t == 12 and len(b) >= 3 and b[0] == 3:      # TLS 1.2 ServerKeyExchange: named curve
                    kx = struct.unpack(">H", b[1:3])[0]
        conns.append({"proto": "TLS", "ip": dst, "port": str(dp), "sni": ch["sni"] or names.get(dst, ""),
                      "groups": ch["groups"], "key_shares": ch["key_shares"], "versions": ch["versions"], "fp": ch.get("fp", {}),
                      "selected": sh.get("selected") if sh.get("selected") is not None else kx,
                      "tls_version": sh.get("version"), "hrr": sh.get("hrr", False)})
    for flow, pieces in quic_c.items():
        ch = next((parse_client_hello(b) for t, b in handshakes(_assemble(pieces), records=False) if t == 1), None)
        if not ch:
            continue
        sh = next((parse_server_hello(b) for t, b in handshakes(_assemble(quic_s.get(flow, {})), records=False) if t == 2), {})
        conns.append({"proto": "QUIC", "ip": flow[2], "port": str(flow[3]), "sni": ch["sni"] or names.get(flow[2], ""),
                      "groups": ch["groups"], "key_shares": ch["key_shares"], "versions": ch["versions"], "fp": ch.get("fp", {}),
                      "selected": sh.get("selected"), "tls_version": sh.get("version"), "hrr": sh.get("hrr", False)})
    other = []
    for key, (dst, dp) in syns.items():
        if key in tls_flows:
            continue
        st = tcp.get(key)
        other.append({"ip": dst, "port": str(dp), "host": names.get(dst, ""), "sent_data": bool(st and st["data"])})
    return {"connections": conns, "other_tcp": other, "dns": names}


if __name__ == "__main__":
    import json
    import sys
    r = analyse(sys.argv[1])
    for c in r["connections"]:
        print(c["proto"], c["sni"] or c["ip"], c["port"], [hex(g) for g in c["key_shares"]], "->", hex(c["selected"]) if c["selected"] is not None else None)
    print("other tcp:", [(o["host"] or o["ip"], o["port"], o["sent_data"]) for o in r["other_tcp"]][:20])
    print("dns names:", len(set(r["dns"].values())))
