#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""sm2.py — 纯标准库 SM2 / SM3 原语，供 GM/T 0129 合规检查使用。

提供：
  * SM2 推荐曲线参数与点运算（仿射，仅用于少量验签，速度足够）
  * SM3 杂凑（GB/T 32905）
  * 公钥结构识别：64 字节裸 x||y、65 字节 04||x||y、33 字节压缩点
  * 曲线合法性校验（区分「真的 SM2 公钥」与「随机字节」的决定性判据）
  * DER 签名解析 + SM2 验签（ZA 默认用户标识 1234567812345678）
  * GM/T 35276 ASN.1 SM2 密文结构解析（校验 C1 在曲线上）

不依赖任何三方库，纯整数运算。
"""

from __future__ import annotations

import hashlib
from typing import Optional, Tuple

# --------------------------------------------------------------------------
# SM2 推荐曲线参数（GB/T 32918.5）
# --------------------------------------------------------------------------

P = 0xFFFFFFFEFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF00000000FFFFFFFFFFFFFFFF
A = 0xFFFFFFFEFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF00000000FFFFFFFFFFFFFFFC
B = 0x28E9FA9E9D9F5E344D5A9E4BCF6509A7F39789F515AB8F92DDBCBD414D940E93
N = 0xFFFFFFFEFFFFFFFFFFFFFFFFFFFFFFFF7203DF6B21C6052B53BBF40939D54123
GX = 0x32C4AE2C1F1981195F9904466A39C9948FE30BBFF2660BE1715A4589334C74C7
GY = 0xBC3736A2F4F6779C59BDCEE36B692153D0A9877CC62A474002DF32E52139F0A0
G = (GX, GY)

DEFAULT_UID = b"1234567812345678"

Point = Optional[Tuple[int, int]]


# --------------------------------------------------------------------------
# 点运算
# --------------------------------------------------------------------------


def _inv(x: int) -> int:
    return pow(x, P - 2, P)


def point_add(p1: Point, p2: Point) -> Point:
    if p1 is None:
        return p2
    if p2 is None:
        return p1
    x1, y1 = p1
    x2, y2 = p2
    if x1 == x2 and (y1 + y2) % P == 0:
        return None
    if p1 == p2:
        if y1 == 0:
            return None
        lam = (3 * x1 * x1 + A) * _inv(2 * y1) % P
    else:
        lam = (y2 - y1) * _inv(x2 - x1) % P
    x3 = (lam * lam - x1 - x2) % P
    y3 = (lam * (x1 - x3) - y1) % P
    return (x3, y3)


def point_mul(k: int, pt: Point) -> Point:
    if k % N == 0 or pt is None:
        return None
    k %= N
    result: Point = None
    addend = pt
    while k:
        if k & 1:
            result = point_add(result, addend)
        addend = point_add(addend, addend)
        k >>= 1
    return result


def on_curve(x: int, y: int) -> bool:
    """y^2 ≡ x^3 + ax + b (mod p)，且坐标在域内。"""
    if not (0 <= x < P and 0 <= y < P):
        return False
    return (y * y - (x * x * x + A * x + B)) % P == 0


# --------------------------------------------------------------------------
# SM3
# --------------------------------------------------------------------------


def _rotl(x: int, k: int) -> int:
    k %= 32
    return ((x << k) | (x >> (32 - k))) & 0xFFFFFFFF


def sm3(data: bytes) -> bytes:
    iv = [0x7380166F, 0x4914B2B9, 0x172442D7, 0xDA8A0600,
          0xA96F30BC, 0x163138AA, 0xE38DEE4D, 0xB0FB0E4E]

    def p0(x):
        return x ^ _rotl(x, 9) ^ _rotl(x, 17)

    def p1(x):
        return x ^ _rotl(x, 15) ^ _rotl(x, 23)

    def ff(x, y, z, j):
        return (x ^ y ^ z) if j < 16 else ((x & y) | (x & z) | (y & z))

    def gg(x, y, z, j):
        return (x ^ y ^ z) if j < 16 else ((x & y) | (~x & z) & 0xFFFFFFFF)

    m = bytearray(data)
    bits = len(data) * 8
    m.append(0x80)
    while len(m) % 64 != 56:
        m.append(0)
    m += bits.to_bytes(8, "big")

    v = iv[:]
    for off in range(0, len(m), 64):
        w = [int.from_bytes(m[off + 4 * i:off + 4 * i + 4], "big") for i in range(16)]
        for j in range(16, 68):
            w.append(p1(w[j - 16] ^ w[j - 9] ^ _rotl(w[j - 3], 15))
                     ^ _rotl(w[j - 13], 7) ^ w[j - 6])
        w1 = [w[j] ^ w[j + 4] for j in range(64)]
        a, b, c, d, e, f, g, h = v
        for j in range(64):
            tj = 0x79CC4519 if j < 16 else 0x7A879D8A
            ss1 = _rotl((_rotl(a, 12) + e + _rotl(tj, j)) & 0xFFFFFFFF, 7)
            ss2 = ss1 ^ _rotl(a, 12)
            tt1 = (ff(a, b, c, j) + d + ss2 + w1[j]) & 0xFFFFFFFF
            tt2 = (gg(e, f, g, j) + h + ss1 + w[j]) & 0xFFFFFFFF
            d, c, b, a = c, _rotl(b, 9), a, tt1
            h, g, f, e = g, _rotl(f, 19), e, p0(tt2)
        v = [x ^ y for x, y in zip(v, [a, b, c, d, e, f, g, h])]
    return b"".join(x.to_bytes(4, "big") for x in v)


# --------------------------------------------------------------------------
# DER / ASN.1 最小解析
# --------------------------------------------------------------------------


def der_tlv(b: bytes, off: int = 0) -> Tuple[int, int, int, int]:
    """返回 (tag, header_len, value_len, value_off)。解析失败抛 ValueError。"""
    if off + 2 > len(b):
        raise ValueError("truncated TLV")
    tag = b[off]
    lb = b[off + 1]
    if lb < 0x80:
        length, hdr = lb, 2
    else:
        nbytes = lb & 0x7F
        if nbytes == 0 or nbytes > 4 or off + 2 + nbytes > len(b):
            raise ValueError("bad DER length")
        length = int.from_bytes(b[off + 2:off + 2 + nbytes], "big")
        hdr = 2 + nbytes
    voff = off + hdr
    if voff + length > len(b):
        raise ValueError("TLV overruns buffer")
    return tag, hdr, length, voff


def split_der_blobs(b: bytes) -> list:
    """按 DER SEQUENCE 长度切开「签名证书+加密证书」这类拼接串。"""
    out = []
    off = 0
    while off < len(b):
        try:
            tag, hdr, length, voff = der_tlv(b, off)
        except ValueError:
            break
        end = voff + length
        out.append(b[off:end])
        off = end
    return out


def parse_der_signature(sig: bytes) -> Optional[Tuple[int, int]]:
    """DER SEQUENCE{ INTEGER r, INTEGER s } → (r, s)。"""
    try:
        tag, hdr, length, voff = der_tlv(sig, 0)
        if tag != 0x30:
            return None
        o = voff
        tag_r, hdr_r, len_r, off_r = der_tlv(sig, o)
        if tag_r != 0x02:
            return None
        o = off_r + len_r
        tag_s, hdr_s, len_s, off_s = der_tlv(sig, o)
        if tag_s != 0x02:
            return None
        r = int.from_bytes(sig[off_r:off_r + len_r], "big")
        s = int.from_bytes(sig[off_s:off_s + len_s], "big")
        return r, s
    except ValueError:
        return None


# --------------------------------------------------------------------------
# 公钥识别与校验
# --------------------------------------------------------------------------


def parse_public_key(blob: bytes) -> dict:
    """识别裸公钥结构并做曲线校验。

    支持 64 字节 x||y（GB/T 35276 裸点）、65 字节 04||x||y（未压缩点）、
    33 字节 02/03||x（压缩点）。
    """
    info = {
        "len": len(blob),
        "form": None,
        "x": None,
        "y": None,
        "on_curve": False,
        "valid": False,
        "note": "",
    }
    if len(blob) == 64:
        x = int.from_bytes(blob[:32], "big")
        y = int.from_bytes(blob[32:], "big")
        info.update(form="raw64", x=x, y=y)
    elif len(blob) == 65 and blob[0] == 0x04:
        x = int.from_bytes(blob[1:33], "big")
        y = int.from_bytes(blob[33:], "big")
        info.update(form="uncompressed65", x=x, y=y)
    elif len(blob) == 33 and blob[0] in (0x02, 0x03):
        # 压缩点需要开平方才能还原 y，这里只做格式识别
        info.update(form="compressed33", x=int.from_bytes(blob[1:], "big"), note="压缩点未展开")
        info["valid"] = True
        return info
    else:
        info["note"] = "长度 %d 不匹配任何 SM2 公钥结构" % len(blob)
        return info

    info["on_curve"] = on_curve(info["x"], info["y"])
    info["valid"] = info["on_curve"]
    if not info["on_curve"]:
        info["note"] = "点 (%064x, %064x) 不在 SM2 曲线上" % (info["x"], info["y"])
    return info


def x509_sm2_pubkey(cert: bytes) -> dict:
    """从 DER X.509 证书中提取 SM2 公钥点（尽力而为）。

    返回 {"is_cert", "sm2_oid", "point", "on_curve"}；提取不到 point 时给出原因。
    """
    res = {"is_cert": False, "sm2_oid": False, "point": None, "on_curve": False,
           "note": ""}
    try:
        tag, hdr, length, voff = der_tlv(cert, 0)
    except ValueError:
        res["note"] = "非 DER SEQUENCE"
        return res
    if tag != 0x30:
        res["note"] = "首字节不是 SEQUENCE(0x30)"
        return res
    res["is_cert"] = True
    # SM2 OID 1.2.156.10197.1.301 → 06 08 2A 81 1C CF 55 01 82 2D
    oid = bytes.fromhex("06082a811ccf5501822d")
    res["sm2_oid"] = oid in cert
    # SubjectPublicKeyInfo 的 BIT STRING：03 42 00 04 || X || Y
    marker = b"\x03\x42\x00\x04"
    idx = cert.find(marker)
    if idx >= 0 and idx + 4 + 64 <= len(cert):
        p = parse_public_key(cert[idx + 4:idx + 4 + 64])
        if p["valid"]:
            res["point"] = (p["x"], p["y"])
            res["on_curve"] = True
            return res
    # 退路：04 42 00 04 …（部分实现把位串再包一层）
    marker2 = b"\x04\x42\x00\x04"
    idx = cert.find(marker2)
    if idx >= 0 and idx + 5 + 64 <= len(cert):
        p = parse_public_key(cert[idx + 5:idx + 5 + 64])
        if p["valid"]:
            res["point"] = (p["x"], p["y"])
            res["on_curve"] = True
            return res
    res["note"] = "未在证书中找到 BIT STRING 形式的 SM2 公钥"
    return res


# --------------------------------------------------------------------------
# SM2 验签
# --------------------------------------------------------------------------


def compute_za(pub: Tuple[int, int], uid: bytes = DEFAULT_UID) -> bytes:
    entl = (len(uid) * 8).to_bytes(2, "big")
    return sm3(entl + uid
               + A.to_bytes(32, "big") + B.to_bytes(32, "big")
               + GX.to_bytes(32, "big") + GY.to_bytes(32, "big")
               + pub[0].to_bytes(32, "big") + pub[1].to_bytes(32, "big"))


def sm2_verify(pub: Tuple[int, int], msg: bytes, sig: bytes,
               uid: bytes = DEFAULT_UID) -> bool:
    """按 GB/T 32918.2 验签。sig 为 DER 编码的 (r, s)。"""
    rs = parse_der_signature(sig)
    if rs is None:
        return False
    r, s = rs
    if not (1 <= r < N - 1 and 1 <= s < N - 1):
        return False
    e = int.from_bytes(sm3(compute_za(pub, uid) + msg), "big")
    t = (r + s) % N
    if t == 0:
        return False
    pt = point_add(point_mul(s, G), point_mul(t, pub))
    if pt is None:
        return False
    return (e + pt[0]) % N == r


# --------------------------------------------------------------------------
# GM/T 35276 SM2 密文结构
# --------------------------------------------------------------------------


def parse_sm2_cipher(blob: bytes) -> dict:
    """解析 SEQUENCE{XCoordinate INTEGER, YCoordinate INTEGER,
    HASH OCTET STRING, CipherText OCTET STRING}。

    返回 {"valid", "c1_on_curve", "hash_len", "ct_len", "note"}。
    """
    res = {"valid": False, "c1_on_curve": False, "hash_len": None,
           "ct_len": None, "note": "", "encoding": "DER", "c1": None,
           "c1_bytes": None, "hash": None, "ct": None}
    try:
        tag, hdr, length, voff = der_tlv(blob, 0)
        if tag != 0x30:
            res["note"] = "首字节不是 SEQUENCE(0x30)"
            return res
        o = voff
        tag_x, _, len_x, off_x = der_tlv(blob, o)
        o = off_x + len_x
        tag_y, _, len_y, off_y = der_tlv(blob, o)
        o = off_y + len_y
        tag_h, _, len_h, off_h = der_tlv(blob, o)
        o = off_h + len_h
        tag_c, _, len_c, off_c = der_tlv(blob, o)
        if (tag_x, tag_y, tag_h, tag_c) != (0x02, 0x02, 0x04, 0x04):
            res["note"] = "字段顺序/类型不符（期望 INTEGER,INTEGER,OCTET,OCTET）"
            return res
        x = int.from_bytes(blob[off_x:off_x + len_x], "big")
        y = int.from_bytes(blob[off_y:off_y + len_y], "big")
        res["c1_on_curve"] = on_curve(x, y)
        res["hash_len"] = len_h
        res["ct_len"] = len_c
        res["c1"] = (x, y)
        res["hash"] = blob[off_h:off_h + len_h]
        res["ct"] = blob[off_c:off_c + len_c]
        res["valid"] = res["c1_on_curve"] and len_h == 32
        if not res["valid"]:
            res["note"] = "C1 不在曲线上或 HASH 长度非 32"
    except ValueError as exc:
        res["note"] = "DER 解析失败: %s" % exc
    return res


def find_curve_points(blob: bytes, widths=(64, 32)) -> List[Tuple[int, int, int]]:
    """在 blob 里穷举所有偏移，找宽度 32/64 字节、落在 SM2 曲线上的 (x,y)。

    用于区分两种失败：**布局不认识**（点存在但偏移/宽度不对）与**根本不是 SM2 密文**
    （任何偏移都找不到曲线点）。随机字节命中曲线点的概率约 2⁻¹²⁸，因此「找不到」
    是强证据，不是启发式猜测。
    """
    hits: List[Tuple[int, int, int]] = []
    for w in widths:
        for off in range(0, len(blob) - 2 * w + 1):
            x = int.from_bytes(blob[off:off + w], "big")
            y = int.from_bytes(blob[off + w:off + 2 * w], "big")
            if on_curve(x, y):
                hits.append((off, w, x))
    return hits


def parse_sm2_cipher_flex(blob: bytes) -> dict:
    """先按 GM/T 35276 的 DER 结构解析；失败再尝试实现常见的定长结构。

    已见实装（LINX）：C1 用两个 64 字节大整数表示（共 128B）+ C3(32B) + C2(32B)
    = 192B，即 C1x 左补 32 字节零。语义正确但非 DER。
    """
    res = parse_sm2_cipher(blob)
    if res["valid"]:
        return res

    def attempt(c1_len: int, name: str) -> Optional[dict]:
        if len(blob) < c1_len + 64:
            return None
        if c1_len == 128:
            x = int.from_bytes(blob[0:64], "big")
            y = int.from_bytes(blob[64:128], "big")
        elif c1_len == 65 and blob[:1] == b"\x04":
            x = int.from_bytes(blob[1:33], "big")
            y = int.from_bytes(blob[33:65], "big")
        else:
            x = int.from_bytes(blob[0:32], "big")
            y = int.from_bytes(blob[32:64], "big")
        if not on_curve(x, y):
            return None
        h = blob[c1_len:c1_len + 32]
        ct = blob[c1_len + 32:]
        if len(h) != 32 or len(ct) < 16:
            return None
        return {"valid": True, "c1_on_curve": True, "hash_len": len(h),
                "ct_len": len(ct), "encoding": name, "c1": (x, y),
                "c1_bytes": c1_len, "hash": h, "ct": ct,
                "note": "非 DER 定长结构：C1 占 %d 字节" % c1_len}

    for c1_len, name in ((128, "fixed-64"), (65, "raw-04"), (64, "raw-64")):
        r = attempt(c1_len, name)
        if r:
            return r
    pts = find_curve_points(blob)
    if pts:
        note = ("布局未识别：blob 中偏移 %d（宽 %d 字节）处存在 SM2 曲线点，"
                "但按已知布局都取不到完整 C1/C3/C2" % (pts[0][0], pts[0][1]))
    else:
        note = ("整段 %d 字节内找不到任何 SM2 曲线点（已穷举 32/64 字节宽、全部偏移），"
                "判定**不是 SM2 密文**，而非布局未识别" % len(blob))
    return {"valid": False, "c1_on_curve": False, "hash_len": None,
            "ct_len": None, "encoding": "unknown", "c1": None,
            "c1_bytes": None, "hash": None, "ct": None,
            "curve_points": [(o, w) for o, w, _ in pts], "note": note}


# --------------------------------------------------------------------------
# 公钥指纹 / SPKI / OpenSSH 证书
# --------------------------------------------------------------------------

SM2_OID_DER = bytes.fromhex("06082a811ccf5501822d")   # 1.2.156.10197.1.301
EC_PUBKEY_OID_DER = bytes.fromhex("06072a8648ce3d0201")  # 1.2.840.10045.2.1


def spki_der(point: Tuple[int, int]) -> bytes:
    """把 (x, y) 打包成 DER SubjectPublicKeyInfo（id-ecPublicKey + sm2）。"""
    alg = EC_PUBKEY_OID_DER + SM2_OID_DER
    alg_seq = b"\x30" + bytes([len(alg)]) + alg
    bits = b"\x03\x42\x00\x04" + point[0].to_bytes(32, "big") \
        + point[1].to_bytes(32, "big")
    body = alg_seq + bits
    return b"\x30" + bytes([len(body)]) + body


def pubkey_fingerprint(point: Tuple[int, int], form: str = "uncompressed") -> str:
    """公钥指纹（SHA-256 hex，仅用于身份比对，不参与合规判定）。

    form="uncompressed"（默认，实测会话采用的口径）：SHA256(0x04‖X‖Y)
    form="raw"：SHA256(X‖Y)
    form="spki"：SHA256(SubjectPublicKeyInfo DER)，与
                 `openssl pkey -pubin -outform DER | sha256` 可比
    """
    x = point[0].to_bytes(32, "big")
    y = point[1].to_bytes(32, "big")
    if form == "spki":
        data = spki_der(point)
    elif form == "raw":
        data = x + y
    else:
        data = b"\x04" + x + y
    return hashlib.sha256(data).hexdigest()


def parse_openssh_cert(blob: bytes) -> dict:
    """识别并尽力解析 OpenSSH 证书（*-cert-v01@openssh.com）。

    结构：string 证书类型 ‖ string nonce ‖ <底层公钥字段> ‖ uint64 serial
          ‖ uint32 type ‖ string key id ‖ string principals ‖ ...
    注意：**不是 X.509/DER**，不能按 DER 解析。
    """
    out = {"is_cert": False, "cert_type": None, "point": None,
           "on_curve": False, "serial": None, "cert_kind": None,
           "fields": 0, "note": ""}
    if len(blob) < 8:
        return out
    n = int.from_bytes(blob[:4], "big")
    if n <= 0 or 4 + n > len(blob):
        return out
    try:
        name = blob[4:4 + n].decode("ascii")
    except UnicodeDecodeError:
        return out
    if not name.endswith("-cert-v01@openssh.com"):
        return out
    out["is_cert"] = True
    out["cert_type"] = name
    out["cert_kind"] = "host" if "host" in name else "user"

    # 逐个 string 扫描，找出 64/65 字节且在曲线上的公钥
    o = 4 + n
    seen = 0
    while o + 4 <= len(blob):
        blen = int.from_bytes(blob[o:o + 4], "big")
        if blen > len(blob) - o - 4:
            break
        chunk = blob[o + 4:o + 4 + blen]
        o += 4 + blen
        seen += 1
        if blen in (64, 65):
            pk = parse_public_key(chunk)
            if pk["valid"]:
                out["point"] = (pk["x"], pk["y"])
                out["on_curve"] = True
                # serial(uint64) + type(uint32) 紧跟在公钥字段之后
                if o + 12 <= len(blob):
                    out["serial"] = int.from_bytes(blob[o:o + 8], "big")
                    t = int.from_bytes(blob[o + 8:o + 12], "big")
                    out["cert_kind"] = {1: "user", 2: "host"}.get(t, "type=%d" % t)
                break
        if seen > 12:
            break
    out["fields"] = seen
    if not out["on_curve"]:
        out["note"] = "已识别为 OpenSSH 证书，但未提取到曲线上的 SM2 公钥"
    return out


# --------------------------------------------------------------------------
# 签名（仅用于生成测试样本 / 自检，协议分析不需要）
# --------------------------------------------------------------------------


def der_int(n: int) -> bytes:
    b = n.to_bytes((n.bit_length() + 7) // 8 or 1, "big")
    if b[0] & 0x80:
        b = b"\x00" + b
    return b"\x02" + bytes([len(b)]) + b


def der_sig(r: int, s: int) -> bytes:
    body = der_int(r) + der_int(s)
    return b"\x30" + bytes([len(body)]) + body


def sm2_sign(priv: int, msg: bytes, k: Optional[int] = None) -> bytes:
    """GB/T 32918.2 签名。k 省略时由 (priv, msg) 派生，保证可复现。"""
    pub = point_mul(priv, G)
    if pub is None:
        raise ValueError("私钥非法")
    e = int.from_bytes(sm3(compute_za(pub) + msg), "big")
    if k is None:
        k = int.from_bytes(sm3(priv.to_bytes(32, "big") + msg + b"sign"), "big") % (N - 1) + 1
    while True:
        pt = point_mul(k, G)
        if pt is None:
            k = (k + 1) % N or 1
            continue
        r = (e + pt[0]) % N
        if r == 0 or (r + k) % N == 0:
            k = (k + 1) % N or 1
            continue
        s = (pow(1 + priv, N - 2, N) * (k - r * priv)) % N
        if s == 0:
            k = (k + 1) % N or 1
            continue
        return der_sig(r, s)
