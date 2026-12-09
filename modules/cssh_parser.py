# -*- coding: utf-8 -*-
"""CSSH（GM/T 0129-2023 国密 SSH 协议）解析模块。

Wireshark 等工具无法识别 CSSH（只能看到 TCP），本模块直接深入 TCP
负载字节流检索并重组 CSSH 会话：

* 按 "CSSH-1.0-" 版本前缀定位会话；
* 按 RFC 4253 传输层分帧（packet_length / padding_length / payload / padding）
  重组每个方向的握手报文；
* 解析国密扩展消息：KEX_REQUEST(200)、KEX_REPLY(201)、KEX(202)；
* 从 KEX_REPLY 中提取双证书（签名证书 || 加密证书）、random-server 与 SM2 签名；
* 还原 SKE 验签：M = random-client || random-server，用签名证书公钥做 SM2 验签
  （默认用户标识 "1234567812345678"，签名按 GB/T 35276 DER 编码）。
"""

import re
import struct
from html import escape

from . import tls_parser as _tl

# ------------------------------------------------------------- 常量

CSSH_VERSION_PREFIX = b"CSSH-1.0"
_MSG_NAMES = {
    20: "KEXINIT（协商初始化）",
    21: "NEWKEYS（新密钥生效）",
    200: "KEX_REQUEST（密钥协商请求）",
    201: "KEX_REPLY（密钥协商应答）",
    202: "KEX（密钥协商-加密主密钥）",
    1: "DISCONNECT（断开连接）",
    5: "SERVICE_REQUEST（服务请求）",
    6: "SERVICE_ACCEPT（服务同意）",
    50: "USERAUTH_REQUEST（用户鉴别请求）",
    51: "USERAUTH_FAILURE（鉴别失败）",
    52: "USERAUTH_SUCCESS（鉴别成功）",
    53: "USERAUTH_BANNER（横幅）",
    56: "USERAUTH_PK_OK（公钥确认）",
    210: "USERAUTH_CHALLENGE（鉴别挑战）",
    211: "USERAUTH_RESPOND（鉴别响应）",
}
_KEXINIT_NAMES = (
    "密钥交换算法", "服务端主机密钥算法",
    "加密算法(客户端→服务端)", "加密算法(服务端→客户端)",
    "MAC 算法(客户端→服务端)", "MAC 算法(服务端→客户端)",
    "压缩算法(客户端→服务端)", "压缩算法(服务端→客户端)",
    "语言(客户端→服务端)", "语言(服务端→客户端)",
)
MAX_PACKET_LEN = 1 << 20  # 1MB，超限视为进入加密阶段

# ------------------------------------------------------------- SM2 曲线（点位校验，不依赖 gmssl）
SM2_P = int("FFFFFFFEFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF00000000FFFFFFFFFFFFFFFF", 16)
SM2_A = int("FFFFFFFEFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF00000000FFFFFFFFFFFFFFFC", 16)
SM2_B = int("28E9FA9E9D9F5E344D5A9E4BCF6509A7F39789F515AB8F92DDBCBD414D940E93", 16)


def _point_on_sm2(x, y):
    if not (0 <= x < SM2_P and 0 <= y < SM2_P):
        return False
    return (y * y - (x * x * x + SM2_A * x + SM2_B)) % SM2_P == 0


def _point_from_bytes(b):
    """64B x||y 或 65B 04||x||y → (x, y)；非法返回 None。"""
    if len(b) == 65 and b[0] == 0x04:
        b = b[1:]
    if len(b) != 64:
        return None
    return int.from_bytes(b[:32], "big"), int.from_bytes(b[32:], "big")


_CRED_KIND_CN = {
    "cert": "X.509 证书（DER）",
    "openssh-cert": "OpenSSH 证书（-cert-v01）",
    "pubkey": "裸 SM2 公钥",
    "sm4key": "SM4 会话密钥（32B legacy）",
    "opaque": "无法识别",
}


def _parse_openssh_cert(blob):
    """OpenSSH 证书（*-cert-v01@openssh.com）：尽力提取底层 SM2 公钥点。"""
    out = {"point": None, "serial": None, "note": ""}
    if len(blob) < 8:
        return out
    n = int.from_bytes(blob[:4], "big")
    if n <= 0 or 4 + n > len(blob):
        return out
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
            pt = _point_from_bytes(chunk)
            if pt and _point_on_sm2(*pt):
                out["point"] = pt
                if o + 8 <= len(blob):
                    out["serial"] = int.from_bytes(blob[o:o + 8], "big")
                break
        if seen > 12:
            break
    if out["point"] is None:
        out["note"] = "已识别为 OpenSSH 证书，但未提取到曲线上的 SM2 公钥"
    return out


def classify_credential(blob):
    """把 KEX_REPLY 中的一个凭证字段归类（证书 / OpenSSH 证书 / 裸公钥 / SM4 密钥）。"""
    out = {"kind": "opaque", "len": len(blob), "point": None, "on_curve": None,
           "cert": None, "serial": None, "note": ""}
    if not blob:
        out["note"] = "空字段"
        return out
    # OpenSSH 证书（首串以 -cert-v01@openssh.com 结尾；不是 DER）
    if len(blob) >= 8:
        n = int.from_bytes(blob[:4], "big")
        if 0 < n <= len(blob) - 4:
            try:
                name = blob[4:4 + n].decode("ascii")
            except UnicodeDecodeError:
                name = ""
            if name.endswith("-cert-v01@openssh.com"):
                info = _parse_openssh_cert(blob)
                out.update(kind="openssh-cert", point=info["point"],
                           serial=info["serial"],
                           on_curve=(True if info["point"] else False),
                           note=info["note"])
                return out
    # DER X.509 证书
    if blob[0] == 0x30:
        info = _cert_parse(blob)
        if info and (info.get("subject") or info.get("der_hex")):
            out["kind"] = "cert"
            out["cert"] = info
            pt = _pubkey_point_hex(blob)
            if pt:
                x, y = int(pt[2:66], 16), int(pt[66:], 16)
                out.update(point=(x, y), on_curve=_point_on_sm2(x, y))
            return out
    # 裸公钥 / SM4 密钥
    if len(blob) in (64, 65):
        pt = _point_from_bytes(blob)
        if pt:
            out.update(kind="pubkey", point=pt, on_curve=_point_on_sm2(*pt))
            if not out["on_curve"]:
                out["note"] = "点不在 SM2 曲线上"
            return out
    if len(blob) == 32:
        out.update(kind="sm4key")
        return out
    out["note"] = "既非 DER 证书也非 SM2 公钥结构"
    return out


def _parse_kex_reply_structured(payload):
    """KEX_REPLY(201) 结构化解析：全部 SSH string → 8B random-server 定位。

    其前 N 个字段为服务端身份凭证（证书/裸公钥/SM4 密钥，1~2 个），其后为签名。
    （依据 libssh 改造源码 gm_kex.c：ssh_buffer_unpack(packet,"SSSS") 与
      gm_sm2_parse_cert_or_key() 的证书-or-裸公钥双形态）"""
    o, fields = 1, []
    while o + 4 <= len(payload):
        n = int.from_bytes(payload[o:o + 4], "big")
        if n < 0 or o + 4 + n > len(payload):
            break
        fields.append(payload[o + 4:o + 4 + n])
        o += 4 + n
    rnd_i = next((i for i, f in enumerate(fields) if len(f) == 8), None)
    if rnd_i is None:
        return {"fields": [len(f) for f in fields], "creds": fields,
                "random_server": None, "sign": None, "structure_ok": False}
    return {"fields": [len(f) for f in fields], "creds": fields[:rnd_i],
            "random_server": fields[rnd_i],
            "sign": fields[rnd_i + 1] if rnd_i + 1 < len(fields) else None,
            "structure_ok": True}


def parse_enc_k(blob):
    """判定 KEX(202) 的 enc(K) 是否合法 SM2 密文，并识别布局。

    支持的布局：
      * der       —— GM/T 35276 ASN.1：SEQUENCE{INTEGER x, INTEGER y, OCTET C3, OCTET C2}
      * fixed-64  —— 192B：C1x/C1y 各左补 32 字节零（LINX 服务端实测）
      * interleaved —— 192B：R1(32)‖C1x(32)‖R2(32)‖C1y(32)‖C3(32)‖C2
                       （libssh 改造客户端实测，见 gm_kex.c 的 cipher 拼装）
      * raw-04 / raw-64 —— 65B / 64B 连续 C1
      * sm4-32    —— 32B：SM4 包裹的会话密钥（legacy，非 SM2 密文）
    """
    res = {"layout": "unknown", "c1_on_curve": False, "valid_sm2": False, "note": ""}
    n = len(blob)
    # 1) DER
    if n > 8 and blob[0] == 0x30:
        try:
            o = 1
            ln = blob[o]; o += 1
            if ln & 0x80:
                k = ln & 0x7F; ln = int.from_bytes(blob[o:o + k], "big"); o += k
            if o + 2 <= n and blob[o] == 0x02:
                rl = blob[o + 1]; x = int.from_bytes(blob[o + 2:o + 2 + rl], "big"); o += 2 + rl
                if o + 2 <= n and blob[o] == 0x02:
                    sl = blob[o + 1]; y = int.from_bytes(blob[o + 2:o + 2 + sl], "big"); o += 2 + sl
                    if o + 2 <= n and blob[o] == 0x04:
                        res.update(layout="der", c1_on_curve=_point_on_sm2(x, y))
                        res["valid_sm2"] = bool(res["c1_on_curve"])
                        res["note"] = "GM/T 35276 ASN.1 序列化"
                        return res
        except Exception:
            pass
    # 2) fixed-64（C1x/C1y 各 64 字节大整数）
    if n >= 192:
        x = int.from_bytes(blob[0:64], "big")
        y = int.from_bytes(blob[64:128], "big")
        if _point_on_sm2(x, y):
            res.update(layout="fixed-64", c1_on_curve=True, valid_sm2=True,
                       note="C1 以 64 字节大整数表示（各左补 32 字节零）")
            return res
    # 3) interleaved（任意两个 32B 窗口构成曲线点；覆盖 R1‖C1x‖R2‖C1y‖C3‖C2）
    if n >= 96:
        wins = [(i, int.from_bytes(blob[i:i + 32], "big"))
                for i in range(0, n - 31, 32)]
        for i, x in wins:
            for j, y in wins:
                if i != j and _point_on_sm2(x, y):
                    res.update(layout="interleaved", c1_on_curve=True, valid_sm2=True,
                               note="C1x 偏移 %d、C1y 偏移 %d（libssh 交错填充布局）" % (i, j))
                    return res
    # 4) 连续 C1
    for layout, off, w in (("raw-04", 1, 32), ("raw-64", 0, 32)):
        if n >= off + 2 * w:
            if layout == "raw-04" and blob[0] != 0x04:
                continue
            x = int.from_bytes(blob[off:off + w], "big")
            y = int.from_bytes(blob[off + w:off + 2 * w], "big")
            if _point_on_sm2(x, y):
                res.update(layout=layout, c1_on_curve=True, valid_sm2=True)
                return res
    # 5) SM4 legacy
    if n == 32:
        res.update(layout="sm4-32", note="32 字节，SM4 包裹的会话密钥（legacy 模式，非 SM2 密文）")
        return res
    res["note"] = "整段 %d 字节内找不到 SM2 曲线点，非合法 SM2 密文" % n
    return res


def cssh_client_direction(msgs, init=""):
    """判定客户端方向，返回 (dir_txt, basis)。

    依据强弱：KEX_REQUEST(200)/KEX(202) 发送方 → KEX_REPLY(201) 反方向 →
    SERVICE/USERAUTH 标记 → TCP SYN 发起方 → 版本串先发者（弱）。
    注意：GM 改造的 libssh 客户端**故意等**服务端先发版本串（client.c 的
    WITH_LCSSM_GM 分支），故版本串顺序不可作为方向依据。
    """
    def dirs_with(mts):
        return [m["dir"] for m in msgs if m.get("mt") in mts]

    c = dirs_with((200, 202))          # KEX_REQUEST / KEX(enc K) = 客户端
    if c:
        return c[0], "kex_request"
    s = dirs_with((201,))              # KEX_REPLY = 服务端
    if s:
        return ("B->A" if s[0] == "A->B" else "A->B"), "kex_reply"
    cli = dirs_with((5, 50, 211))      # SERVICE_REQUEST / USERAUTH_REQUEST / USERAUTH_RESPOND
    srv = dirs_with((6, 51, 52, 210))  # SERVICE_ACCEPT / USERAUTH_*
    if len(cli) > len(srv) and cli:
        return cli[0], "userauth"
    if len(srv) > len(cli) and srv:
        return ("B->A" if srv[0] == "A->B" else "A->B"), "userauth"
    if init in ("ab", "ba"):
        return ("A->B" if init == "ab" else "B->A"), "tcp_init"
    ver = [m["dir"] for m in msgs if m.get("type") == "版本交换"]
    if ver:
        return ver[0], "banner"
    return "A->B", "default"


# ------------------------------------------------------------- 国密算法高亮

# 命中即视为国密算法：SM2/SM3/SM4 系列（含曲线 curvesm2）、CBC-MAC、国密 HMAC(SM3)
_GM_RE = re.compile(
    r"(?i)\bsm2\b|\bsm3\b|\bsm4\b|curvesm2|hmac-sm3|cbc-mac")


def is_gm_algo(name):
    """该协商算法名是否为国密算法（用于协商算法列表中只高亮国密项）。"""
    n = str(name or "").strip()
    if not n:
        return False
    if _GM_RE.search(n):
        return True
    return n.upper() in ("CBC-MAC", "HMAC")


def highlight_algs(text):
    """把逗号分隔的算法列表渲染成 HTML：只对国密算法加高亮徽标，其余保持普通文本。"""
    items = [x.strip() for x in str(text or "").split(",") if x.strip()]
    parts = []
    for it in items:
        if is_gm_algo(it):
            parts.append("<span style='background:#DCFCE7;color:#166534;border-radius:3px;"
                         "padding:0 4px;font-weight:bold'>%s</span>" % escape(it))
        else:
            parts.append(escape(it))
    return ",".join(parts)

# ------------------------------------------------------------- TCP 流重组


def _flow_stream(pkts, sip, sport, dip, dport):
    """同 _flow_payloads，但保留每段的真实包号，返回 (合并字节流, [(包号, 分段字节)])。"""
    parts = []
    for i, pkt in enumerate(pkts):
        try:
            if (pkt.haslayer("TCP") and pkt["IP"].src == sip
                    and pkt["TCP"].sport == sport and pkt["IP"].dst == dip
                    and pkt["TCP"].dport == dport):
                parts.append((int(pkt["TCP"].seq), bytes(pkt["TCP"].payload), i + 1))
        except Exception:
            continue
    if not parts:
        return b"", []
    parts.sort()
    merged = []
    i = 0
    while i < len(parts):
        seq, b, no = parts[i]
        j = i
        best, best_no = b, no
        while j + 1 < len(parts) and parts[j + 1][0] == seq:
            j += 1
            if len(parts[j][1]) > len(best):
                best, best_no = parts[j][1], parts[j][2]
        merged.append((best_no, best))
        i = j + 1
    return b"".join(b for _, b in merged), merged


def _pkt_no_at(merged, byte_off):
    """字节偏移 → 该偏移所在 TCP 段的真实包号。"""
    acc = 0
    for no, seg in merged:
        if byte_off < acc + len(seg):
            return no
        acc += len(seg)
    return None


def _flow_payloads(pkts, sip, sport, dip, dport):
    """收集一个方向的 TCP 载荷并按序拼接。

    注意：抓包中同一 seq 可能先出现空 ACK 包后出现数据包（scapy 视图下的
    分段表现），因此按 seq 分组时取载荷最长的那段，避免把版本串 / KEXINIT
    误当重传丢弃。
    """
    parts = []
    for pkt in pkts:
        try:
            if (pkt.haslayer("TCP") and pkt["IP"].src == sip
                    and pkt["TCP"].sport == sport and pkt["IP"].dst == dip
                    and pkt["TCP"].dport == dport):
                parts.append((int(pkt["TCP"].seq), bytes(pkt["TCP"].payload)))
        except Exception:
            continue
    if not parts:
        return b""
    parts.sort()
    out = []
    i = 0
    while i < len(parts):
        seq, b = parts[i]
        j = i
        best = b
        while j + 1 < len(parts) and parts[j + 1][0] == seq:
            j += 1
            if len(parts[j][1]) > len(best):
                best = parts[j][1]
        out.append(best)
        i = j + 1
    return b"".join(out)


def _flow_packet_nos(pkts, sip, sport, dip, dport):
    nos = []
    for i, pkt in enumerate(pkts):
        try:
            if (pkt.haslayer("TCP") and pkt["IP"].src == sip
                    and pkt["TCP"].sport == sport and pkt["IP"].dst == dip
                    and pkt["TCP"].dport == dport):
                nos.append(i + 1)
        except Exception:
            continue
    return nos


def _split_version(data):
    """返回 (version_line, 数据起点)。version 以 CRLF 或 LF 结尾。"""
    nl = data.find(b"\n")
    if nl < 0:
        return data, 0
    return data[:nl].rstrip(b"\r"), nl + 1


def _stream_types(data):
    """扫描一个方向的帧，返回出现的消息类型集合（不做完整解析）。"""
    _, off = _split_version(data)
    types = set()
    while off + 5 <= len(data):
        plen = struct.unpack(">I", data[off:off + 4])[0]
        if plen < 4 or plen > MAX_PACKET_LEN or off + 4 + plen > len(data):
            break
        pdl = data[off + 4]
        if pdl > 255 or plen - 1 - pdl < 0:
            break
        payload = data[off + 5:off + 5 + plen - 1 - pdl]
        if payload:
            types.add(payload[0])
        off += 4 + plen
    return types

def _records(data):
    """按传输层分帧切出 [(type, payload_bytes, msg_no)]，无法继续时停止。"""
    out = []
    o = 0
    while o + 5 <= len(data):
        plen = struct.unpack(">I", data[o:o + 4])[0]
        if plen < 4 or plen > MAX_PACKET_LEN:
            break
        if o + 4 + plen > len(data):
            break
        pdl = data[o + 4]
        if pdl > 255 or plen - 1 - pdl < 0:
            break
        payload = data[o + 5:o + 5 + plen - 1 - pdl]
        out.append(payload)
        o += 4 + plen
    return out, o


def _rd_byte(p, o):
    return p[o], o + 1


def _rd_string(p, o):
    n = struct.unpack(">I", p[o:o + 4])[0]
    o += 4
    return p[o:o + n], o + n


# ------------------------------------------------------------- 握手消息解析


def _parse_kexinit(payload):
    """SSH_MSG_KEXINIT(20): cookie + 10 个 name/串 + first_kex + reserved。"""
    fields = []
    cookie, o = _rd_string(b"\x00\x00\x00\x10" + payload[1:17], 0)
    fields.append(("Cookie 随机数", cookie.hex()))
    o = 17
    for name in _KEXINIT_NAMES:
        s, o = _rd_string(payload, o)
        fields.append((name, s.decode("utf-8", "replace") or "(空)"))
    if o + 5 <= len(payload):
        fk = payload[o]
        fields.append(("first_kex_packet_follows", "是" if fk else "否"))
    return fields


def _parse_kex_request(payload):
    """KEX_REQUEST(200): string random-client(8字节)。"""
    rc, o = _rd_string(payload, 1)
    return [("random-client", rc.hex()), ("random-client 长度", "%d 字节" % len(rc))]


def _parse_kex_reply(payload, session):
    """KEX_REPLY(201) 结构化解析：凭证 1~2 个（证书/裸公钥/SM4 密钥）+ random-server + 签名。"""
    st = _parse_kex_reply_structured(payload)
    creds = st.get("creds") or []
    fields = []
    for i, blob in enumerate(creds, 1):
        ci = classify_credential(blob)
        note = ""
        if ci.get("on_curve") is False:
            note = "，点不在 SM2 曲线上"
        elif ci.get("on_curve") is True:
            note = "，点在校验通过"
        fields.append(("凭证 %d" % i, "%s，%d 字节%s"
                       % (_CRED_KIND_CN.get(ci["kind"], ci["kind"]), ci["len"], note)))
    fields.append(("random-server", (st["random_server"] or b"").hex()))
    fields.append(("签名值 (DER)", (st["sign"] or b"").hex()))
    session["reply"] = {
        "creds": [classify_credential(b) for b in creds],
        "random_server": st["random_server"] or b"",
        "sign": st["sign"] or b"",
        "structure_ok": st.get("structure_ok", False),
    }
    return fields

def _parse_kex(payload):
    """KEX(202): string enc(K)（SM2 公钥加密的 32 字节主密钥）。"""
    enc, o = _rd_string(payload, 1)
    info = "SM2 密文，%d 字节" % len(enc)
    if len(enc) >= 66 and enc[0] == 0x04:
        info += "（C1=65 字节未压缩点 + C3=32 字节 SM3 + C2=%d 字节密文）" % (len(enc) - 97)
    return [("enc(K)（SM2 加密主密钥）", enc.hex()), ("enc(K) 说明", info)]


# ------------------------------------------------------------- 会话汇总


def _cert_parse(der):
    try:
        return _tl._parse_der_cert(der) or {}
    except Exception:
        return {"error": "证书解析失败"}


def _pubkey_point_hex(der):
    """从证书 DER 提取 SM2 公钥点 → '04||X||Y' HEX（65 字节）。"""
    try:
        _, body, _ = _tl._ber_tlv(der, 0)
        _, tbs, off = _tl._ber_tlv(body, 0)
        _, _, off = _tl._ber_tlv(tbs, 0)          # version [0]（或 serial）
        if tbs[0] == 0xA0:
            _, _, off = _tl._ber_tlv(tbs, off)    # serial
        cnt = 0
        spki = None
        while off < len(tbs):
            tg, val, off = _tl._ber_tlv(tbs, off)
            if tg == 0x30:
                cnt += 1
                if cnt >= 5:   # sig,issuer,validity,subject,spki
                    spki = val
                    break
        if spki is None:
            return None
        _, _, o2 = _tl._ber_tlv(spki, 0)
        _, bitstr, _ = _tl._ber_tlv(spki, o2)
        raw = bitstr[1:]
        if raw[:1] == b"\x04" and len(raw) == 65:
            return raw.hex()
        return None
    except Exception:
        return None


def _derive_sign_raw(sig_der):
    """GB/T 35276 DER 签名 (30 .. r .. s ..) → 64 字节 raw r||s。"""
    try:
        if not sig_der or sig_der[0] != 0x30:
            return None
        o = 2
        assert sig_der[o] == 0x02
        rl = sig_der[o + 1]
        r = int.from_bytes(sig_der[o + 2:o + 2 + rl], "big")
        o = o + 2 + rl
        assert sig_der[o] == 0x02
        sl = sig_der[o + 1]
        s = int.from_bytes(sig_der[o + 2:o + 2 + sl], "big")
        return r.to_bytes(32, "big") + s.to_bytes(32, "big")
    except Exception:
        return None


def _pub_point_ints(pub_hex):
    """'04||X||Y'(130) / 'x||y'(128) → (x, y) int；非法返回 None。"""
    t = str(pub_hex or "").strip()
    if len(t) == 130 and t[:2].lower() == "04":
        t = t[2:]
    if len(t) != 128:
        return None
    try:
        return int(t[:64], 16), int(t[64:], 16)
    except ValueError:
        return None


def _sm2_verify(sign_der, message, pubkey_hex):
    """SM2 验签（纯 Python 实现，移动端不依赖 gmssl/Cryptodome）。返回 (ok, detail)。"""
    try:
        from . import gm_sm2 as _g
    except Exception as e:  # noqa: BLE001
        return None, "SM2 验签实现不可用：%s" % e
    pt = _pub_point_ints(pubkey_hex)
    if pt is None:
        return None, "未能从凭证提取 SM2 公钥点"
    try:
        ok = _g.sm2_verify(pt, message, bytes(sign_der))
        return bool(ok), ("通过" if ok else "失败")
    except Exception as e:  # noqa: BLE001
        return None, "验签异常：%s" % e


def analyze_cssh(pkts):
    """扫描 pcap，返回所有 CSSH 会话（含握手消息、双证书、验签结果）。

    返回列表，每个元素：
      client / server / client_version / server_version
      messages: [{no, dir, title, fields}]
      kex: 汇总 {random_client, random_server, sign_verify, sign_cert, enc_cert,
                 enc_k, algorithms, cookie_c, cookie_s}
    """
    # 第一遍：找出所有含 CSSH 版本串的流，并按版本串时间先后确定客户端方向
    cssh = {}
    for i, pkt in enumerate(pkts):
        if not pkt.haslayer("TCP"):
            continue
        try:
            sip, sport = pkt["IP"].src, pkt["TCP"].sport
            dip, dport = pkt["IP"].dst, pkt["TCP"].dport
        except Exception:
            continue
        pay = bytes(pkt["TCP"].payload)
        if CSSH_VERSION_PREFIX not in pay:
            continue
        key = tuple(sorted(((sip, sport), (dip, dport))))
        entry = cssh.setdefault(key, {"ends_time": {}, "no": i + 1})
        # 只登记「发送端」自身版本串的 (时间, 包序号)，避免把目的端误绑到同一包号；
        # 回环抓包两端时间戳可能完全相同，需 (时间, 包序号) 联合排序，先发版本串者为客户端
        entry["ends_time"].setdefault((sip, sport), (float(pkt.time), i + 1))
    if not cssh:
        return []

    sessions = []
    for key in sorted(cssh, key=lambda k: cssh[k]["no"]):
        ends_time = cssh[key]["ends_time"]
        # 方向：协议语义优先（KEX_REQUEST/KEX 发送方=客户端；否则 KEX_REPLY 反方向）。
        # GM 改造的 libssh 客户端会等服务器先发版本串，故版本串顺序不能作为依据。
        prev_client = min(ends_time, key=ends_time.get)
        prev_server = max(ends_time, key=ends_time.get)
        c2s_raw, c_merged = _flow_stream(pkts, *prev_client, *prev_server)
        s2c_raw, s_merged = _flow_stream(pkts, *prev_server, *prev_client)
        ta, tb = _stream_types(c2s_raw), _stream_types(s2c_raw)
        swap = bool((200 in tb or 202 in tb) or (201 in ta)) and not bool(
            (200 in ta or 202 in ta) or (201 in tb))
        if swap:
            client, server = prev_server, prev_client
            c2s, s2c, c_merged, s_merged = s2c_raw, c2s_raw, s_merged, c_merged
        else:
            client, server = prev_client, prev_server
            c2s, s2c, c_merged, s_merged = c2s_raw, s2c_raw, c_merged, s_merged
        cv, c_off = _split_version(c2s)
        sv, s_off = _split_version(s2c)

        session = {
            "client": client, "server": server,
            "client_version": cv.decode("utf-8", "replace"),
            "server_version": sv.decode("utf-8", "replace"),
            "messages": [], "kex": {},
        }
        def feed(payload, no, d):
            if not payload:
                return
            mt = payload[0]
            title = _MSG_NAMES.get(mt, "USERVAR/未知 (type=%d)" % mt)
            fields = []
            if mt == 20:
                fields = _parse_kexinit(payload)
            elif mt == 200:
                fields = _parse_kex_request(payload)
            elif mt == 201:
                fields = _parse_kex_reply(payload, session)
            elif mt == 202:
                fields = _parse_kex(payload)
            else:
                fields = [("备注", "未在该版解析器中细化，或为加密后报文")]
            session["messages"].append({
                "no": no, "dir": d, "title": title, "type": mt, "fields": fields,
            })

        # 流内按记录推进偏移，用真实包号标注每条握手消息
        def walk(stream, base_off, merged, d):
            off = 0
            while off + 5 <= len(stream):
                plen = struct.unpack(">I", stream[off:off + 4])[0]
                if plen < 4 or plen > MAX_PACKET_LEN or off + 4 + plen > len(stream):
                    return
                pdl = stream[off + 4]
                if pdl > 255 or plen - 1 - pdl < 0:
                    return
                payload = stream[off + 5:off + 5 + plen - 1 - pdl]
                no = _pkt_no_at(merged, base_off + off)
                feed(payload, no, d)
                off += 4 + plen

        walk(c2s[c_off:], c_off, c_merged, "c->s")
        walk(s2c[s_off:], s_off, s_merged, "s->c")

        # 按通信顺序排序消息（以包号为准）
        session["messages"].sort(key=lambda m: (m["no"] is None, m["no"] or 0))

        kex = session.setdefault("kex", {})
        kex["cookie_c"] = kex["cookie_s"] = None
        kex["alg_kex"] = kex["alg_enc"] = kex["alg_mac"] = None
        for m in session["messages"]:
            f = dict(m.get("fields") or [])
            if m["dir"] == "c->s" and m.get("type") == 200:
                kex["random_client"] = f.get("random-client")
        reply = session.get("reply")
        if reply:
            kex["random_server"] = reply["random_server"].hex()
            kex["sign_der"] = reply["sign"]
            kex["sign_der_hex"] = reply["sign"].hex()
            creds = reply.get("creds") or []
            certs = [c["cert"] for c in creds if c.get("cert")]
            kex["sign_cert"] = certs[0] if certs else {}
            kex["enc_cert"] = certs[1] if len(certs) > 1 else {}
            kex["cred_modes"] = [c["kind"] for c in creds]
            rc = bytes.fromhex(kex.get("random_client") or "")
            rs = reply["random_server"]
            ok, detail, used_pt = None, "", None
            if rc and len(rs) == 8 and reply["sign"]:
                for c in creds:
                    if not c.get("point"):
                        continue
                    prod = "%064x%064x" % c["point"]
                    ok, detail = _sm2_verify(reply["sign"], rc + rs, prod)
                    used_pt = prod
                    if ok is True:
                        break
            kex["sign_pubkey_hex"] = used_pt
            kex["sign_verify"] = ok
            kex["sign_verify_detail"] = detail or "缺少 random-client / random-server / 公钥，无法验签"
            for m in session["messages"]:
                if m.get("type") == 202:
                    fe = dict(m.get("fields") or [])
                    kex["enc_k"] = fe.get("enc(K)（SM2 加密主密钥）")
                    if kex["enc_k"]:
                        kex["enc_k_layout"] = parse_enc_k(bytes.fromhex(kex["enc_k"]))

        # KEXINIT 算法汇总
        for m in session["messages"]:
            if m.get("type") == 20 and m["dir"] == "c->s":
                f = dict(m.get("fields") or [])
                kex["cookie_c"] = f.get("Cookie 随机数")
                kex["alg_kex"] = f.get("密钥交换算法")
                kex["alg_enc"] = f.get("加密算法(客户端→服务端)")
                kex["alg_mac"] = f.get("MAC 算法(客户端→服务端)")
            elif m.get("type") == 20 and m["dir"] == "s->c":
                kex["cookie_s"] = dict(m.get("fields") or []).get("Cookie 随机数")
        sessions.append(session)
    return sessions


# ------------------------------------------------------------- HTML 汇总


def session_summary_html(session):
    """把一次 CSSH 会话渲染成摘要 HTML（主窗口展示 / 弹窗复用）。"""
    k = session.get("kex") or {}
    sc, ec = k.get("sign_cert") or {}, k.get("enc_cert") or {}

    h = []
    h.append("<div style='background:#FFFFFF;border:1px solid #E5E7EB;border-radius:8px;"
             "padding:10px 14px;font-size:12px;line-height:1.8;color:#374151'>")

    h.append("<b style='color:#1F2937'>%s ⇄ %s</b>　<span style='color:#1565C0;font-weight:bold'>CSSH 国密 SSH（GM/T 0129-2023）</span><br>" % (
        ":".join(map(str, session["client"])), ":".join(map(str, session["server"]))))
    h.append("客户端版本：%s<br>服务端版本：%s<br>" % (
        escape(session.get("client_version", "")), escape(session.get("server_version", ""))))

    if k.get("alg_kex"):
        h.append("<b>协商算法</b>：KEX %s<br>&nbsp;&nbsp;加密 %s<br>&nbsp;&nbsp;MAC %s<br>"
                 % (highlight_algs(k.get("alg_kex")),
                    highlight_algs(k.get("alg_enc") or ""),
                    highlight_algs(k.get("alg_mac") or "")))
    if k.get("cookie_c") or k.get("cookie_s"):
        h.append("Cookie(C)=%s<br>Cookie(S)=%s<br>" % (escape(k.get("cookie_c") or "-"),
                                                        escape(k.get("cookie_s") or "-")))

    if k.get("random_client") and k.get("random_server"):
        ok = k.get("sign_verify")
        if ok is True:
            badge = "<span style='background:#DCFCE7;color:#15803D;border-radius:4px;padding:1px 6px;font-weight:bold'>验签通过 ✓</span>"
        elif ok is False:
            badge = "<span style='background:#FEE2E2;color:#B91C1C;border-radius:4px;padding:1px 6px;font-weight:bold'>验签失败 ✗</span>"
        else:
            badge = "<span style='background:#FEF3C7;color:#92400E;border-radius:4px;padding:1px 6px;font-weight:bold'>未能验签 ⚠</span>"
        h.append("<b>服务端身份鉴别（SM2 验签）</b>%s<br>" % badge)
        h.append("&nbsp;&nbsp;random-client = <code>%s</code><br>"
                 "&nbsp;&nbsp;random-server = <code>%s</code><br>"
                 "&nbsp;&nbsp;待签名数据 M = rc ∥ rs（16 字节，用户标识 1234567812345678）<br>"
                 % (escape(k["random_client"]), escape(k["random_server"])))
        if k.get("sign_der_hex"):
            h.append("&nbsp;&nbsp;签名值 (DER) = <code>%s</code><br>" % escape(k["sign_der_hex"]))
        if k.get("sign_pubkey_hex"):
            h.append("&nbsp;&nbsp;签名公钥（签名证书 SPKI）：<code>%s…</code><br>"
                     % escape(k["sign_pubkey_hex"][:48]))
        h.append("&nbsp;&nbsp;验签结果：%s<br>"
                 % escape(k.get("sign_verify_detail") or ""))

    for label, cert in (("签名证书", sc), ("加密证书", ec)):
        sub = cert.get("subject") or ""
        ser = cert.get("serial") or ""
        ku = cert.get("key_usage") or ""
        h.append("<b>%s</b>：使用者 %s（序列号 %s；密钥用途 %s）<br>"
                 % (label, escape(sub), escape(ser), escape(ku)))
    if sc.get("subject") and ec.get("subject") and sc.get("subject") == ec.get("subject"):
        h.append("<span style='color:#15803D'>双证书主体一致 ✓</span><br>")
    # 本测试床的"签名证书"虽用于 SM2 签名，但 keyUsage 未声明数字签名位（如实解析，非误判）
    if sc.get("key_usage") and "数字签名" not in sc.get("key_usage", ""):
        h.append("<span style='color:#B45309'>注：签名证书的 keyUsage 未声明「数字签名」（GB/T "
                 "38540 加密证书格式如实解析，本证书实际仍承担 SM2 签名）</span><br>")

    if k.get("enc_k"):
        h.append("<b>加密主密钥 enc(K)</b>：<code>%s…</code>（%d 字节）<br>" % (
            escape(k["enc_k"][:64]), len(k["enc_k"]) // 2))
    else:
        h.append("<span style='color:#9ca3af'>（未捕获到 SSH_MSG_KEX 加密主密钥报文）</span><br>")

    h.append("</div>")
    return "\n".join(h)


# ------------------------------------------------------------- 时序图流接口
# 与 tls_parser._parse_record_stream / packet_parser.parse_ssh_stream 同风格，
# 供主界面「协议分析」时序图（handshake_view）直接消费 CSSH 会话。

_CERT_KEYS = ("version", "serial", "subject", "issuer", "not_before", "not_after",
              "sig_algorithm", "pubkey", "pubkey_curve", "key_usage", "ext_key_usage",
              "basic_constraints", "sha256_thumb", "sig_value", "der_hex")


def direction_messages(data, direction, base=0, segs=None):
    """解析一个方向的 CSSH 重组流，返回 handshake_view 兼容的消息列表。

    每条消息形如 {"dir", "proto": "CSSH", "type", "mt", "summary", "fields"(dict),
                  "offset", "no"}。KEX_REPLY 携带结构化凭证字段（credN_*/certN_*）。
    """
    msgs = []
    version, off = _split_version(data)
    if version:
        vl = version.decode("utf-8", "replace")
        msgs.append({"dir": direction, "proto": "CSSH", "type": "版本交换", "mt": 0,
                     "summary": vl, "no": _tl._msg_packet_no(segs, base),
                     "offset": base, "fields": {"版本串": vl}})
    while off + 5 <= len(data):
        plen = struct.unpack(">I", data[off:off + 4])[0]
        if plen < 4 or plen > MAX_PACKET_LEN or off + 4 + plen > len(data):
            break
        pdl = data[off + 4]
        if pdl > 255 or plen - 1 - pdl < 0:
            break
        payload = data[off + 5:off + 5 + plen - 1 - pdl]
        abs_off = base + off
        no = _tl._msg_packet_no(segs, abs_off)
        off += 4 + plen
        if not payload:
            continue
        mt = payload[0]
        if mt == 20:
            fd = dict(_parse_kexinit(payload))
            kx = (fd.get("密钥交换算法") or "").split(",")[0]
            msgs.append({"dir": direction, "proto": "CSSH", "type": "KEXINIT", "mt": mt,
                         "summary": "算法协商（首选 kex=%s）" % kx,
                         "no": no, "offset": abs_off, "fields": fd})
        elif mt == 200:
            fd = dict(_parse_kex_request(payload))
            rc = fd.get("random-client") or ""
            msgs.append({"dir": direction, "proto": "CSSH", "type": "KEX_REQUEST", "mt": mt,
                         "summary": "客户端密钥协商请求（random-client %s…）" % rc[:16],
                         "no": no, "offset": abs_off, "fields": fd})
        elif mt == 201:
            fd = _reply_fields(payload)
            rs = fd.get("random-server") or ""
            kinds = [fd.get("cred%d_类型" % i, "?") for i in range(1, (fd.get("凭证数量") or 0) + 1)]
            msgs.append({"dir": direction, "proto": "CSSH", "type": "KEX_REPLY", "mt": mt,
                         "summary": "服务端应答：凭证 %d 个（%s）+ random-server %s… + SM2 签名"
                                    % (len(kinds), " / ".join(kinds) or "无", rs[:16]),
                         "no": no, "offset": abs_off, "fields": fd})
        elif mt == 202:
            fd = dict(_parse_kex(payload))
            msgs.append({"dir": direction, "proto": "CSSH", "type": "KEX", "mt": mt,
                         "summary": "客户端发送 enc(K)（主密钥密文，%d 字节）"
                         % (len(fd.get("enc(K)（SM2 加密主密钥）") or "") // 2),
                         "no": no, "offset": abs_off, "fields": fd})
        elif mt == 21:
            msgs.append({"dir": direction, "proto": "CSSH", "type": "NEWKEYS", "mt": mt,
                         "summary": "切换至 SM4 会话加密", "no": no, "offset": abs_off,
                         "fields": {"说明": "双方切换至 SM4 会话加密，后续载荷不再按明文分帧解析"}})
        else:
            nm = _MSG_NAMES.get(mt, "消息 type=%d" % mt)
            msgs.append({"dir": direction, "proto": "CSSH", "type": nm, "mt": mt,
                         "summary": nm, "no": no, "offset": abs_off,
                         "fields": {"说明": "未在解析器中细化的 USERVAR 消息或加密后载荷"}})
    return msgs


def _reply_fields(payload):
    """KEX_REPLY(201) → 字段 dict（结构化凭证 + 验签素材，不假定「双证书」）。

    依据 libssh 改造源码：字段为 凭证…‖random-server(8B)‖signature，
    凭证可为 X.509 证书 / 裸 SM2 公钥(64/65B) / OpenSSH 证书 / SM4 密钥。
    """
    st = _parse_kex_reply_structured(payload)
    fd = {"random-server": (st["random_server"] or b"").hex(),
          "签名值 (DER)": (st["sign"] or b"").hex()}
    creds = st.get("creds") or []
    fd["凭证数量"] = len(creds)
    cert_count = 0
    for i, blob in enumerate(creds, 1):
        ci = classify_credential(blob)
        pre = "cred%d_" % i
        fd[pre + "类型"] = _CRED_KIND_CN.get(ci["kind"], ci["kind"])
        fd[pre + "长度"] = "%d 字节" % ci["len"]
        if ci.get("on_curve") is not None:
            fd[pre + "曲线校验"] = "在 SM2 曲线上 ✓" if ci["on_curve"] else "不在 SM2 曲线上 ✗"
        if ci.get("point"):
            x, y = ci["point"]
            fd[pre + "公钥点"] = "04%064x%064x" % (x, y)
        if ci.get("serial") is not None:
            fd[pre + "序列号"] = "%X" % ci["serial"]
        if ci.get("note"):
            fd[pre + "说明"] = ci["note"]
        if ci.get("cert"):
            cert_count += 1
            fd[pre + "证书编号"] = cert_count
            cpre = "cert%d_" % cert_count
            for key in _CERT_KEYS:
                if ci["cert"].get(key) is not None:
                    fd[cpre + key] = ci["cert"][key]
    fd["cert_chain_count"] = cert_count
    if st.get("structure_ok") is False:
        fd["结构说明"] = "KEX_REPLY 结构异常（未找到 8 字节 random-server）"
    return fd


def flow_from_reassembly(ab, ba, ab_base=0, ba_base=0, ab_segs=None, ba_segs=None, init=""):
    """从 tls_parser._reassemble_flows 的重组流字典构建 CSSH 时序消息。

    返回 (msgs, cdir_txt, client_version, server_version)；非 CSSH 返回 (None, None, None, None)。
    msgs 已按真实抓包包号排序（跨方向真实时序）；KEX_REPLY 附带结构化凭证、
    验签结论与「协商是否成立」，KEX 附带 enc(K) 布局判定。
    """
    if not (ab.startswith(CSSH_VERSION_PREFIX) or ba.startswith(CSSH_VERSION_PREFIX)):
        return None, None, None, None
    m_ab = direction_messages(ab, "A->B", ab_base, ab_segs) if ab.startswith(CSSH_VERSION_PREFIX) else []
    m_ba = direction_messages(ba, "B->A", ba_base, ba_segs) if ba.startswith(CSSH_VERSION_PREFIX) else []
    msgs = m_ab + m_ba
    if not msgs:
        return None, None, None, None

    # 方向判定：协议语义优先（GM 改造的 libssh 客户端**等**服务端先发版本串，
    # 因此版本串顺序不可作为方向依据，仅作最后兜底并标注依据强弱）
    cdir_txt, basis = cssh_client_direction(msgs, init)
    cdir = "ab" if cdir_txt == "A->B" else "ba"

    c2s = [m for m in msgs if m["dir"] == cdir_txt]
    s2c = [m for m in msgs if m["dir"] != cdir_txt]
    req = next((m["fields"] for m in c2s if m.get("mt") == 200), None)
    rep = next((m for m in s2c if m.get("mt") == 201), None)

    if rep:
        fd = rep["fields"]
        # 凭证模式（双证书 / 裸公钥 / 混合 / SM4 密钥 …）
        creds = [fd.get("cred%d_类型" % i, "") for i in range(1, (fd.get("凭证数量") or 0) + 1)]
        if creds:
            if all(("证书" in c and "OpenSSH" not in c) for c in creds):
                fd["凭证模式"] = "%d 张 X.509 证书" % len(creds)
            elif all("OpenSSH" in c for c in creds):
                fd["凭证模式"] = "%d 张 OpenSSH 证书" % len(creds)
            elif all("裸 SM2 公钥" in c for c in creds):
                fd["凭证模式"] = "%d 个裸 SM2 公钥" % len(creds)
            elif any(("证书" in c) or ("裸 SM2 公钥" in c) for c in creds):
                fd["凭证模式"] = "证书与公钥混合（%s）" % " + ".join(creds)
            else:
                fd["凭证模式"] = "凭证类型无法识别（%s）" % " + ".join(creds)

        # 验签：按凭证顺序尝试（GM/T §8.4.6 签名凭证在前），记录实际使用的那一个
        rc = (req or {}).get("random-client") or ""
        rs = fd.get("random-server") or ""
        sig_hex = fd.get("签名值 (DER)") or ""
        ok, detail, used = None, "", ""
        if rc and rs and sig_hex:
            signed = bytes.fromhex(rc) + bytes.fromhex(rs)
            for i in range(1, (fd.get("凭证数量") or 0) + 1):
                pt = fd.get("cred%d_公钥点" % i) or ""
                if not pt:
                    continue
                ok, detail = _sm2_verify(bytes.fromhex(sig_hex), signed, pt)
                used = "凭证 %d" % i
                if ok is True:
                    break
            fd["验签结果"] = {True: "通过", False: "失败", None: "不可用"}.get(ok)
            fd["验签详情"] = detail
            fd["待签名数据"] = rc + rs
            fd["签名公钥"] = next((fd.get("cred%d_公钥点" % i)
                                 for i in range(1, (fd.get("凭证数量") or 0) + 1)
                                 if fd.get("cred%d_公钥点" % i)), "")
            if used:
                fd["验签所用凭证"] = used
            if ok is True:
                rep["summary"] = ("服务端应答：%s + 验签通过 ✓（random-server %s…）"
                                  % (fd.get("凭证模式", "凭证"), rs[:16]))
        else:
            fd["验签结果"] = "不可用"
            fd["验签详情"] = "缺少 random-client / random-server / 签名，无法验签"

        # enc(K) 布局与合法性
        kex = next((m for m in c2s if m.get("mt") == 202), None)
        enc = None
        if kex:
            ek_hex = (kex["fields"].get("enc(K)（SM2 加密主密钥）") or "")
            if ek_hex:
                enc = parse_enc_k(bytes.fromhex(ek_hex))
                kex["fields"]["enc(K) 布局"] = enc["layout"]
                kex["fields"]["enc(K) 说明"] = enc["note"]
                kex["fields"]["enc(K) C1 曲线校验"] = ("在 SM2 曲线上 ✓" if enc["c1_on_curve"] else "未通过 ✗")
                kex["summary"] = "客户端发送 enc(K)（%d 字节，布局 %s%s）" % (
                    len(ek_hex) // 2, enc["layout"],
                    "，C1 在曲线上 ✓" if enc["c1_on_curve"] else "，C1 校验未通过")

        # 协商是否成立（验签通过 ≠ 协商成立）
        c_nk = any(m.get("mt") == 21 for m in c2s)
        s_nk = any(m.get("mt") == 21 for m in s2c)
        if ok is False:
            est, why = False, "签名不成立"
        elif enc is None:
            est, why = None, "缺 enc(K)，无法判断密钥传递是否成功"
        elif enc["layout"] == "sm4-32":
            if c_nk and s_nk:
                est, why = True, "enc(K) 为 SM4 包裹的会话密钥（legacy 模式，非 SM2 密文）；双方 NEWKEYS 已成"
            else:
                est, why = False, "NEWKEYS 未由双方发送（client=%s，server=%s）" % (c_nk, s_nk)
        elif not enc["valid_sm2"]:
            est, why = False, "enc(K) 不是合法 SM2 密文，服务端无法解出 K"
        elif not (c_nk and s_nk):
            est, why = False, "NEWKEYS 未由双方发送（client=%s，server=%s）" % (c_nk, s_nk)
        else:
            est, why = True, "签名有效、enc(K) 为合法 SM2 密文、双方均已发送 NEWKEYS"
        fd["协商成立"] = {True: "成立", False: "未成立", None: "无法判断"}.get(est)
        fd["协商成立说明"] = why
        fd["方向依据"] = basis

    msgs.sort(key=lambda m: m["no"] if m["no"] is not None else (1 << 30))
    for m in msgs:
        m.pop("offset", None)
    ver = {}
    for m in msgs:
        if m["type"] == "版本交换":
            ver[m["dir"]] = m["fields"].get("版本串", "")
    cver = ver.get("A->B" if cdir == "ab" else "B->A", "")
    sver = ver.get("B->A" if cdir == "ab" else "A->B", "")
    return msgs, cdir_txt, cver, sver


# ------------------------------------------------------------- GM/T 0129 简版合规检查

def compliance_check(msgs, client_dir):
    """按 GM/T 0129-2023 关键项给出简版合规结论（verdict/score/fails/warns/items）。

    仅覆盖与现场排障最相关的项：版本串、KEXINIT、KEX_REQUEST/REPLY、凭证、
    签名、enc(K)、NEWKEYS。返回 dict。"""
    cdir = client_dir
    c2s = [m for m in msgs if m.get("dir") == cdir]
    s2c = [m for m in msgs if m.get("dir") != cdir]
    cm = {m.get("mt"): m for m in c2s}
    sm = {m.get("mt"): m for m in s2c}
    items, fails, warns = [], [], []

    def add(cid, title, status, detail=""):
        items.append({"id": cid, "title": title, "status": status, "detail": detail})
        if status == "fail":
            fails.append(cid)
        elif status == "warn":
            warns.append(cid)

    banners = {m["dir"]: (m["fields"].get("版本串") or "") for m in msgs if m.get("mt") == 0}
    add("BAN-01", "双方均发送版本标识字符串", "pass" if len(banners) >= 2 else "fail",
        "client=%r server=%r" % (banners.get(cdir), banners.get("B->A" if cdir == "A->B" else "A->B")))
    cb = banners.get(cdir) or ""
    add("BAN-02/03", "版本串格式 CSSH-1.0-<software>", "pass" if cb.startswith("CSSH-1.0-") else "fail", cb)

    add("KEX-01", "双方发送 KEXINIT(20)", "pass" if (20 in cm and 20 in sm) else "fail")
    if 20 in cm and 20 in sm:
        algs = " ".join(str(v) for k, v in (cm[20]["fields"] or {}).items()
                        if "算法" in k).lower()
        gm_only = not any(x in algs for x in ("aes", "chacha20", "curve25519", "umac"))
        add("KEX-10", "算法列表仅含国密算法（无 AES/ChaCha20/curve25519/umac）",
            "pass" if gm_only else "warn")

    add("HS-01", "客户端发送 KEX_REQUEST(200)", "pass" if 200 in cm else "fail",
        "random-client=%s" % ((cm.get(200) or {}).get("fields", {}).get("random-client", "")[:16]))
    add("HS-02", "服务端发送 KEX_REPLY(201)", "pass" if 201 in sm else "fail")
    rfd = (sm.get(201) or {}).get("fields") or {}
    if rfd:
        ncred = rfd.get("凭证数量") or 0
        add("HS-03", "服务端身份凭证结构有效（DER 证书 / 裸 SM2 公钥）",
            "pass" if ncred and all("无法识别" not in str(rfd.get("cred%d_类型" % i, ""))
                                    for i in range(1, ncred + 1)) else "fail",
            "模式=%s" % rfd.get("凭证模式", "?"))
        modes = str(rfd.get("凭证模式", ""))
        if "混合" in modes:
            add("HS-03M", "凭证模式统一（不应证书/公钥混用）", "warn", modes)
        add("HS-04", "签名凭证 + 加密凭证两个（签名在前）",
            "pass" if ncred == 2 else "warn", "凭证数=%d" % ncred)
        add("HS-05", "random-server = 8 字节", "pass" if len(rfd.get("random-server", "")) == 16 else "fail")
        add("HS-06", "sign 为 DER 编码的 (r,s)",
            "pass" if (rfd.get("签名值 (DER)") or "")[:2].lower() == "30" else "fail")
        add("HS-06V", "sign 可被签名公钥验证（random-client‖random-server）",
            "pass" if rfd.get("验签结果") == "通过" else
            ("fail" if rfd.get("验签结果") == "失败" else "warn"),
            str(rfd.get("验签详情", ""))[:60])
    add("HS-07", "客户端发送 KEX(202) 携带 enc(K)", "pass" if 202 in cm else "fail")
    kfd = (cm.get(202) or {}).get("fields") or {}
    if kfd:
        layout = kfd.get("enc(K) 布局")
        ok_c1 = "✓" in str(kfd.get("enc(K) C1 曲线校验", ""))
        if layout == "sm4-32":
            add("HS-07B", "enc(K) 为 SM2 密文（C1 在曲线上）", "warn",
                "SM4 包裹会话密钥（legacy 模式，非 SM2 密文）")
        else:
            add("HS-07B", "enc(K) 为 SM2 密文（C1 在曲线上）", "pass" if ok_c1 else "fail",
                "布局=%s" % layout)
        add("HS-07C", "enc(K) 采用 DER 编码（GM/T 35276）",
            "pass" if layout == "der" else "warn", "实际布局=%s" % layout)
    c_nk = 21 in cm
    s_nk = 21 in sm
    add("HS-08", "双方发送 NEWKEYS(21)", "pass" if (c_nk and s_nk) else "fail",
        "client=%s server=%s" % (c_nk, s_nk))
    add("HS-09", "未使用标准 SSH KEX 消息（30-49）",
        "pass" if not any(30 <= (m.get("mt") or 0) <= 49 for m in msgs) else "fail")

    total = len(items) or 1
    crit_fail = any(it["status"] == "fail" for it in items)
    if crit_fail:
        verdict = "INCOMPLETE" if (201 not in sm or 202 not in cm or not (c_nk and s_nk)) else "NON-CONFORMANT"
    elif warns:
        verdict = "CONFORMANT-WITH-WARNINGS"
    else:
        verdict = "CONFORMANT"
    ok_n = sum(1 for it in items if it["status"] == "pass")
    score = int(round(100.0 * ok_n / total))
    return {"verdict": verdict, "score": score, "fails": fails, "warns": warns, "items": items}
