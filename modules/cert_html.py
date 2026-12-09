# -*- coding: utf-8 -*-
"""证书详情 HTML（无 GUI 依赖，供桌面弹窗与移动端复用）。"""
from html import escape

from . import handshake_view as hv

_CERT_LABELS = {
    "version": "证书版本",
    "serial": "序列号",
    "subject": "使用者",
    "issuer": "颁发者",
    "not_before": "有效期起",
    "not_after": "有效期止",
    "pubkey": "公钥算法",
    "pubkey_curve": "公钥曲线",
    "sig_algorithm": "签名算法",
    "basic_constraints": "CA 约束 (BasicConstraints)",
    "ext_key_usage": "证书用途 (EKU)",
    "key_usage": "密钥用途 (KeyUsage)",
    "sha256_thumb": "SHA256 指纹",
    "sig_sha256": "签名值 SHA256",
    "sig_value": "完整签名值 (HEX)",
    "error": "解析提示",
}


def parse_cert_time(s):
    """'YYYY/M/D H:M:S'（无前导零）→ datetime；失败返回 None。"""
    from datetime import datetime
    try:
        d, t = str(s).strip().split(" ")
        y, mo, dd = d.split("/")
        hh, mi, ss = t.split(":")
        return datetime(int(y), int(mo), int(dd), int(hh), int(mi), int(ss))
    except Exception:
        return None


def validity_badge(fields):
    """有效期与当前系统时间比对：有效（绿）/ 已过期（红）/ 未生效（红）。"""
    nb = parse_cert_time(fields.get("not_before"))
    na = parse_cert_time(fields.get("not_after"))
    if not nb or not na:
        return "", None
    from datetime import datetime
    now = datetime.now()
    if nb <= now <= na:
        return hv._badge("有效 ✓", "#DCFCE7", "#15803D", "#BBF7D0"), "ok"
    if now > na:
        return hv._badge("已过期 ✗", "#FEE2E2", "#B91C1C", "#FECACA"), "expired"
    return hv._badge("未生效 ✗", "#FEE2E2", "#B91C1C", "#FECACA"), "notyet"


def cert_detail_html(fields, cert_index):
    """单张证书的块状 HTML（高亮签名算法/有效期/密钥用途 + 有效/过期徽标）。"""
    out = []
    subj = fields.get("subject") or "(未知)"
    out.append(hv._card("<b style='font-size:13px;color:#1F2937'>%s</b>"
                        "<span style='color:%s;font-size:11px'>　第 %d 张证书</span>"
                        % (escape(str(subj)), hv.LABEL_COLOR, cert_index),
                        accent=hv.ACCENT_BLUE))
    if fields.get("issuer"):
        out.append(hv._kv_block("颁发者", "<span style='%s'>%s</span>"
                                % (hv.VAL_CSS, escape(str(fields["issuer"])))))
    nb, na = fields.get("not_before"), fields.get("not_after")
    if nb or na:
        badge, state = validity_badge(fields)
        val = ("%s<br><span style='%s'>%s</span>　→　<span style='%s'>%s</span>"
               % (badge, hv.VAL_CSS, escape(str(nb or "?")),
                  hv.VAL_CSS, escape(str(na or "?"))))
        out.append(hv._kv_block("有效期", val, color="#B45309",
                                accent=("#22C55E" if state == "ok" else "#EF4444")))
    if fields.get("sig_algorithm"):
        chip = hv._badge(escape(str(fields["sig_algorithm"])), "#EFF6FF", "#1D4ED8", "#BFDBFE")
        out.append(hv._kv_block("签名算法", chip, color="#1D4ED8", accent=hv.ACCENT_BLUE))
    if fields.get("key_usage"):
        chip = hv._badge(escape(str(fields["key_usage"])), "#FEF3C7", "#92400E", "#FDE68A")
        out.append(hv._kv_block("密钥用途 (KeyUsage)", chip, color="#B45309",
                                accent=hv.ACCENT_AMBER))
    if fields.get("ext_key_usage"):
        chip = hv._badge(escape(str(fields["ext_key_usage"])), "#FEF3C7", "#92400E", "#FDE68A")
        out.append(hv._kv_block("证书用途 (EKU)", chip, color="#B45309",
                                accent=hv.ACCENT_AMBER))
    for key in ("version", "serial", "pubkey", "pubkey_curve", "basic_constraints",
                "sha256_thumb", "sig_sha256", "error"):
        if fields.get(key) not in (None, ""):
            out.append(hv._kv_block(_CERT_LABELS.get(key, key),
                                    "<span style='%s'>%s</span>"
                                    % (hv.VAL_CSS, escape(str(fields[key])))))
    sv = str(fields.get("sig_value") or "")
    if sv:
        out.append(hv._code_block("完整签名值（%d 字节，HEX）" % (len(sv) // 2), sv))
    der = str(fields.get("der_hex") or "")
    if der:
        out.append(hv._code_block("完整证书 DER（%d 字节，HEX）" % (len(der) // 2), der,
                                  accent=hv.ACCENT_AMBER))
    known = {"version", "serial", "subject", "issuer", "not_before", "not_after",
             "sig_algorithm", "pubkey", "pubkey_curve", "key_usage", "ext_key_usage",
             "basic_constraints", "sha256_thumb", "sig_sha256", "sig_value", "der_hex",
             "error"}
    for k, v in fields.items():
        if k in known:
            continue
        out.append(hv._kv_block(_CERT_LABELS.get(k, k),
                                "<span style='%s'>%s</span>" % (hv.VAL_CSS, escape(str(v)))))
    return ("<div style='font-family:\"Microsoft YaHei UI\",\"Microsoft YaHei\";"
            "font-size:12px;color:#374151'>%s</div>" % "".join(out))
