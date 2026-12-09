# -*- coding: utf-8 -*-
"""握手时序图数据提取（纯逻辑，无 GUI 依赖）

从 pcap 流中提取"客户端 ⇄ 服务端"密钥协商过程中的关键数据包：
  - TLS / TLCP / SSH 应用层握手消息（ClientHello / ServerHello / Certificate …
    / ChangeCipherSpec / Finished 等），仅保留 ClientHello 起到服务端 Finished 止
  - TCP 三次握手（SYN / SYN-ACK / ACK）与空消息（如 HelloRequest）不进入展示

供主界面「协议分析」的时序图模式渲染：客户端在左、服务端在右，
箭头按时间顺序（seq = ①②③…）从发送方指向接收方。
"""

# 事件结构：
#   {"seq": int,        # 1 起序号，时序图左侧圆圈编号
#    "dir": "c->s"|"s->c",
#    "kind": "SYN"|"SYN-ACK"|"ACK"|"TLS"|"TLCP"|"SSH"|"…",
#    "title": str,      # 消息名（如 ClientHello）
#    "detail": str,     # 概要（如 TLS 1.3, SNI=…, 17 套件）
#    "no": int|None,    # 原始包号（若有）
#    "ts": float|None}

from scapy.layers.inet import IP, TCP
from scapy.layers.inet6 import IPv6

import re as _re


# ------------------------------------------------------------ 展示样式（块状卡片 / 代码块）
# Qt 富文本（QTextBrowser/QLabel）只支持 HTML 子集：不支持 border-radius / box-shadow /
# 渐变，padding 仅对表格单元格生效 —— 因此「卡片」统一用 table + bgcolor + cellpadding 实现，
# 长数据（HEX 等）再嵌一层浅灰底表格作为「代码块」，视觉效果稳定。
# 参考：https://doc.qt.io/qt-6/richtext-html-subset.html

CARD_BORDER = "#E2E8F0"
CARD_BG = "#FFFFFF"
CODE_BG = "#F1F5F9"
LABEL_COLOR = "#64748B"
ACCENT_BLUE = "#3B82F6"
ACCENT_GREEN = "#22C55E"
ACCENT_AMBER = "#F59E0B"
ACCENT_RED = "#EF4444"

# 兼容旧引用（证书详情等）：
BLK_CSS = "border:1px solid %s;margin-top:4px;margin-bottom:4px" % CARD_BORDER
LBL_CSS = "color:%s;font-size:11px" % LABEL_COLOR
CODE_CSS = ("font-family:Consolas,'Courier New',monospace;font-size:11px;"
            "color:#0F172A;word-break:break-all;white-space:pre-wrap")
VAL_CSS = "color:#0F172A;font-size:12px"


def _wrap_hex(hex_str, width: int = 64, sep: str = "<br>") -> str:
    """长 HEX 折行（协商总结不截断数据，统一按固定字符数换行展示）。"""
    s = str(hex_str or "")
    if not s:
        return ""
    return sep.join(s[i:i + width] for i in range(0, len(s), width))


def _card(inner_html: str, accent: str = None, bg: str = CARD_BG) -> str:
    """块状卡片：1px 边框 + 左侧色条 accent——用表格实现以保证 Qt 富文本渲染。"""
    accent_td = ("<td width='4' bgcolor='%s'></td>" % accent) if accent else ""
    return ("<table width='100%' cellspacing='0' cellpadding='0' "
            "style='border:1px solid {b};margin-top:4px;margin-bottom:4px'>"
            "<tr>{a}<td bgcolor='{g}' style='padding:6px 9px'>{i}</td></tr></table>"
            .format(b=CARD_BORDER, a=accent_td, g=bg, i=inner_html))


def _code_block(label, text, note: str = "", color: str = LABEL_COLOR,
                accent: str = ACCENT_BLUE) -> str:
    """代码块卡片：标签 + 浅灰底等宽数据块（长 HEX 自动折行、完整不省略）。"""
    from html import escape
    note_html = ("<span style='color:#94A3B8;font-size:11px'>　%s</span>" % escape(note)) if note else ""
    code = ("<table width='100%' cellspacing='0' cellpadding='0' bgcolor='{g}'>"
            "<tr><td style='padding:6px 8px'><span style='{c}'>{t}</span></td></tr></table>"
            .format(g=CODE_BG, c=CODE_CSS, t=_wrap_hex(text)))
    return _card("<span style='color:%s;font-size:11px'>%s</span>%s%s"
                 % (color, escape(label), note_html, code), accent=accent)


def _kv_block(label, value_html, color: str = LABEL_COLOR, accent: str = None) -> str:
    """普通参数卡片：标签 + 值（值可含 HTML）。"""
    from html import escape
    return _card("<span style='color:%s;font-size:11px'>%s</span><br>"
                 "<span style='%s'>%s</span>"
                 % (color, escape(label), VAL_CSS, value_html), accent=accent)


def _plain_block(value_html, color: str = LABEL_COLOR) -> str:
    """无标签卡片（说明性文字）。"""
    return _card("<span style='color:%s'>%s</span>" % (color, value_html))


def _badge(text_html, bg: str, fg: str, border: str = None) -> str:
    """行内徽标（方形，Qt 富文本不支持圆角）。"""
    b = ("border:1px solid %s;" % border) if border else ""
    return ("<span style='background-color:%s;color:%s;%spadding:1px 6px;"
            "font-weight:bold'>%s</span>" % (bg, fg, b, text_html))


def _is_hex_text(s: str) -> bool:
    return bool(s) and len(s) >= 32 and _re.fullmatch(r"[0-9A-Fa-f]+", s) is not None




def _norm_key(p):
    """把数据包归一到流 key（与 tls_parser._flow_key 一致）。"""
    if p is None:
        return None
    if IP in p and p.haslayer(TCP):
        a, b = p[IP].src, p[IP].dst
        sp, dp = p[TCP].sport, p[TCP].dport
    elif IPv6 in p and p.haslayer(TCP):
        a, b = p[IPv6].src, p[IPv6].dst
        sp, dp = p[TCP].sport, p[TCP].dport
    else:
        return None
    if (a, sp) <= (b, dp):
        return (a, sp, b, dp)
    return (b, dp, a, sp)


def _src_endpoint(p) -> str:
    if IP in p:
        return "%s:%d" % (p[IP].src, p[TCP].sport)
    return "%s:%d" % (p[IPv6].src, p[TCP].sport)


def find_tcp_handshake(pkts, key, client_endpoint: str, max_events: int = 3):
    """在数据包列表中定位该 TCP 流的 SYN / SYN-ACK / ACK 三次握手。

    返回按时间顺序的事件列表（最多一条握手，若干缺失也可）。"""
    a, ap, b, bp = key
    syn = synack = ack = None
    for p in pkts:
        if _norm_key(p) != key:
            continue
        flags = int(p[TCP].flags)
        if not (flags & (0x02 | 0x10)):
            continue
        src_e = _src_endpoint(p)
        if IP in p:
            seq, ackn = p[TCP].seq, p[TCP].ack
        else:
            seq, ackn = p[TCP].seq, p[TCP].ack
        no = getattr(p, "number", None)
        ts = float(getattr(p, "time", 0.0))
        if flags & 0x02 and not (flags & 0x10):
            if syn is None and src_e == client_endpoint:
                syn = {"seq": 0, "dir": "c->s", "kind": "SYN", "title": "SYN",
                       "detail": "Seq=%d" % seq, "no": no, "ts": ts,
                       "fields": [("Seq", seq)]}
        elif flags & 0x02 and (flags & 0x10):
            if synack is None and syn is not None:
                synack = {"seq": 0, "dir": "s->c", "kind": "SYN-ACK", "title": "SYN+ACK",
                          "detail": "Seq=%d, Ack=%d" % (seq, ackn), "no": no, "ts": ts,
                          "fields": [("Seq", seq), ("Ack", ackn)]}
        elif (flags & 0x10) and not (flags & 0x02):
            if ack is None and syn is not None and synack is not None:
                ack = {"seq": 0, "dir": "c->s", "kind": "ACK", "title": "ACK",
                       "detail": "Seq=%d, Ack=%d" % (seq, ackn), "no": no, "ts": ts,
                       "fields": [("Seq", seq), ("Ack", ackn)]}
                break
    evs = [e for e in (syn, synack, ack) if e]
    for i, e in enumerate(evs, 1):
        e["seq"] = i
    return evs


def messages_to_events(messages, cdir=None):
    """把流解析出的应用层消息列表转成时序图事件。

    messages 条目形如 {"dir": "A->B"|"B->A", "proto": …, "type": …, "summary": …}，
    首个消息方向默认即 客户端→服务端 方向（SSH 流可显式传 cdir 修正）。
    事件附带完整 fields 供点击后展开关键参数；形如 `X_full`/`X_list` 的字段
    用于多行完整展示，展示时隐藏对应的截断版基字段。"""
    if not messages:
        return []
    if cdir is None:
        cdir = next((m["dir"] for m in messages if m.get("type") == "ClientHello"),
                    messages[0]["dir"])
    evs = []
    for m in messages:
        d = "c->s" if m["dir"] == cdir else "s->c"
        fields = list((m.get("fields") or {}).items())
        keys = [k for k, _ in fields]
        drop = {k[:-5] for k in keys if k.endswith("_full")} | {k[:-5] for k in keys if k.endswith("_list")}
        if drop:
            fields = [(k, v) for k, v in fields if k not in drop]
        evs.append({
            "seq": 0,
            "dir": d,
            "kind": m.get("proto", "TLS"),
            "title": m.get("type", "消息"),
            "detail": (m.get("summary") or "").strip(),
            "no": m.get("no"),
            "ts": m.get("ts"),
            "fields": fields,
        })
    return evs


def _verify_badge(ok):
    """验签结论徽标（通过 ✓ / 失败 ✗ / 未能验签 ⚠）。"""
    if ok == "通过":
        return _badge("验签通过 ✓", "#DCFCE7", "#15803D", "#BBF7D0")
    if ok == "失败":
        return _badge("验签失败 ✗", "#FEE2E2", "#B91C1C", "#FECACA")
    return _badge("未能验签 ⚠", "#FEF3C7", "#92400E", "#FDE68A")


def _verify_html(fd, title):
    """服务端/客户端身份鉴别块（与 CSSH 的 SM2 验签版式一致，参数块状展示）。"""
    from html import escape
    ok = fd.get("验签结果")
    if not ok:
        return ""
    head = _card("<b style='color:#1F2937'>%s</b>　%s"
                 % (escape(title), _verify_badge(ok)), accent=ACCENT_GREEN if ok == "通过" else
                 (ACCENT_RED if ok == "失败" else ACCENT_AMBER))
    blocks = []
    for label, key in (("签名算法", "签名算法"), ("签名证书", "签名证书"),
                       ("被签入证书（加密证书）", "被签名证书")):
        if fd.get(key):
            blocks.append(_kv_block(label, escape(str(fd[key]))))
    if fd.get("待签名数据"):
        blocks.append(_kv_block("待签名数据组成", escape(str(fd["待签名数据"]))))
    if fd.get("待签名数据HEX"):
        hx = str(fd["待签名数据HEX"])
        blocks.append(_code_block("待签名数据（%d 字节，完整 HEX）" % (len(hx) // 2), hx))
    if fd.get("签名值"):
        sv = str(fd["签名值"])
        blocks.append(_code_block("签名值（%d 字节，完整 HEX）" % (len(sv) // 2), sv))
    if fd.get("签名公钥"):
        blocks.append(_kv_block("签名公钥", escape(str(fd["签名公钥"]))))
    if fd.get("验签详情"):
        blocks.append(_kv_block("验签结果", escape(str(fd["验签详情"]))))
    return head + "".join(blocks)


def _ssh_summary_html(fd):
    """把“SSH 协商算法”汇总字段渲染为参考工具风格的报告块。

    fd 形如 {SSH 版本/会话状态/密钥交换方法 (kex)/…/客户端交换值/…/会话过滤器/精确帧过滤器/帧数量}。"""
    from html import escape

    def esc(v):
        return escape(str(v))

    def show(v):
        return v if v not in (None, "", "-") else "-"

    head = "<span style='color:#2563EB'><b>%s</b></span>" % esc(fd.get("SSH 版本") or "SSH")
    st = fd.get("会话状态") or ""
    if st:
        color = {"完整": "#16a34a", "不完整": "#d97706"}.get(st, "#6b7280")
        head += "　<span style='color:%s;font-weight:bold'>%s</span>" % (color, esc(st))

    def kv(name, key):
        return "%s：<span style='color:#2563EB'><b>%s</b></span>" % (name, esc(show(fd.get(key))))

    rows = ["　".join([
        kv("密钥交换", "密钥交换方法 (kex)"),
        kv("加密算法", "加密算法 c→s"),
        kv("完整性算法", "MAC 算法 c→s"),
        kv("服务端签名", "主机密钥算法 (host key)"),
    ])]

    sup = []
    for name, key in (("密钥协商算法", "服务端支持·密钥交换算法"),
                      ("加密算法", "服务端支持·加密算法"),
                      ("完整性算法", "服务端支持·完整性算法")):
        v = fd.get(key)
        if not v or v == "-":
            sup.append("%s：-" % name)
        else:
            items = [x for x in str(v).split(" | ") if x.strip()]
            sup.append("%s：%d 项（%s）" % (name, len(items), esc("、".join(items))))
    rows.append("<span style='color:#4b5563'>服务端支持：</span>" + "　".join(sup))

    params = []
    sa = fd.get("服务端签名算法")
    if sa not in (None, "", "-"):
        params.append("服务端签名算法 %s" % esc(str(sa)))
    fp = fd.get("主机密钥指纹 (SHA256)")
    bits = fd.get("主机密钥位数")
    if fp not in (None, "", "-"):
        params.append("主机密钥指纹（SHA256）<span style='font-family:Consolas'>%s</span>%s"
                      % (esc(str(fp)), ("（%s）" % esc(str(bits))) if bits not in (None, "", "-") else ""))
    rows.append("<span style='color:#4b5563'>密钥协商参数：</span>" +
                ("　".join(params) if params else "（未捕获到 KEXDH 消息）"))

    # 长数据统一块状展示（完整、不省略）
    for name, key in (("客户端交换值", "客户端交换值"), ("服务端交换值", "服务端交换值")):
        v = fd.get(key)
        if v not in (None, "", "-"):
            rows.append(_code_block("%s（%d 字节，完整 HEX）" % (name, len(str(v)) // 2), str(v)))
    hk = fd.get("服务端主机密钥格式")
    hkv = fd.get("服务端主机密钥")
    if hkv not in (None, "", "-"):
        label = "服务端主机密钥%s（完整 HEX）" % (("（%s）" % str(hk)) if hk not in (None, "", "-") else "")
        rows.append(_code_block(label, str(hkv)))

    # 服务端身份鉴别（SSH 主机密钥签名）：被动抓包无法重算交换哈希 H，如实给出结论与原因
    if fd.get("验签结果"):
        rows.append(_verify_html(fd, "服务端身份鉴别（SSH 主机密钥签名）"))

    loc = fd.get("会话过滤器")
    fr = fd.get("精确帧过滤器")
    fc = fd.get("帧数量")
    if loc or fr:
        s = ""
        if loc:
            s += esc(str(loc))
        if fr:
            s += " · %s" % esc(str(fr))
        if fc:
            s += "（%s 帧）" % esc(str(fc))
        rows.append("<span style='color:#78909C'>Wireshark 定位：%s</span>" % s)
    return head + "<br>" + "<br>".join(rows)


def _cssh_summary_inner(client, server, events):
    """CSSH 抓包鉴定总结（对齐 skill 六项）：客户端/服务端/协议/算法/验签/凭证，
    并单列「协商成立」、enc(K) 布局、凭证明细与 GM/T 0129 简版合规。"""
    from html import escape as esc
    try:
        from . import cssh_parser as _cssh
    except Exception:
        return "<span style='color:#9ca3af'>CSSH 解析模块不可用</span>"

    def as_dict(e):
        return dict(e.get("fields") or [])

    by_title = {}
    for e in events or []:
        t = e.get("title") or ""
        if t:
            by_title.setdefault(t, []).append(e)

    def first(title):
        lst = by_title.get(title) or []
        return as_dict(lst[0]) if lst else {}

    kx = [as_dict(e) for e in (by_title.get("KEXINIT") or [])]
    rep = first("KEX_REPLY")
    kex = first("KEX")

    cver = sver = ""
    for e in by_title.get("版本交换", []):
        v = as_dict(e).get("版本串") or ""
        if e.get("dir") == "c->s":
            cver = v
        else:
            sver = v

    rows = []
    rows.append(_kv_block("客户端 / 服务端", "%s ⇄ %s" % (esc(client or "?"), esc(server or "?"))))
    rows.append(_kv_block("协议", "CSSH（国密 SSH，GM/T 0129-2023）<br>"
                                   "客户端版本串 %s；服务端版本串 %s"
                        % (esc(cver or "?"), esc(sver or "?"))))
    algs = []
    if kx:
        for key, lab in (("密钥交换算法", "KEX"), ("服务端主机密钥算法", "hostkey"),
                         ("加密算法(客户端→服务端)", "加密"), ("MAC 算法(客户端→服务端)", "MAC")):
            d = next((x for x in kx if x.get(key)), None)
            if d and d.get(key):
                algs.append("%s：%s" % (lab, _cssh.highlight_algs(d[key])))
    rows.append(_kv_block("算法", "<br>".join(algs) or "（未捕获 KEXINIT）"))

    if rep:
        ok = rep.get("验签结果")
        badge = _verify_badge(ok if ok in ("通过", "失败") else "不可用")
        rows.append(_kv_block("验签", "%s　SM2 over random-client‖random-server<br>%s"
                              % (badge, esc(str(rep.get("验签详情") or "")))))

        ncred = rep.get("凭证数量") or 0
        mode = rep.get("凭证模式") or "—"
        cred_rows = []
        for i in range(1, ncred + 1):
            kind = rep.get("cred%d_类型" % i, "?")
            ln = rep.get("cred%d_长度" % i, "")
            cv = rep.get("cred%d_曲线校验" % i, "")
            extra = []
            cno = rep.get("cred%d_证书编号" % i)
            if cno:
                for lab, key in (("主体", "subject"), ("签发者", "issuer"),
                                 ("签名算法", "sig_algorithm"), ("密钥用途", "key_usage")):
                    v = rep.get("cert%d_%s" % (cno, key))
                    if v:
                        extra.append("%s %s" % (lab, esc(str(v))))
                nb = rep.get("cert%d_not_before" % cno)
                na = rep.get("cert%d_not_after" % cno)
                if nb or na:
                    extra.append("有效期 %s ~ %s" % (esc(str(nb or "")), esc(str(na or ""))))
            cred_rows.append("凭证 %d：%s（%s%s）%s" % (
                i, esc(str(kind)), esc(str(ln)), ("，" + esc(str(cv))) if cv else "",
                ("<br>" + "<br>".join("　· " + x for x in extra)) if extra else ""))
        abnormal = any("无法识别" in str(rep.get("cred%d_类型" % i)) or
                       "✗" in str(rep.get("cred%d_曲线校验" % i, ""))
                       for i in range(1, ncred + 1))
        verdict = ("⚠ 存在解析/校验异常" if abnormal or not ncred else "✅ 正常且可解析")
        rows.append(_kv_block("凭证（双证书 / 裸公钥）", "%s：%s<br>%s"
                              % (verdict, esc(str(mode)), "<br>".join(cred_rows))))

        est = rep.get("协商成立") or "无法判断"
        est_badge = {"成立": _badge("协商成立 ✓", "#DCFCE7", "#15803D", "#BBF7D0"),
                     "未成立": _badge("协商未成立 ✗", "#FEE2E2", "#B91C1C", "#FECACA")
                     }.get(est, _badge("无法判断 ⚠", "#FEF3C7", "#92400E", "#FDE68A"))
        rows.append(_kv_block("协商成立（验签通过 ≠ 协商成立）",
                              "%s　%s" % (est_badge, esc(str(rep.get("协商成立说明") or "")))))

        if rep.get("签名值 (DER)"):
            rows.append(_code_block("签名值（完整 HEX）", rep["签名值 (DER)"]))
        if rep.get("待签名数据"):
            rows.append(_code_block("待签名数据（完整 HEX）", rep["待签名数据"]))

    if kex:
        ek_len = len(kex.get("enc(K)（SM2 加密主密钥）") or "") // 2
        rows.append(_kv_block("enc(K)", "%d 字节，布局 %s；C1 %s<br>%s" % (
            ek_len, esc(str(kex.get("enc(K) 布局") or "?")),
            esc(str(kex.get("enc(K) C1 曲线校验") or "?")),
            esc(str(kex.get("enc(K) 说明") or "")))))

    # GM/T 0129 简版合规
    title_mt = {"版本交换": 0, "KEXINIT": 20, "KEX_REQUEST": 200, "KEX_REPLY": 201,
                "KEX": 202, "NEWKEYS": 21}
    pmsgs = [{"dir": "A->B" if e.get("dir") == "c->s" else "B->A",
              "mt": title_mt.get(e.get("title")), "fields": as_dict(e)} for e in events or []]
    try:
        comp = _cssh.compliance_check(pmsgs, "A->B")
        vmap = {"CONFORMANT": ("符合", "#15803D"),
                "CONFORMANT-WITH-WARNINGS": ("符合（有告警）", "#B45309"),
                "NON-CONFORMANT": ("不符合", "#B91C1C"),
                "INCOMPLETE": ("不完整", "#B91C1C")}
        vt, vc = vmap.get(comp["verdict"], (comp["verdict"], "#374151"))
        extra = []
        if comp["fails"]:
            extra.append("不通过项 %s" % "、".join(comp["fails"]))
        if comp["warns"]:
            extra.append("告警项 %s" % "、".join(comp["warns"]))
        rows.append(_kv_block("GM/T 0129 合规（简版）",
                              "<b style='color:%s'>%s</b>（%d 分）%s" % (
                                  vc, esc(vt), comp["score"],
                                  ("<br>" + "<br>".join(extra)) if extra else "")))
    except Exception:
        pass
    return "".join(rows)


def _mismatch_summary_inner(client, server, events):
    """标准 SSH ↔ 国密 CSSH 版本串不兼容：给出两侧版本串与结论。"""
    from html import escape as esc
    cli = srv = ""
    for e in events or []:
        if e.get("title") != "版本交换":
            continue
        v = dict(e.get("fields") or []).get("版本串") or e.get("summary") or ""
        if e.get("dir") == "c->s":
            cli = v
        else:
            srv = v
    rows = [
        _kv_block("客户端版本串", esc(cli or "?")),
        _kv_block("服务端版本串", esc(srv or "?")),
        _kv_block("结论", "<b style='color:#B91C1C'>协议不匹配</b>：两侧版本串前缀不同"
                          "（标准 SSH ↔ 国密 CSSH），握手在版本交换后终止，不会出现 KEXINIT，"
                          "无法进行验签。"),
    ]
    return "".join(rows)


def _summary_inner(client, server, events, proto=""):
    """生成单段协商总结的正文（协商版本/套件/服务端证书），不含外层容器与标题行。"""
    from html import escape
    if proto == "MISMATCH":
        return _mismatch_summary_inner(client, server, events)
    f_client = None   # ClientHello fields
    f_server = None   # ServerHello fields
    f_cert = None   # Certificate fields（取第一张）
    chain_n = 0
    for e in events or []:
        d = {k: v for k, v in (e.get("fields") or [])}
        t = e.get("title") or ""
        if not t:
            continue
        if t == "ClientHello" and f_client is None:
            f_client = d
        elif t == "ServerHello" and f_server is None:
            f_server = d
        elif t == "Certificate" and f_cert is None:
            f_cert = d
            chain_n = d.get("cert_chain_count") or 0

    def esc(v):
        return escape(str(v))

    ver = (f_client or {}).get("legacy_version") or (f_server or {}).get("legacy_version") or ""
    suite = (f_server or {}).get("selected_cipher_suite") or ""
    version_html = "<span style='color:#2563EB'><b>%s</b></span>" % esc(ver or "—")
    suite_html = "<span style='color:#2563EB'><b>%s</b></span>" % esc(suite or "—")
    ps = ("协商版本：%s　·　<b>最终选定密码套件：%s</b>" % (version_html, suite_html))
    # CSSH：国密 SSH 专属总结（算法高亮 + 双证书 + SM2 验签含签名值）
    if proto == "CSSH":
        return _cssh_summary_inner(client, server, events)
    # SSH：无 TLS 风格的 ClientHello/ServerHello，改展示参考工具风格的 SSH 协商报告
    if not f_client and not f_server:
        for e in events or []:
            if e.get("title") == "SSH 协商算法":
                fd = {k: v for k, v in (e.get("fields") or [])}
                ps = _ssh_summary_html(fd)
                break
        else:
            ps = ("<span style='color:#9ca3af'>SSH 握手解析：详见下方时序卡片"
                  "（版本交换 / KEXINIT / KEXDH_INIT / KEXDH_REPLY / NEWKEYS）</span>")
        return ps
    # 服务端密钥交换（ECC-SM2-EXPORT / ECDHE 参数与签名）并入协商参数
    ske = None
    cv_verify = None
    for e in events or []:
        d = {k: v for k, v in (e.get("fields") or [])}
        t = e.get("title") or ""
        if not t:
            continue
        if t == "ServerKeyExchange" and e.get("dir") == "s->c" and ske is None:
            ske = d
        elif t == "CertificateVerify" and e.get("dir") == "c->s" and cv_verify is None:
            cv_verify = d

    if f_cert:
        rows = []
        rows.append(("<b>服务端证书</b>·共 %d 张（全部展示）" % chain_n) if chain_n
                    else "<b>服务端证书</b>")
        total = chain_n or 1
        for i in range(1, total + 1):
            add = []
            if f_cert.get("cert%d_subject" % i):
                add.append("主体 %s" % esc(f_cert["cert%d_subject" % i]))
            if f_cert.get("cert%d_issuer" % i):
                add.append("签发者 %s" % esc(f_cert["cert%d_issuer" % i]))
            if f_cert.get("cert%d_pubkey" % i):
                add.append("公钥算法 %s" % esc(f_cert["cert%d_pubkey" % i]))
            if f_cert.get("cert%d_pubkey_curve" % i):
                add.append("公钥曲线 %s" % esc(f_cert["cert%d_pubkey_curve" % i]))
            if f_cert.get("cert%d_sig_algorithm" % i):
                add.append("签名算法 %s" % esc(f_cert["cert%d_sig_algorithm" % i]))
            if f_cert.get("cert%d_key_usage" % i):
                add.append("密钥用途 %s" % esc(f_cert["cert%d_key_usage" % i]))
            if f_cert.get("cert%d_serial" % i):
                add.append("序列号 %s" % esc(f_cert["cert%d_serial" % i]))
            if f_cert.get("cert%d_not_before" % i) or f_cert.get("cert%d_not_after" % i):
                add.append("有效期 %s ~ %s" % (esc(f_cert.get("cert%d_not_before" % i) or ""),
                                             esc(f_cert.get("cert%d_not_after" % i) or "")))
            sig = str(f_cert.get("cert%d_sig_value" % i) or "")
            if sig:
                add.append(_code_block("证书签名值（%d 字节，完整 HEX）" % (len(sig) // 2), sig))
            thumb = esc(f_cert.get("cert%d_sha256_thumb" % i) or "")
            if thumb:
                add.append("指纹(SHA256) %s" % thumb)
            if total > 1:
                rows.append("<b>第 %d 张</b><br>" % i + "<br>".join("· " + a for a in add))
            else:
                rows.append("<br>".join("· " + a for a in add))
        ps += "<br>" + "<br>".join(rows)
    else:
        ps += "<br><span style='color:#9ca3af'>未捕获到服务端证书（TLS 1.3 加密握手或缺失流量）</span>"

    if ske:
        parts = []
        if ske.get("curve_type"):
            parts.append("曲线 %s" % esc(ske["curve_type"]))
        if ske.get("named_group"):
            parts.append("组 %s" % esc(ske["named_group"]))
        if ske.get("signature_algorithm"):
            parts.append("算法 %s" % esc(ske["signature_algorithm"]))
        if ske.get("signature_scheme"):
            parts.append("签名方案 %s" % esc(ske["signature_scheme"]))
        sksig = esc(ske.get("signature") or "")
        if sksig:
            parts.append("签名值 <span style='font-family:Consolas'>%s</span>" % sksig)
        ps += "<br><span style='color:#4b5563'>服务端密钥交换（ServerKeyExchange）：</span>" + \
              ("　".join("· " + p for p in parts) if parts else "（未能解析）")
        # 服务端身份鉴别：ServerKeyExchange 数字签名验签结论
        if ske.get("验签结果"):
            ps += "<br>" + _verify_html(ske, "服务端身份鉴别（ServerKeyExchange 签名验证）")

    # 无 ServerKeyExchange（TLS 1.3 / RSA 密钥交换等）：展示可验证性结论与原因
    if not ske and (f_server or {}).get("验签结果"):
        ps += "<br>" + _verify_html(f_server, "服务端身份鉴别（签名验证）")

    if cv_verify:
        cvp = []
        sch = esc(cv_verify.get("signature_scheme") or "")
        if sch:
            cvp.append("签名方案 %s" % sch)
        cvs = esc(cv_verify.get("signature") or "")
        if cvs:
            cvp.append("签名值 <span style='font-family:Consolas'>%s</span>" % cvs)
        if cvp:
            ps += "<br><span style='color:#B45309'>客户端 CertificateVerify（身份鉴别）：</span>" + \
                  ("　".join("· " + p for p in cvp))
        if cv_verify.get("验签结果"):
            ps += "<br>" + _verify_html(cv_verify, "客户端身份鉴别（CertificateVerify 签名）")
    return ps


def negotiation_summary_html(client, server, events, proto=""):
    """生成"本次密钥协商"总结的富文本 HTML（协商视图上方摘要横幅）。

    汇总：协商版本、最终选定的密码套件、服务端证书关键信息
    （主体 / 公钥算法 / 签名算法 / 签名值 / 指纹等）。返回 HTML 供 QLabel 显示。
    """
    from html import escape
    ps = ("<b>密钥协商总结</b>"
          "<span style='color:#78909C'>　%s ⇄ %s%s</span><br>"
          % (escape(client or "客户端"), escape(server or "服务端"),
             "（%s）" % escape(proto) if proto else ""))
    ps += _summary_inner(client, server, events, proto)
    return "<div style='background:#FFFFFF;border:1px solid #E5E7EB;border-radius:8px;" \
           "padding:8px 12px;font-size:12px;line-height:1.7;color:#374151'>%s</div>" % ps


def _client_auth_inner(events):
    """客户端（反向）身份鉴别总结：客户端出示的自身证书 + CertificateVerify。"""
    from html import escape
    certd = None
    verify = None
    for e in events or []:
        d = {k: v for k, v in (e.get("fields") or [])}
        t = e.get("title")
        dd = e.get("dir")
        if t == "Certificate" and dd == "c->s" and certd is None:
            certd = d
        elif t == "CertificateVerify" and dd == "c->s" and verify is None:
            verify = d

    def esc(v):
        return escape(str(v))

    ps = ""
    if certd:
        rows = []
        n = certd.get("cert_chain_count") or 1
        if n:
            rows.append("客户端证书链：%d 张（全部展示）" % n)
        for i in range(1, (n or 1) + 1):
            pre = "第 %d 张 · " % i if (n or 1) > 1 else ""
            add = []
            for label, key in (("主体", "cert%d_subject"), ("签发者", "cert%d_issuer"),
                               ("公钥算法", "cert%d_pubkey"), ("公钥曲线", "cert%d_pubkey_curve"),
                               ("签名算法", "cert%d_sig_algorithm"),
                               ("证书用途(EKU)", "cert%d_ext_key_usage"),
                               ("密钥用途", "cert%d_key_usage"),
                               ("CA约束", "cert%d_basic_constraints"),
                               ("序列号", "cert%d_serial")):
                v = certd.get(key % i)
                if v:
                    add.append("%s：%s" % (label, esc(v)))
            csig = str(certd.get("cert%d_sig_value" % i) or "")
            if csig:
                add.append(_code_block("证书签名值（%d 字节，完整 HEX）" % (len(csig) // 2), csig))
            th = esc(certd.get("cert%d_sha256_thumb" % i) or "")
            if th:
                add.append("指纹(SHA256)：%s" % th)
            if add:
                rows.append(pre + "；".join(add) if (n or 1) <= 1
                            else pre + "<br>" + "<br>".join("　· " + a for a in add))
        if rows:
            ps += ("<span style='color:#B45309'>客户端出示自身证书（本次双向鉴别的反向阶段）：</span><br>"
                   + "<br>".join("· " + r for r in rows))
    if verify:
        if ps:
            ps += "<br>"
        sch = verify.get("signature_scheme")
        sig = verify.get("signature")
        if sch:
            ps += "· CertificateVerify 签名方案：%s" % esc(sch)
        if sig:
            ps += "<br>· 客户端签名值：<span style='font-family:Consolas'>%s</span>" % esc(sig)
        if not sch and not sig:
            ps += "· CertificateVerify（签名值与方案见时序图卡片）"
        if verify.get("验签结果"):
            ps += "<br>" + _verify_html(verify, "客户端身份鉴别（CertificateVerify 签名）")
    if certd is None and verify is None:
        ps += "<span style='color:#9ca3af'>该阶段无客户端证书（非客户端鉴别）</span>"
    return ps


def _wrap_field(value) -> str:
    """字段值展示：以 ' | ' 分隔的列表（如密码套件）转成多行清单，其余保持原样。"""
    s = str(value)
    if " | " in s:
        parts = [p.strip() for p in s.split(" | ")]
        return "\n".join("    %d. %s" % (i, p) for i, p in enumerate(parts, 1))
    return s


def event_detail_text(ev) -> str:
    """点击时序图消息后，生成供下方面板展开的关键参数文本。"""
    dir_txt = "客户端 → 服务端" if ev.get("dir") == "c->s" else "服务端 → 客户端"
    lines = ["〔#%s〕 %s" % (ev.get("seq", ""), ev.get("title", "")),
             "方向：%s    协议：%s" % (dir_txt, ev.get("kind", ""))]
    if ev.get("no") is not None:
        lines.append("原始包号：%s" % ev["no"])
    if ev.get("ts") is not None:
        lines.append("时间(s)：%.4f" % ev["ts"])
    lines.append("")
    fields = ev.get("fields") or []
    if fields:
        lines.append("关键参数：")
        for k, v in fields:
            if k == "der_hex":
                continue
            s = str(v)
            if " | " in s:
                parts = [x for x in s.split(" | ") if x.strip()]
                k_disp = k[:-5] if k.endswith("_full") or k.endswith("_list") else k
                lines.append("  %s（%d 项）：" % (k_disp, len(parts)))
                lines.append(_wrap_field(s))
            else:
                lines.append("  %s：%s" % (k, s))
    else:
        lines.append("摘要：%s" % ev.get("detail", ""))
    return "\n".join(lines)


def event_detail_html(ev) -> str:
    """点击时序图消息后的「关键参数」块状 HTML（每部分参数一个卡片，长数据用代码块）。"""
    from html import escape
    dir_txt = "客户端 → 服务端" if ev.get("dir") == "c->s" else "服务端 → 客户端"
    meta = ["方向：%s" % escape(dir_txt), "协议：%s" % escape(str(ev.get("kind", "")))]
    if ev.get("ts") is not None:
        meta.append("时间(s)：%.4f" % ev["ts"])
    # 标题前显示**真实抓包包号**（与 Wireshark No. 一致）；无包号时退回序号
    no = ev.get("no")
    tag = ("#%s" % no) if no is not None else ("#%s" % ev.get("seq", ""))
    head = _card("<b style='font-size:13px;color:#1F2937'>〔%s〕%s</b><br>"
                 "<span style='color:%s;font-size:11px'>%s</span>"
                 % (escape(str(tag)), escape(str(ev.get("title", ""))),
                    LABEL_COLOR, "　".join(meta)), accent=ACCENT_BLUE)
    fields = ev.get("fields") or []
    blocks = []
    if not fields:
        blocks.append(_plain_block(escape(str(ev.get("detail", "")))))
    for k, v in fields:
        if k == "der_hex":
            continue
        disp = k[:-5] if k.endswith("_full") or k.endswith("_list") else k
        s = str(v)
        if " | " in s:
            parts = [x.strip() for x in s.split(" | ") if x.strip()]
            items = "".join(
                "<div style='%s'>%d. %s</div>" % (CODE_CSS, i, escape(p))
                for i, p in enumerate(parts, 1))
            blocks.append(_kv_block("%s（%d 项）" % (disp, len(parts)), items))
        elif _is_hex_text(s):
            blocks.append(_code_block(disp, s))
        else:
            blocks.append(_kv_block(disp, escape(s)))
    return ("<div style='font-family:\"Microsoft YaHei UI\",\"Microsoft YaHei\";"
            "font-size:12px;color:#374151'>%s%s</div>" % (head, "".join(blocks)))


def _negotiation_stage(title, side):
    """把消息映射到参考协商序列的阶段号，用于跨方向排序。

    阶段与参考序列一致，同阶段内保持各方向原有的流内顺序：
      0 ClientHello → 1 ServerHello/Certificate/ServerKeyExchange/CertificateRequest
      → 2 ServerHelloDone → 3 ClientCertificate/ClientKeyExchange/CertificateVerify
      → 4 ChangeCipherSpec(客户端) → 5 Finished(客户端)
      → 6 ChangeCipherSpec(服务端) → 7 Finished(服务端)
    """
    if title == "ClientHello":
        return 0
    if title in ("版本交换", "KEXINIT"):       # CSSH
        return 0
    if title in ("ServerHello", "EncryptedExtensions", "Certificate", "ServerKeyExchange",
                 "CertificateRequest", "NewSessionTicket"):
        if title == "Certificate" and side == "client":
            return 3
        return 1
    if title == "KEX_REQUEST":                 # CSSH
        return 1
    if title == "ServerHelloDone":
        return 2
    if title == "KEX_REPLY":                   # CSSH
        return 2
    if title in ("ClientCertificate", "ClientKeyExchange", "CertificateVerify"):
        return 3
    if title == "KEX":                         # CSSH（enc(K) 加密主密钥）
        return 3
    if title == "ChangeCipherSpec":
        return 4 if side == "client" else 6
    if title == "NEWKEYS":                     # CSSH
        return 4
    if title == "Finished":
        return 5 if side == "client" else 7
    return 9


def negotiation_events(app_events):
    """只保留密钥协商过程中存在信息的关键数据包。

    规则：
      - 无内容的消息一律不展示（fields 为空且 detail 为空，如空载荷的
        ServerHelloDone、HelloRequest 等），视图只显示有信息的包；
      - 按参考协商序列（ClientHello → … → Server Finished）跨方向排序；
      - 展示窗口：从 ClientHello 起到最后一个 Finished 截止。
    """
    evs = []
    for e in app_events:
        if not e.get("fields") and not (e.get("detail") or "").strip():
            continue
        evs.append(e)
    evs.sort(key=lambda e: _negotiation_stage(e.get("title") or "",
                                              "client" if e.get("dir") == "c->s" else "server"))
    end = len(evs)
    for i, e in enumerate(evs):
        if e.get("title") == "Finished":
            end = i + 1
    return evs[:end]


def build_sequence(app_events, max_events: int = 120):
    """把应用层协商消息过滤、定界并统一编号成最终时序图事件列表。

    不再并入 TCP 三次握手（SYN / SYN-ACK / ACK），仅展示 ClientHello 起、
    到服务端 Finished 止的关键协商数据包。"""
    evs = negotiation_events(list(app_events or []))
    if len(evs) > max_events:
        evs = evs[:max_events]
        evs.append({"seq": 0, "dir": "c->s", "kind": "…", "title": "…",
                    "detail": "其余 %d 条消息略去" % (len(evs) - max_events), "no": None, "ts": None})
    for i, e in enumerate(evs, 1):
        e["seq"] = i
    return evs


def _flow_completed(evs):
    """流是否完成密钥协商：出现 Finished，或客户端与服务端均已发出 ChangeCipherSpec。

    真实抓包中 Finished 常为加密载荷（TLS1.2/TLCP 在 CCS 之后才加密），
    因此以「双向 CCS 均已切换加密」作为完成判据；同时兼容能解出明文 Finished 的情况。
    """
    if any(e.get("title") == "Finished" for e in evs):
        return True
    # CSSH：双方均发送 NEWKEYS 视为完成密钥协商（NewKeys 后进入 SM4 会话加密）
    if any(e.get("kind") == "CSSH" for e in evs):
        has_c = any(e.get("dir") == "c->s" and e.get("title") == "NEWKEYS" for e in evs)
        has_s = any(e.get("dir") == "s->c" and e.get("title") == "NEWKEYS" for e in evs)
        return has_c and has_s
    has_c = any(e.get("dir") == "c->s" and e.get("title") == "ChangeCipherSpec" for e in evs)
    has_s = any(e.get("dir") == "s->c" and e.get("title") == "ChangeCipherSpec" for e in evs)
    return has_c and has_s


def first_completed_key(flows):
    """按抓包顺序选出「第一个完成密钥协商」的流（完成点 = 协商相关消息的最大包号最小者）。

    抓包通常在首次协商结束后即停止，因此第一个完成协商的流就是本次抓包想展示的内容。
    返回该流 key；若没有任何流完成协商，返回 None（调用方应回退到全部会话）。
    """
    best = None
    for key, fl in (flows or {}).items():
        evs = negotiation_events(messages_to_events(fl.get("messages") or [], fl.get("cdir")))
        if not _flow_completed(evs):
            continue
        fin = max((e.get("no") for e in evs if e.get("no") is not None), default=None)
        if fin is None:
            continue
        if best is None or fin < best[1]:
            best = (key, fin)
    return best[0] if best else None


def flow_combo_items(flows, only_first: bool = False):
    """把 {flow_key: fl} 转成 (显示文本, key) 列表，按握手消息数降序。

    only_first=True 时只保留按包序第一个完成密钥协商的会话（其余 ip 的协商忽略）。
    """
    if only_first:
        k = first_completed_key(flows)
        if k is None:
            return []
        fl = flows[k]
        n = len(fl.get("messages") or [])
        return [("%s → %s  [%s] · %d 条握手消息" % (
            fl.get("client"), fl.get("server"), fl.get("proto", "?"), n), k)]
    items = []
    for key, fl in flows.items():
        n = len(fl.get("messages") or [])
        items.append(("%s → %s  [%s] · %d 条握手消息" % (
            fl.get("client"), fl.get("server"), fl.get("proto", "?"), n), key))
    items.sort(key=lambda it: -(len(flows[it[1]].get("messages") or [])))
    return items


# ------------------------------------------------------------ 协商集（TLS 首次 / TLCP 双向）

def _build_raw_events(fl):
    """流的原始应用层事件（未过滤，供双向鉴别等判定使用）。"""
    return messages_to_events(fl.get("messages") or [], fl.get("cdir"))


def _phase_events(fl, split="all"):
    """取一个流的协商关键事件（已完成过滤与阶段排序）。

    split="phase1" 时只取到客户端出示证书之前（服务端鉴别段）；
    split="phase2" 时只取客户端出示证书起（客户端鉴别段）；否则取全部。
    """
    evs = negotiation_events(_build_raw_events(fl))
    if split == "phase1":
        end = _client_cert_start(evs)
        return evs if end is None else evs[:end]
    if split == "phase2":
        start = _client_cert_start(evs)
        return [] if start is None else evs[start:]
    return evs


def _client_cert_start(evs):
    """客户端出示自身证书的事件下标（第一个 c->s 的 Certificate / CertificateVerify），无则 None。"""
    for i, e in enumerate(evs):
        t = e.get("title")
        if e.get("dir") == "c->s" and t in ("Certificate", "CertificateVerify"):
            return i
    return None


def _fin_no(evs):
    """协商完成点包号：协商相关消息的最大原始包号（无则 None）。"""
    return max((e.get("no") for e in evs if e.get("no") is not None), default=None)


def _srv_ip(fl):
    """服务端地址的 IP 部分（用于把同一对端的不同端口流分到一组）。"""
    s = fl.get("server") or ""
    if ":" in s:
        ip, port = s.rsplit(":", 1)
        if port.isdigit():
            return ip
    return s


def _has_client_auth(fl, evs=None):
    """会话是否真正实现了（反向）客户端身份鉴别：
    服务端请求客户端证书（CertificateRequest），或客户端在 c->s 方向出示自身证书 / 证书验证。
    evs 缺省时用未过滤的原始事件判定（避免 CertificateRequest 等空载荷消息被展示过滤丢弃）。"""
    if evs is None:
        evs = _build_raw_events(fl)
    for e in evs:
        t = e.get("title")
        d = e.get("dir")
        if t == "CertificateRequest":
            return True
        if t == "Certificate" and d == "c->s":
            return True
        if t == "CertificateVerify" and d == "c->s":
            return True
    return False


PHASE1_LABEL = "① 第一次协商 · 服务端出示证书（客户端鉴别服务端）"
PHASE2_LABEL = "② 反向协商 · 客户端出示证书（服务端鉴别客户端）"


def negotiation_sets(flows):
    """按抓包事实选取要展示的「协商集」（供主界面会话下拉框与时序图使用）。

    规则：
      - 完成协商的 TLCP 流按对端 IP 分组；组内若存在客户端出示自身证书或服务端请求客户端
        证书（CertificateRequest / c->s 的 Certificate / CertificateVerify），说明确实做了
        「双向身份鉴别」→ 该对端展示两段协商：
          ① 服务端鉴别（包序第一个完成）　② 客户端鉴别（客户端出示证书，包序第一个完成）。
        否则只展示单段（包序第一个完成）。
      - TLS / SSH / CSSH：**每个协议各取包序第一个完成协商**的会话，互不挤占
        （多协议抓包时可同时切换查看；例：tp10ssh04.pcap 同时有大量 TLS 与 CSSH）。
      - 候补：已收到 KEX_REPLY 但未协商出 NEWKEYS 的「不完整 CSSH 会话」也列入，
        排在完成会话之后（标为"不完整"）。

    返回 list(set)，set 形如
      {"label","proto","client","server","phases":[{"label","key","client","server"}, …]}
    """
    completed = []
    for key, fl in (flows or {}).items():
        evs = _phase_events(fl)
        fin = _fin_no(evs)
        if not _flow_completed(evs) or fin is None:
            continue
        completed.append((key, fl, evs, fin))
    completed.sort(key=lambda x: x[3])

    peers, order = {}, []
    for key, fl, evs, fin in completed:
        if fl.get("proto") == "TLCP":
            srv = _srv_ip(fl)
            if srv not in peers:
                peers[srv] = []
                order.append(srv)
            peers[srv].append((key, fl, evs, fin))

    used = set()
    sets_ = []
    for srv in order:
        items = peers[srv]
        key0, fl0, evs0, fin0 = items[0]
        ca = next((it for it in items if _has_client_auth(it[1])), None)
        bidir = ca is not None
        if bidir and ca[0] != key0:
            # 双向鉴别发生在两条独立流（对端反向连接）：①服务端鉴别 ②反向客户端鉴别
            ck, cfl, cevs, cfin = ca
            phases = [{"label": PHASE1_LABEL, "key": key0,
                       "split": "all",
                       "client": fl0.get("client"), "server": fl0.get("server")},
                      {"label": PHASE2_LABEL, "key": ck,
                       "split": "all",
                       "client": cfl.get("client"), "server": cfl.get("server")}]
            used.add(ck)
        elif bidir:
            # 双向鉴别发生在同一条流内：①服务端鉴别（客户端出示证书前）②客户端鉴别（出示证书起）
            phases = [{"label": PHASE1_LABEL, "key": key0,
                       "split": "phase1",
                       "client": fl0.get("client"), "server": fl0.get("server")},
                      {"label": PHASE2_LABEL, "key": key0,
                       "split": "phase2",
                       "client": fl0.get("client"), "server": fl0.get("server")}]
        else:
            phases = [{"label": PHASE1_LABEL, "key": key0,
                       "split": "all",
                       "client": fl0.get("client"), "server": fl0.get("server")}]
        used.add(key0)
        sets_.append({
            "label": "%s ⇄ %s · TLCP %s" % (
                fl0.get("client"), fl0.get("server"),
                "双向身份鉴别（2 段协商）" if bidir else "协商（单向）"),
            "proto": "TLCP", "client": fl0.get("client"), "server": fl0.get("server"),
            "phases": phases,
        })
    # 每协议首个完成会话：TLS / SSH 各一；CSSH 列全部（上限 20）；TLCP 已在上面分组
    picked_proto = set()
    cssh_done = []
    for key, fl, evs, fin in completed:
        if key in used or fl.get("proto") == "TLCP":
            continue
        proto = fl.get("proto", "?")
        if proto == "CSSH":
            cssh_done.append((key, fl))
            continue
        if proto in picked_proto:
            continue
        picked_proto.add(proto)
        sets_.append({
            "label": "%s → %s · %s 协商（该协议首个完成）" % (fl.get("client"), fl.get("server"), proto),
            "proto": proto, "client": fl.get("client"), "server": fl.get("server"),
            "phases": [{"label": "密钥协商", "key": key,
                        "client": fl.get("client"), "server": fl.get("server")}],
        })
    # CSSH：列出全部完成会话（国密 SSH 抓包通常就是分析对象）
    for key, fl in cssh_done[:20]:
        sets_.append({
            "label": "%s → %s · CSSH 协商" % (fl.get("client"), fl.get("server")),
            "proto": "CSSH", "client": fl.get("client"), "server": fl.get("server"),
            "phases": [{"label": "密钥协商", "key": key,
                        "client": fl.get("client"), "server": fl.get("server")}],
        })
    # 完成协商的会话按抓包顺序排列
    sets_.sort(key=lambda s: _set_min_fin(s, flows))

    # 版本串不兼容（标准 SSH ↔ 国密 CSSH）：单独列为 MISMATCH（最多 5 条）
    mm = 0
    for key, fl in (flows or {}).items():
        if fl.get("proto") != "MISMATCH" or key in used:
            continue
        sets_.append({
            "label": "%s → %s · 协议不匹配（SSH ↔ CSSH）" % (fl.get("client"), fl.get("server")),
            "proto": "MISMATCH", "client": fl.get("client"), "server": fl.get("server"),
            "phases": [{"label": "版本交换", "key": key,
                        "client": fl.get("client"), "server": fl.get("server")}],
        })
        mm += 1
        if mm >= 5:
            break

    # 候补：不完整的 CSSH 会话（已收到 KEX_REPLY 但未协商出 NEWKEYS），排在完成会话之后
    added_keys = {p.get("key") for s in sets_ for p in (s.get("phases") or [])}
    tail = []
    for key, fl in (flows or {}).items():
        if fl.get("proto") != "CSSH" or key in used or key in added_keys:
            continue
        if not any((m.get("type") == "KEX_REPLY") for m in (fl.get("messages") or [])):
            continue
        tail.append({
            "label": "%s → %s · CSSH 协商（不完整：收到 KEX_REPLY 后未协商出 NEWKEYS）"
                     % (fl.get("client"), fl.get("server")),
            "proto": "CSSH", "client": fl.get("client"), "server": fl.get("server"),
            "incomplete": True,
            "phases": [{"label": "密钥协商（不完整）", "key": key,
                        "client": fl.get("client"), "server": fl.get("server")}],
        })
    tail.sort(key=lambda s: _set_min_fin(s, flows))
    return sets_ + tail


def _set_min_fin(aset, flows):
    return min((_fin_no(_phase_events(flows.get(p["key"] or {})))
                for p in aset.get("phases") or [] if p.get("key") in flows), default=0)


def fallback_sets(flows):
    """没有任何流完成协商时的兜底：把所有能解出握手消息的流各视作一个单段协商集。"""
    sets_ = []
    for key, fl in (flows or {}).items():
        if not _phase_events(fl):
            continue
        proto = fl.get("proto", "?")
        sets_.append({
            "label": "%s → %s · %s 协商" % (fl.get("client"), fl.get("server"), proto),
            "proto": proto, "client": fl.get("client"), "server": fl.get("server"),
            "phases": [{"label": "密钥协商", "key": key,
                        "client": fl.get("client"), "server": fl.get("server")}],
        })
    return sets_


def set_to_events(flows, aset, max_events: int = 120):
    """把协商集展开为时序图事件列表：每阶段前插入一条全宽阶段横幅（kind='phase'），
    其下紧跟该阶段的关键协商消息（已按参考协商序列排序）。"""
    evs = []
    phases = aset.get("phases") or []
    multi = len(phases) > 1
    for ph in phases:
        fl = flows.get(ph.get("key")) or {}
        sub = "%s ⇄ %s" % (ph.get("client") or "", ph.get("server") or "")
        if multi:
            # 单段协商不插横幅（保持原有卡片索引不变）；双向鉴别才用横幅区分两段
            evs.append({"kind": "phase", "dir": "center", "title": ph.get("label", "协商"),
                        "detail": sub, "no": None, "ts": None, "fields": []})
        evs.extend(_phase_events(fl, ph.get("split", "all")))
    if len(evs) > max_events:
        evs = evs[:max_events]
        evs.append({"kind": "…", "dir": "c->s", "title": "…",
                    "detail": "其余 %d 条消息略去" % (len(evs) - max_events),
                    "no": None, "ts": None, "fields": []})
    for i, e in enumerate(evs, 1):
        e["seq"] = i
    return evs


def negotiation_set_html(flows, aset, proto=""):
    """协商集总结横幅：逐阶段输出白底分节（阶段①版式/套件/服务端证书；
    阶段②额外汇总客户端出示的自身证书与 CertificateVerify）。"""
    from html import escape
    boxes = []
    for i, ph in enumerate(aset.get("phases") or []):
        fl = flows.get(ph.get("key")) or {}
        evs = _phase_events(fl)
        inner = _summary_inner(ph.get("client") or "", ph.get("server") or "", evs,
                               aset.get("proto", fl.get("proto", proto)))
        if _has_client_auth(fl, evs):
            inner = _client_auth_inner(evs) + "<br>----<br>" + inner
        badge = "第 %d 段" % (i + 1)
        boxes.append(
            "<div style='background:#FFFFFF;border:1px solid #E5E7EB;border-radius:8px;"
            "padding:8px 12px;font-size:12px;line-height:1.7;color:#374151'>"
            "<span style='background:#EEF2FF;color:#4338CA;border-radius:4px;padding:1px 6px;"
            "font-weight:bold'>%s</span>　<span style='color:#1F2937;font-weight:bold'>%s</span>"
            "<span style='color:#78909C'>　%s</span><br>%s</div>"
            % (escape(badge), escape(ph.get("label") or "协商"),
               escape("%s ⇄ %s" % (ph.get("client") or "", ph.get("server") or "")), inner))
    if not boxes:
        boxes.append("<span style='color:#B71C1C'>未识别到协商消息。</span>")
    return "\n".join(boxes)
