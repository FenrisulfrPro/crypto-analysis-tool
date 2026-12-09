# -*- coding: utf-8 -*-
"""移动端（WebView）序列图 HTML 渲染（无 GUI 依赖）。

与桌面 HandshakeView 同源数据（handshake_view.set_to_events），用 HTML/CSS 复刻
「客户端左 / 服务端右 + 生命线 + 箭头 + 卡片 + 序号 + 阶段横幅」，横屏双泳道。
"""
from html import escape


def _note(e):
    return "客户端发送" if e.get("dir") == "c->s" else "服务端发送"


def diagram_html(client, server, events, event_certs=None):
    """生成一段可嵌入的序列图 HTML。

    event_certs: {事件索引: [(证书序号, 按钮文字), …]}
    """
    event_certs = event_certs or {}
    out = ['<div class="seq">']
    out.append('<div class="seq-head">'
               '<div class="lane-name left"><b>客户端</b><small>%s</small></div>'
               '<div class="axis-head"></div>'
               '<div class="lane-name right"><b>服务端</b><small>%s</small></div>'
               '</div>' % (escape(str(client or "?")), escape(str(server or "?"))))
    out.append('<div class="rows">')
    for i, e in enumerate(events):
        kind = e.get("kind") or ""
        d = e.get("dir")
        if kind == "phase" or d == "center":
            out.append('<div class="row phase"><div class="phase-bar">'
                       '<b>%s</b><span>%s</span></div></div>'
                       % (escape(str(e.get("title") or "")), escape(str(e.get("detail") or ""))))
            continue
        title = escape(str(e.get("title") or ""))
        detail = escape(str(e.get("detail") or ""))
        btns = []
        for ci, label in event_certs.get(i, []):
            btns.append('<button class="btn cert" data-ev="%d" data-cert="%d">%s</button>'
                        % (i, ci, escape(str(label))))
        btns_html = ('<div class="c-btns">%s</div>' % "".join(btns)) if btns else ""
        no = e.get("no")
        pktno = ('<span class="pktno">#%s</span>' % escape(str(no))) if no is not None else ""
        card = ('<div class="card" data-ev="%d">'
                '<div class="c-title">%s%s</div><div class="c-detail">%s</div>'
                '<div class="c-note">%s</div>%s</div>'
                % (i, pktno, title, detail, escape(_note(e)), btns_html))
        is_c = (d == "c->s")
        out.append('<div class="row %s">'
                   '<div class="cell left">%s</div>'
                   '<div class="mid"><span class="no">%s</span><span class="arrow"></span></div>'
                   '<div class="cell right">%s</div></div>'
                   % ("c2s" if is_c else "s2c",
                      card if is_c else "",
                      escape(str(e.get("seq") or (i + 1))),
                      "" if is_c else card))
    out.append('</div></div>')
    return "".join(out)
