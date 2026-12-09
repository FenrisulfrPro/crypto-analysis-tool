# -*- coding: utf-8 -*-
"""移动端分析 API（无 GUI 依赖）：pcap → JSON（会话列表 + 序列图/总结/详情/证书 HTML）。

设计要点：
  * 只做「协议分析」：复用 packet_parser / handshake_view / cssh_parser / cert_html；
  * 输出 JSON 可直接通过 WebView 注入 JS（HTML 片段由本模块生成，前端只负责展示）；
  * 大文件保护：MAX_BYTES 上限 + 会话数/消息数上限，避免手机内存被拖垮。
"""
import json
import os
import tempfile

MAX_BYTES = 160 * 1024 * 1024      # 160MB 上限（超过给出提示）
MAX_SESSIONS = 30                   # 会话下拉上限
MAX_EVENTS = 200                    # 单会话消息上限（set_to_events 内已限 120）

# Android 上没有 netlink 权限；scapy 在导入 arch/route 时会枚举网卡与路由表
# （scapy.arch._set_conf_sockets / scapy.route.Route()），在 Android 上抛 PermissionError。
# 本工具只做离线 pcap 解析，不需要套接字与路由，这里在导入任何 scapy 子模块前装一个最小桩。
def _install_scapy_offline_stub():
    import sys
    import types
    try:
        import scapy.config as _sc
    except Exception:
        return
    _sc._set_conf_sockets = lambda *a, **k: None
    if "scapy.route" in sys.modules:
        return

    class _Route(object):
        routes = []
        routes6 = []

        def __init__(self, *a, **k):
            pass

        def resync(self, *a, **k):
            return None

        def route(self, *a, **k):
            return ("0.0.0.0", "0.0.0.0", "0.0.0.0", "0.0.0.0", "lo", 0)

        def get_if_bcast(self, *a, **k):
            return []

    class _Ifaces(object):
        def __iter__(self):
            return iter(())

        def __len__(self):
            return 0

        def __getitem__(self, k):
            raise KeyError(k)

        def reload(self, *a, **k):
            return None

        def devlist(self):
            return []

        def dev_from_index(self, *a, **k):
            return None

        def dev_from_name(self, *a, **k):
            return None

        def load_confiface(self, *a, **k):
            return None

    m = types.ModuleType("scapy.route")
    m.Route = _Route
    m.Route6 = _Route
    m.conf = _sc.conf
    sys.modules["scapy.route"] = m
    _sc.conf.route = _Route()

    m6 = types.ModuleType("scapy.route6")
    m6.Route6 = _Route
    m6.conf = _sc.conf
    sys.modules["scapy.route6"] = m6
    _sc.conf.route6 = _Route()

    _sc.conf.ifaces = _Ifaces()


_install_scapy_offline_stub()

from . import packet_parser, handshake_view, cert_html, mobile_view  # noqa: E402


def _collect_certs(events):
    """从事件字段里提取 certN_*（Certificate / CSSH KEX_REPLY），返回：
    certs: [{"title", "html"}]；event_certs: {事件索引: [(证书下标, 按钮文字)]}"""
    certs, event_certs = [], {}
    for idx, e in enumerate(events):
        fd = dict(e.get("fields") or [])
        for i in range(1, 64):
            pre = "cert%d_" % i
            cf = {k[len(pre):]: v for k, v in fd.items() if k.startswith(pre)}
            if not cf:
                continue
            label = "证书 %d" % i
            certs.append({"title": label,
                          "html": cert_html.cert_detail_html(cf, i)})
            event_certs.setdefault(idx, []).append((len(certs) - 1, label))
    return certs, event_certs


def _analyze_pkts(pkts, filename=""):
    streams = packet_parser.analyze_streams(pkts)
    stats = packet_parser.capture_stats(pkts, streams)
    sets_ = handshake_view.negotiation_sets(streams)
    if not sets_:
        sets_ = handshake_view.fallback_sets(streams)
    sessions = []
    for st in sets_[:MAX_SESSIONS]:
        try:
            evs = handshake_view.set_to_events(streams, st)
            client = st.get("client", "客户端")
            server = st.get("server", "服务端")
            certs, event_certs = _collect_certs(evs)
            sessions.append({
                "label": st.get("label", "协商"),
                "proto": st.get("proto", "?"),
                "client": client, "server": server,
                "incomplete": bool(st.get("incomplete")),
                "diagram": mobile_view.diagram_html(client, server, evs, event_certs),
                "summary": handshake_view.negotiation_set_html(streams, st, st.get("proto", "")),
                "details": [handshake_view.event_detail_html(e) for e in evs[:MAX_EVENTS]],
                "certs": certs,
            })
        except Exception as e:  # 单个会话异常不影响其它会话
            sessions.append({"label": st.get("label", "协商"), "proto": st.get("proto", "?"),
                             "client": st.get("client"), "server": st.get("server"),
                             "diagram": "<div class='err'>该会话渲染失败：%s</div>" % e,
                             "summary": "", "details": [], "certs": []})
    return {
        "ok": True,
        "file": filename,
        "stats": {
            "counts": stats.get("counts", {}),
            "unidentified": stats.get("unidentified", 0),
            "top_signatures": stats.get("top_signatures", []),
            "total_flows": stats.get("total_flows", 0),
        },
        "sessions": sessions,
    }


def analyze_file(path):
    """分析本地 pcap/pcapng 文件，返回 JSON-ready dict。"""
    try:
        size = os.path.getsize(path)
    except OSError as e:
        return {"ok": False, "error": "读取文件失败：%s" % e}
    if size > MAX_BYTES:
        return {"ok": False, "error": "文件 %d MB 超过手机端上限 %d MB，请在电脑端分析"
                % (size // (1024 * 1024), MAX_BYTES // (1024 * 1024))}
    try:
        from scapy.utils import rdpcap
        pkts = rdpcap(path)
    except Exception as e:
        return {"ok": False, "error": "解析抓包失败：%s" % e}
    if not pkts:
        return {"ok": False, "error": "抓包内没有数据包"}
    try:
        return _analyze_pkts(pkts, os.path.basename(path))
    except Exception as e:
        return {"ok": False, "error": "分析失败：%s" % e}


def analyze_bytes(data, filename="capture.pcap"):
    """分析内存中的 pcap 字节（Web 端上传用）。"""
    fd, path = tempfile.mkstemp(suffix=".pcap")
    try:
        with os.fdopen(fd, "wb") as f:
            f.write(data)
        return analyze_file(path)
    finally:
        try:
            os.unlink(path)
        except OSError:
            pass


def analyze_json(path, **kw):
    """返回 JSON 字符串（供 Chaquopy/Java 直接注入 WebView）。"""
    return json.dumps(analyze_file(path), ensure_ascii=False)
