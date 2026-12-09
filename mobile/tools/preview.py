# -*- coding: utf-8 -*-
"""生成移动端 UI 的本地预览页（自包含 HTML），用于在电脑浏览器里核对显示效果。

用法：
    python mobile/tools/preview.py <capture.pcap> [out.html]
默认输出到 mobile/preview/preview.html。
"""
import json
import os
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, ROOT)

from modules import mobile_api  # noqa: E402

WEB = os.path.join(ROOT, "mobile", "web")


def build(pcap, out_path=None):
    data = mobile_api.analyze_file(pcap)
    with open(os.path.join(WEB, "index.html"), encoding="utf-8") as f:
        html = f.read()
    with open(os.path.join(WEB, "style.css"), encoding="utf-8") as f:
        css = f.read()
    with open(os.path.join(WEB, "app.js"), encoding="utf-8") as f:
        js = f.read()

    payload = json.dumps(data, ensure_ascii=False).replace("</", "<\\/")
    html = html.replace('<link rel="stylesheet" href="style.css">', "<style>%s</style>" % css)
    html = html.replace("<script>window.__PREVIEW_DATA__ = null;</script>",
                        "<script>window.__PREVIEW_DATA__ = %s;</script>" % payload)
    html = html.replace('<script src="app.js"></script>', "<script>%s</script>" % js)

    out_path = out_path or os.path.join(ROOT, "mobile", "preview", "preview.html")
    os.makedirs(os.path.dirname(out_path), exist_ok=True)
    with open(out_path, "w", encoding="utf-8") as f:
        f.write(html)
    return data, out_path


if __name__ == "__main__":
    if len(sys.argv) < 2:
        print("用法: python mobile/tools/preview.py <capture.pcap> [out.html]")
        raise SystemExit(2)
    data, out = build(sys.argv[1], sys.argv[2] if len(sys.argv) > 2 else None)
    ok = data.get("ok")
    print("ok=%s sessions=%d -> %s" % (ok, len(data.get("sessions") or []), out))
    if not ok:
        print("错误：", data.get("error"))
