# 移动端（Android）协议分析

> 目标：手机横屏查看 pcap 抓包，复刻桌面「① 密钥协商过程」的核心体验：
> 双泳道序列图（客户端左 / 服务端右）→ 点卡片看关键参数 → 点「证书 N」看证书详情 → 「协商总结」。

## 目录

```
mobile/
├── web/                       # WebView 前端（桌面预览也用它）
│   ├── index.html             # 页面骨架（顶栏/序列图/抽屉/弹窗）
│   ├── style.css              # 横屏双泳道布局、卡片、箭头、遮罩
│   └── app.js                 # 渲染 + 交互；Android 桥 / 预览模式
├── android/                   # Android 工程（Chaquopy + WebView）
│   ├── settings.gradle
│   ├── build.gradle
│   ├── gradle.properties
│   └── app/
│       ├── build.gradle       # Chaquopy(pip: scapy/gmssl/cryptography) + 拷贝 web 到 assets
│       └── src/main/
│           ├── AndroidManifest.xml   # 横屏；接收 VIEW/SEND 的 pcap
│           └── java/.../MainActivity.java
└── tools/
    └── preview.py             # 生成自包含预览页（电脑浏览器核对 UI）
```

共享的纯 Python 分析/渲染在仓库根部：`modules/mobile_api.py`、`modules/mobile_view.py`、`modules/cert_html.py`
（与桌面端共用同一套解析与 HTML 生成）。

## 构建 APK

CI（推荐，见 `.github/workflows/build.yml` 的 `android-apk` 作业）会自动构建并上传
`CryptoAnalysisTool-android-apk`。本地构建需要 JDK 17 + Android SDK：

```bash
gradle -p mobile/android assembleDebug
# 产物: mobile/android/app/build/outputs/apk/debug/app-debug.apk
```

说明：
- 目前只打 `arm64-v8a`（绝大多数现代手机）。需要 32 位旧机型时在 `app/build.gradle` 的 `abiFilters` 里加 `armeabi-v7a`。
- 依赖由 Chaquopy 在**构建期**安装（scapy / gmssl / cryptography），运行时无需联网。
- Chaquopy 对开源项目免费；若本项目按闭源商用分发，请先确认其授权方式。

## 本地预览（不改 Android 也能看效果）

```bash
python mobile/tools/preview.py 测试文件/CSSH.pcap
# 打开 mobile/preview/preview.html（双击即可，纯静态、离线）
```

预览页与 App 内是同一套 HTML/CSS/JS，用于核对序列图/详情/证书/总结的显示效果。

## 使用（App 内）

1. 横屏打开 App；
2. 点「打开抓包…」选择 `.pcap / .pcapng`；或从微信/文件管理器「用其他应用打开」直接分享进来；
3. 顶部下拉切换会话（CSSH 会话会全部列出，默认优先国密）；
4. 点消息卡片 → 底部抽屉「关键参数」；点卡片上的「证书 N」→ 证书详情（含有效期徽标）；
5. 点「协商总结」→ 六项鉴定 / 协商成立 / 凭证明细 / GM/T 0129 简版合规。

## 限制

- 单文件上限 160MB（`modules/mobile_api.MAX_BYTES`）；手机内存有限，超大包建议在电脑端分析。
- 手机端解析为纯 Python（scapy），几 MB 的包通常几秒内完成，几十 MB 需要等待。
- 全程本机离线分析，抓包不上传。
