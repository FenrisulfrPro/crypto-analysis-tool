package com.linx.cryptoanalysis;

import android.app.Activity;
import android.content.Intent;
import android.net.Uri;
import android.os.Bundle;
import android.os.Handler;
import android.os.Looper;
import android.util.Log;
import android.webkit.ConsoleMessage;
import android.webkit.JavascriptInterface;
import android.webkit.JsResult;
import android.webkit.WebChromeClient;
import android.webkit.WebResourceRequest;
import android.webkit.WebResourceResponse;
import android.webkit.WebSettings;
import android.webkit.WebView;
import android.webkit.WebViewClient;

import androidx.webkit.WebViewAssetLoader;

import com.chaquo.python.PyObject;
import com.chaquo.python.Python;
import com.chaquo.python.android.AndroidPlatform;

import org.json.JSONObject;

import java.io.File;
import java.io.FileOutputStream;
import java.io.InputStream;
import java.io.OutputStream;
import java.util.concurrent.Executors;

/**
 * 协议分析移动端壳：WebView 展示移动端 UI（横屏双泳道序列图）。
 * pcap 解析由 Chaquopy 里的 modules.mobile_api 完成，结果以 JSON 注入页面。
 *
 * 调试用：可通过 Intent extra "pcap_path" 直接指定 App 可读的文件路径。
 */
public class MainActivity extends Activity {

    private static final String TAG = "CAT_DBG";
    private static final int REQ_PICK = 1001;
    private WebView web;
    private final Handler ui = new Handler(Looper.getMainLooper());
    private String pendingPath = null;
    private boolean pageReady = false;
    private volatile boolean analyzing = false;

    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);
        Log.i(TAG, "onCreate");
        // Chaquopy 必须显式启动（否则 Python.getInstance() 抛 GenericPlatform on Android）
        if (!Python.isStarted()) {
            Python.start(new AndroidPlatform(this));
            Log.i(TAG, "Python.start done");
        }
        web = new WebView(this);
        setContentView(web);

        WebSettings s = web.getSettings();
        s.setJavaScriptEnabled(true);
        s.setDomStorageEnabled(true);

        web.setWebChromeClient(new WebChromeClient() {
            @Override
            public boolean onConsoleMessage(ConsoleMessage m) {
                Log.i(TAG, "console: " + m.message() + " @" + m.lineNumber());
                return true;
            }

            @Override
            public boolean onJsAlert(WebView v, String url, String message, JsResult result) {
                Log.w(TAG, "JS alert: " + message);
                result.confirm();
                return true;
            }
        });

        final WebViewAssetLoader loader = new WebViewAssetLoader.Builder()
                .addPathHandler("/assets/", new WebViewAssetLoader.AssetsPathHandler(this))
                .build();
        web.setWebViewClient(new WebViewClient() {
            @Override
            public WebResourceResponse shouldInterceptRequest(WebView view, WebResourceRequest req) {
                WebResourceResponse r = loader.shouldInterceptRequest(req.getUrl());
                if (r != null) {
                    // 禁用 WebView 资源缓存，避免 App 更新后仍加载旧的 app.js/css
                    java.util.Map<String, String> h = r.getResponseHeaders();
                    if (h == null) {
                        h = new java.util.HashMap<>();
                    }
                    h.put("Cache-Control", "no-store, no-cache, must-revalidate");
                    h.put("Pragma", "no-cache");
                    r.setResponseHeaders(h);
                }
                return r;
            }

            @Override
            public void onPageFinished(WebView view, String url) {
                Log.i(TAG, "onPageFinished: " + url);
                pageReady = true;
                maybeAnalyzePending();
            }

            @Override
            public void onReceivedError(WebView view, WebResourceRequest req, android.webkit.WebResourceError err) {
                Log.e(TAG, "web error: " + req.getUrl() + " " + err.getDescription());
            }
        });
        web.addJavascriptInterface(new Bridge(), "AndroidApi");
        web.loadUrl("https://appassets.androidplatform.net/assets/web/index.html");

        handleIntent(getIntent());
    }

    @Override
    protected void onNewIntent(Intent intent) {
        super.onNewIntent(intent);
        Log.i(TAG, "onNewIntent: " + intent);
        setIntent(intent);
        handleIntent(intent);
    }

    /** 处理「用本应用打开 / 分享」进来的 pcap；也支持测试用的 pcap_path。 */
    private void handleIntent(Intent intent) {
        if (intent == null) {
            return;
        }
        String direct = intent.getStringExtra("pcap_path");
        if (direct != null && !direct.isEmpty()) {
            Log.i(TAG, "intent pcap_path=" + direct);
            pendingPath = direct;
            maybeAnalyzePending();
            return;
        }
        Uri uri = intent.getData();
        if (uri == null && intent.getClipData() != null
                && intent.getClipData().getItemCount() > 0) {
            uri = intent.getClipData().getItemAt(0).getUri();
        }
        Log.i(TAG, "intent uri=" + uri + " action=" + intent.getAction());
        if (uri == null) {
            return;
        }
        try {
            pendingPath = copyToCache(uri);
            Log.i(TAG, "copied to " + pendingPath);
            maybeAnalyzePending();
        } catch (Exception e) {
            Log.e(TAG, "copy failed", e);
            toast("读取分享的文件失败：" + e.getMessage());
        }
    }

    private void maybeAnalyzePending() {
        Log.i(TAG, "maybeAnalyzePending pageReady=" + pageReady + " pending=" + pendingPath);
        if (!pageReady || pendingPath == null) {
            return;
        }
        final String path = pendingPath;
        pendingPath = null;
        ui.postDelayed(() -> analyze(path), 300);
    }

    private String copyToCache(Uri uri) throws Exception {
        File dir = new File(getCacheDir(), "shared");
        if (!dir.exists() && !dir.mkdirs()) {
            throw new Exception("无法创建缓存目录");
        }
        File f = new File(dir, "input.pcap");
        try (InputStream in = getContentResolver().openInputStream(uri);
             OutputStream out = new FileOutputStream(f)) {
            if (in == null) {
                throw new Exception("无法打开文件流");
            }
            byte[] buf = new byte[65536];
            int n;
            while ((n = in.read(buf)) > 0) {
                out.write(buf, 0, n);
            }
        }
        return f.getAbsolutePath();
    }

    private void analyze(String path) {
        if (analyzing) {
            Log.w(TAG, "analyze skipped (already running)");
            return;
        }
        analyzing = true;
        Log.i(TAG, "analyze start: " + path);
        js("window.onAnalyzeProgress('正在分析抓包…')");
        Executors.newSingleThreadExecutor().execute(() -> {
            try {
                long t0 = System.currentTimeMillis();
                PyObject mod = Python.getInstance().getModule("modules.mobile_api");
                Log.i(TAG, "python module loaded in " + (System.currentTimeMillis() - t0) + "ms");
                String json = mod.callAttr("analyze_json", path).toString();
                Log.i(TAG, "analyze json len=" + json.length());
                ui.post(() -> js("window.onAnalyzeResult(" + JSONObject.quote(json) + ")"));
            } catch (Throwable t) {
                Log.e(TAG, "analyze failed", t);
                String msg = "分析失败：" + t;
                ui.post(() -> js("window.onAnalyzeError(" + JSONObject.quote(msg) + ")"));
            } finally {
                analyzing = false;
            }
        });
    }

    private void js(String code) {
        web.evaluateJavascript(code, null);
    }

    private void toast(String msg) {
        Log.w(TAG, msg);
        ui.post(() -> js("window.onAnalyzeError(" + JSONObject.quote(msg) + ")"));
    }

    private class Bridge {
        @JavascriptInterface
        public void pickAndAnalyze() {
            Log.i(TAG, "pickAndAnalyze");
            Intent i = new Intent(Intent.ACTION_OPEN_DOCUMENT);
            i.addCategory(Intent.CATEGORY_OPENABLE);
            i.setType("*/*");
            startActivityForResult(i, REQ_PICK);
        }

        @JavascriptInterface
        public void setOrientation(String mode) {
            Log.i(TAG, "setOrientation: " + mode);
            runOnUiThread(() -> {
                if ("landscape".equals(mode)) {
                    setRequestedOrientation(android.content.pm.ActivityInfo.SCREEN_ORIENTATION_SENSOR_LANDSCAPE);
                } else {
                    setRequestedOrientation(android.content.pm.ActivityInfo.SCREEN_ORIENTATION_PORTRAIT);
                }
            });
        }

        @JavascriptInterface
        public void log(String msg) {
            Log.i(TAG, "js: " + msg);
        }
    }

    @Override
    protected void onActivityResult(int requestCode, int resultCode, Intent data) {
        super.onActivityResult(requestCode, resultCode, data);
        if (requestCode == REQ_PICK && resultCode == RESULT_OK && data != null && data.getData() != null) {
            try {
                analyze(copyToCache(data.getData()));
            } catch (Exception e) {
                toast("读取文件失败：" + e.getMessage());
            }
        }
    }
}
