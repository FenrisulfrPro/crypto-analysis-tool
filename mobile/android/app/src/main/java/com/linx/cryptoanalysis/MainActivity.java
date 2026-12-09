package com.linx.cryptoanalysis;

import android.app.Activity;
import android.content.Intent;
import android.net.Uri;
import android.os.Bundle;
import android.os.Handler;
import android.os.Looper;
import android.webkit.JavascriptInterface;
import android.webkit.WebResourceRequest;
import android.webkit.WebResourceResponse;
import android.webkit.WebSettings;
import android.webkit.WebView;
import android.webkit.WebViewClient;

import androidx.webkit.WebViewAssetLoader;

import com.chaquo.python.PyObject;
import com.chaquo.python.Python;

import org.json.JSONObject;

import java.io.File;
import java.io.FileOutputStream;
import java.io.InputStream;
import java.io.OutputStream;
import java.util.concurrent.Executors;

/**
 * 协议分析移动端壳：WebView 展示移动端 UI（横屏双泳道序列图）。
 * pcap 解析由 Chaquopy 里的 modules.mobile_api 完成，结果以 JSON 注入页面。
 */
public class MainActivity extends Activity {

    private static final int REQ_PICK = 1001;
    private WebView web;
    private final Handler ui = new Handler(Looper.getMainLooper());
    private String pendingPath = null;
    private boolean pageReady = false;

    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);
        web = new WebView(this);
        setContentView(web);

        WebSettings s = web.getSettings();
        s.setJavaScriptEnabled(true);
        s.setDomStorageEnabled(true);

        final WebViewAssetLoader loader = new WebViewAssetLoader.Builder()
                .addPathHandler("/assets/", new WebViewAssetLoader.AssetsPathHandler(this))
                .build();
        web.setWebViewClient(new WebViewClient() {
            @Override
            public WebResourceResponse shouldInterceptRequest(WebView view, WebResourceRequest req) {
                return loader.shouldInterceptRequest(req.getUrl());
            }

            @Override
            public void onPageFinished(WebView view, String url) {
                pageReady = true;
                maybeAnalyzePending();
            }
        });
        web.addJavascriptInterface(new Bridge(), "AndroidApi");
        web.loadUrl("https://appassets.androidplatform.net/assets/web/index.html");

        handleIntent(getIntent());
    }

    @Override
    protected void onNewIntent(Intent intent) {
        super.onNewIntent(intent);
        setIntent(intent);
        handleIntent(intent);
    }

    /** 处理「用本应用打开 / 分享」进来的 pcap。 */
    private void handleIntent(Intent intent) {
        if (intent == null) return;
        Uri uri = intent.getData();
        if (uri == null && intent.getClipData() != null
                && intent.getClipData().getItemCount() > 0) {
            uri = intent.getClipData().getItemAt(0).getUri();
        }
        if (uri == null) return;
        try {
            pendingPath = copyToCache(uri);
            maybeAnalyzePending();
        } catch (Exception e) {
            toast("读取分享的文件失败：" + e.getMessage());
        }
    }

    private void maybeAnalyzePending() {
        if (!pageReady || pendingPath == null) return;
        final String path = pendingPath;
        pendingPath = null;
        ui.postDelayed(() -> analyze(path), 300);
    }

    private String copyToCache(Uri uri) throws Exception {
        File dir = new File(getCacheDir(), "shared");
        if (!dir.exists() && !dir.mkdirs()) throw new Exception("无法创建缓存目录");
        File f = new File(dir, "input.pcap");
        try (InputStream in = getContentResolver().openInputStream(uri);
             OutputStream out = new FileOutputStream(f)) {
            if (in == null) throw new Exception("无法打开文件流");
            byte[] buf = new byte[65536];
            int n;
            while ((n = in.read(buf)) > 0) out.write(buf, 0, n);
        }
        return f.getAbsolutePath();
    }

    private void analyze(String path) {
        js("window.onAnalyzeProgress('正在分析抓包…')");
        Executors.newSingleThreadExecutor().execute(() -> {
            try {
                PyObject mod = Python.getInstance().getModule("modules.mobile_api");
                String json = mod.callAttr("analyze_json", path).toString();
                ui.post(() -> js("window.onAnalyzeResult(" + JSONObject.quote(json) + ")"));
            } catch (Throwable t) {
                String msg = "分析失败：" + t;
                ui.post(() -> js("window.onAnalyzeError(" + JSONObject.quote(msg) + ")"));
            }
        });
    }

    private void js(String code) {
        web.evaluateJavascript(code, null);
    }

    private void toast(String msg) {
        ui.post(() -> js("window.onAnalyzeError(" + JSONObject.quote(msg) + ")"));
    }

    private class Bridge {
        @JavascriptInterface
        public void pickAndAnalyze() {
            Intent i = new Intent(Intent.ACTION_OPEN_DOCUMENT);
            i.addCategory(Intent.CATEGORY_OPENABLE);
            i.setType("*/*");
            startActivityForResult(i, REQ_PICK);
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
