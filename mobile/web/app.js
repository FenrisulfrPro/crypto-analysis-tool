// 移动端协议分析前端：渲染 Python 端生成的 HTML；交互（详情/证书/总结）只做展示。
// 运行模式：
//   1) Android WebView + Chaquopy：通过 window.AndroidApi.pickAndAnalyze()/onAnalyzeResult()
//   2) 本地预览：window.__PREVIEW_DATA__ 内嵌 JSON（mobile/tools/preview.py 生成）
(function () {
  const $ = (id) => document.getElementById(id);
  const state = { data: null, cur: 0 };

  function setBusy(on, text) {
    $("busy").classList.toggle("hidden", !on);
    if (text) $("busyText").textContent = text;
  }

  function showEmpty(show) {
    $("empty").classList.toggle("hidden", !show);
    $("diagram").classList.toggle("hidden", show);
  }

  function renderStats(st) {
    if (!st) { $("stats").textContent = ""; return; }
    const counts = st.counts || {};
    const parts = Object.keys(counts).map((k) => k + " " + counts[k]);
    let s = parts.length ? "会话：" + parts.join(" / ") : "";
    if (st.unidentified) {
      const tops = (st.top_signatures || []).slice(0, 3).map((x) => x[0] + "×" + x[1]).join("，");
      s += (s ? "；" : "") + "未识别 " + st.unidentified + " 个" + (tops ? "（首字节 " + tops + "）" : "");
    }
    $("stats").textContent = s;
  }

  function render() {
    const d = state.data;
    if (!d || !d.sessions || !d.sessions.length) {
      showEmpty(true);
      setBusy(false);
      $("sessionTabs").innerHTML = "";
      $("sessionTabs").classList.add("hidden");
      $("btnSummary").disabled = true;
      if (d && d.error) alert(d.error);
      return;
    }
    showEmpty(false);
    $("btnSummary").disabled = false;
    renderStats(d.stats);
    renderSessionTabs();
    showSession(state.cur);
    setBusy(false);
  }

  /** 多会话时的标签按钮（避免 WebView 原生 select 在部分机型不触发 change） */
  function renderSessionTabs() {
    const box = $("sessionTabs");
    box.innerHTML = "";
    const list = (state.data && state.data.sessions) || [];
    box.classList.toggle("hidden", list.length <= 1);
    list.forEach((s, i) => {
      const b = document.createElement("button");
      b.className = "tab" + (i === state.cur ? " active" : "");
      b.dataset.idx = String(i);
      b.textContent = (s.proto || "?") + (s.incomplete ? "*" : "");
      b.title = s.label || "";
      box.appendChild(b);
    });
  }

  function showSession(i) {
    state.cur = i;
    const s = state.data.sessions[i];
    $("diagram").innerHTML = s.diagram || "";
    $("diagram").scrollTop = 0;
    const box = $("sessionTabs");
    Array.prototype.forEach.call(box.children, (b) => {
      b.classList.toggle("active", parseInt(b.dataset.idx, 10) === i);
    });
  }

  /** 清空当前结果（不重启 App 即可导入另一个抓包） */
  function clearView() {
    state.data = null;
    state.cur = 0;
    $("sessionTabs").innerHTML = "";
    $("sessionTabs").classList.add("hidden");
    $("diagram").innerHTML = "";
    $("stats").textContent = "";
    $("btnSummary").disabled = true;
    $("sheet").classList.add("hidden");
    $("modal").classList.add("hidden");
    showEmpty(true);
  }

  function openSheet(title, html) {
    $("sheetTitle").textContent = title;
    $("sheetBody").innerHTML = html || "";
    $("sheet").classList.remove("hidden");
  }

  function openModal(title, html) {
    $("modalTitle").textContent = title;
    $("modalBody").innerHTML = html || "";
    $("modal").classList.remove("hidden");
  }

  // 卡片/按钮点击（事件委托）
  $("diagram").addEventListener("click", (ev) => {
    const btn = ev.target.closest("[data-cert]");
    const card = ev.target.closest("[data-ev]");
    if (!card) return;
    const idx = parseInt(card.getAttribute("data-ev"), 10);
    const s = state.data.sessions[state.cur];
    if (btn) {
      const ci = parseInt(btn.getAttribute("data-cert"), 10);
      const cert = (s.certs || [])[ci];
      if (cert) openModal(cert.title || "证书详情", cert.html);
      ev.stopPropagation();
      return;
    }
    openSheet("关键参数 · " + (s.label || ""), (s.details || [])[idx] || "（无详情）");
  });

  $("sessionTabs").addEventListener("click", (ev) => {
    const b = ev.target.closest(".tab");
    if (!b) return;
    showSession(parseInt(b.dataset.idx, 10));
  });
  $("btnSummary").addEventListener("click", () => {
    const s = (state.data && state.data.sessions || [])[state.cur];
    if (s) openModal("协商总结", s.summary || "（无总结）");
  });
  $("sheetClose").addEventListener("click", () => $("sheet").classList.add("hidden"));
  $("btnClear").addEventListener("click", clearView);

  // 横竖屏切换：调用 Android 原生旋转；网页/预览下仅更新按钮文字
  function isLandscape() {
    return window.matchMedia("(orientation: landscape)").matches || (innerWidth > innerHeight);
  }
  function updateRotateLabel() {
    $("btnRotate").textContent = isLandscape() ? "竖屏" : "横屏";
  }
  $("btnRotate").addEventListener("click", () => {
    const target = isLandscape() ? "portrait" : "landscape";
    if (window.AndroidApi && window.AndroidApi.setOrientation) {
      window.AndroidApi.setOrientation(target);
    }
    setTimeout(updateRotateLabel, 400);
  });
  window.addEventListener("resize", updateRotateLabel);
  updateRotateLabel();
  $("modalClose").addEventListener("click", () => $("modal").classList.add("hidden"));
  $("modal").addEventListener("click", (e) => { if (e.target.id === "modal") $("modal").classList.add("hidden"); });

  // 打开文件：Android 走原生桥，网页走 <input type=file>
  $("btnOpen").addEventListener("click", () => {
    if (window.AndroidApi && window.AndroidApi.pickAndAnalyze) {
      setBusy(true, "正在读取文件…");
      window.AndroidApi.pickAndAnalyze();
    } else {
      $("file").click();
    }
  });
  $("file").addEventListener("change", async (e) => {
    const f = e.target.files && e.target.files[0];
    if (!f) return;
    setBusy(true, "正在分析 " + f.name + " …");
    try {
      const buf = new Uint8Array(await f.arrayBuffer());
      const json = await analyzeInBrowser(buf);
      state.cur = 0;
      state.data = JSON.parse(json);
      render();
    } catch (err) {
      setBusy(false);
      alert("分析失败：" + err);
    }
  });

  // Android 桥回调
  window.onAnalyzeResult = function (json) {
    try {
      state.cur = 0;
      state.data = typeof json === "string" ? JSON.parse(json) : json;
      render();
    } catch (e) {
      setBusy(false);
      alert("解析结果失败：" + e);
    }
  };
  window.onAnalyzeError = function (msg) { setBusy(false); alert(msg); };
  window.onAnalyzeProgress = function (text) { setBusy(true, text); };

  // 浏览器内分析（本地预览 / 无 Chaquopy 场景）：若提供了 window.pyAnalyze 则调用
  async function analyzeInBrowser(buf) {
    if (typeof window.pyAnalyze === "function") return await window.pyAnalyze(buf);
    throw new Error("当前环境未提供 Python 分析能力（请在 Android App 内打开，或使用本地预览）");
  }

  // 预览模式：JSON 直接渲染（只读，禁用打开按钮）
  if (window.__PREVIEW_DATA__) {
    state.data = window.__PREVIEW_DATA__;
    $("btnOpen").disabled = true;
    $("btnOpen").textContent = "预览模式";
    render();
  } else {
    $("sessionTabs").innerHTML = "";
    $("sessionTabs").classList.add("hidden");
    $("btnSummary").disabled = true;
    showEmpty(true);
  }
})();
