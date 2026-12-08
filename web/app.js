/* VulnLens SPA — 原生 JavaScript，无构建步骤、无外部依赖 */
(() => {
  "use strict";

  // ------------------------------------------------------------------
  // 常量与工具
  // ------------------------------------------------------------------
  const SEV_LABELS = { critical: "严重", high: "高危", medium: "中危", low: "低危", info: "信息" };
  const SEV_ORDER = { critical: 0, high: 1, medium: 2, low: 3, info: 4 };
  const STATUS_LABELS = { queued: "排队中", running: "分析中", succeeded: "已完成", partial: "部分完成", failed: "失败" };
  const SOURCE_LABELS = { rule: "规则引擎", taint: "污点分析", llm: "LLM 推理", hybrid: "静态+LLM" };
  const INPUT_LABELS = { files: "文件", zip: "压缩包", code: "代码片段", http: "HTTP 请求" };
  const VERIFY_LABELS = {
    passed: ["自动修复已验证", "badge-green"],
    partial: ["部分修复", "badge-amber"],
    failed: ["修复未通过验证", "badge-red"],
    unverified: ["修复待人工确认", "badge-blue"],
    skipped: ["已跳过自动修复", "badge"],
    not_run: ["未生成补丁", "badge"],
  };

  const ICONS = {
    grid: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8"><rect x="3" y="3" width="7" height="7" rx="1.5"/><rect x="14" y="3" width="7" height="7" rx="1.5"/><rect x="3" y="14" width="7" height="7" rx="1.5"/><rect x="14" y="14" width="7" height="7" rx="1.5"/></svg>',
    plus: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M12 5v14M5 12h14" stroke-linecap="round"/></svg>',
    history: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8"><path d="M3 12a9 9 0 1 0 3-6.7M3 4v5h5" stroke-linecap="round" stroke-linejoin="round"/><path d="M12 7v5l3 2" stroke-linecap="round"/></svg>',
    book: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8"><path d="M4 5.5A2.5 2.5 0 0 1 6.5 3H20v15H6.5A2.5 2.5 0 0 0 4 20.5V5.5Z"/><path d="M4 20.5A2.5 2.5 0 0 1 6.5 18H20v3H6.5A2.5 2.5 0 0 1 4 20.5Z"/></svg>',
    menu: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M4 7h16M4 12h16M4 17h16" stroke-linecap="round"/></svg>',
    x: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="m6 6 12 12M18 6 6 18" stroke-linecap="round"/></svg>',
    file: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8"><path d="M14 3H7a2 2 0 0 0-2 2v14a2 2 0 0 0 2 2h10a2 2 0 0 0 2-2V8l-5-5Z"/><path d="M14 3v5h5"/></svg>',
    upload: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8"><path d="M12 16V4m0 0 4 4m-4-4L8 8" stroke-linecap="round" stroke-linejoin="round"/><path d="M4 16v3a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2v-3" stroke-linecap="round"/></svg>',
    archive: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8"><rect x="3" y="4" width="18" height="5" rx="1.5"/><path d="M5 9v10a2 2 0 0 0 2 2h10a2 2 0 0 0 2-2V9M10 13h4"/></svg>',
    code: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.9"><path d="m8 8-4 4 4 4m8-8 4 4-4 4M14 5l-4 14" stroke-linecap="round" stroke-linejoin="round"/></svg>',
    globe: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8"><circle cx="12" cy="12" r="9"/><path d="M3 12h18M12 3c2.5 2.6 3.8 5.7 3.8 9S14.5 18.4 12 21c-2.5-2.6-3.8-5.7-3.8-9S9.5 5.6 12 3Z"/></svg>',
    shield: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8"><path d="M12 3 20 6v6.2c0 4.6-3.2 8.4-8 10-4.8-1.6-8-5.4-8-10V6l8-3Z"/><path d="m9 12 2 2 4-4" stroke-linecap="round" stroke-linejoin="round"/></svg>',
    search: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.9"><circle cx="11" cy="11" r="6.5"/><path d="m16 16 4.5 4.5" stroke-linecap="round"/></svg>',
    download: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.9"><path d="M12 4v11m0 0 4-4m-4 4-4-4" stroke-linecap="round" stroke-linejoin="round"/><path d="M5 19h14" stroke-linecap="round"/></svg>',
    trash: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8"><path d="M4 7h16M10 11v6M14 11v6M6 7l1 12a2 2 0 0 0 2 2h6a2 2 0 0 0 2-2l1-12M9 7V4h6v3" stroke-linecap="round" stroke-linejoin="round"/></svg>',
    clock: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8"><circle cx="12" cy="12" r="9"/><path d="M12 7v5l3 2" stroke-linecap="round"/></svg>',
    alert: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.9"><path d="M12 3 22 20H2L12 3Z" stroke-linejoin="round"/><path d="M12 9v5M12 17.5v.1" stroke-linecap="round"/></svg>',
    check: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.2"><path d="m5 12 4.5 4.5L19 7" stroke-linecap="round" stroke-linejoin="round"/></svg>',
    lock: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8"><rect x="4" y="10" width="16" height="11" rx="2"/><path d="M8 10V7a4 4 0 0 1 8 0v3M12 15v2" stroke-linecap="round"/></svg>',
    spark: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8"><path d="M12 3v4M12 17v4M3 12h4M17 12h4M5.6 5.6l2.8 2.8M15.6 15.6l2.8 2.8M18.4 5.6l-2.8 2.8M8.4 15.6l-2.8 2.8" stroke-linecap="round"/><circle cx="12" cy="12" r="3.2"/></svg>',
    copy: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8"><rect x="8" y="8" width="12" height="12" rx="2"/><path d="M16 8V6a2 2 0 0 0-2-2H6a2 2 0 0 0-2 2v8a2 2 0 0 0 2 2h2"/></svg>',
    refresh: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.9"><path d="M20 11a8 8 0 1 0-2.3 6.3M20 5v6h-6" stroke-linecap="round" stroke-linejoin="round"/></svg>',
    external: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8"><path d="M14 4h6v6M20 4l-9 9" stroke-linecap="round" stroke-linejoin="round"/><path d="M18 13v6a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2V8a2 2 0 0 1 2-2h6"/></svg>',
    shieldLarge: '<svg viewBox="0 0 120 132" width="128" height="140" fill="none"><path d="M60 6 108 22v35c0 29-20.5 53.6-48 63C32.5 110.6 12 86 12 57V22L60 6Z" fill="rgba(13,148,136,.12)" stroke="#2dd4bf" stroke-width="2"/><circle cx="56" cy="54" r="18" stroke="#99f6e4" stroke-width="3.2"/><path d="m69 67 17 17" stroke="#99f6e4" stroke-width="3.2" stroke-linecap="round"/><path d="M40 93h40" stroke="#5eead4" stroke-width="2" stroke-linecap="round" opacity=".45"/></svg>',
  };

  const state = {
    config: null,
    pollTimer: null,
    routeToken: 0,
    newFiles: [],
    zipFile: null,
    newTab: "files",
    history: { offset: 0, limit: 20, total: 0, q: "", status: "" },
    scanFilter: { severity: "all", q: "" },
    scanFilterId: null,
  };

  const $ = (sel, root = document) => root.querySelector(sel);

  function h(tag, props, ...children) {
    const node = document.createElement(tag);
    if (props) {
      for (const [key, value] of Object.entries(props)) {
        if (value === null || value === undefined || value === false) continue;
        if (key === "class") node.className = value;
        else if (key === "text") node.textContent = value;
        else if (key === "html") node.innerHTML = value;
        else if (key === "dataset") Object.assign(node.dataset, value);
        else if (key === "style") Object.assign(node.style, value);
        else if (key.startsWith("on") && typeof value === "function") {
          node.addEventListener(key.slice(2).toLowerCase(), value);
        } else if (key in node) {
          try { node[key] = value; } catch { node.setAttribute(key, value); }
        } else {
          node.setAttribute(key, value);
        }
      }
    }
    append(node, children);
    return node;
  }

  function append(node, children) {
    for (const child of children.flat(Infinity)) {
      if (child === null || child === undefined || child === false) continue;
      node.append(child instanceof Node ? child : document.createTextNode(String(child)));
    }
  }

  function icon(name) {
    const span = document.createElement("span");
    span.innerHTML = ICONS[name] || "";
    return span;
  }

  function clear(node) { while (node.firstChild) node.removeChild(node.firstChild); }

  function debounce(fn, delay = 300) {
    let timer = null;
    return (...args) => { clearTimeout(timer); timer = setTimeout(() => fn(...args), delay); };
  }

  function fmtDate(iso) {
    if (!iso) return "-";
    const d = new Date(iso);
    if (Number.isNaN(d.getTime())) return iso;
    return d.toLocaleString("zh-CN", { hour12: false, year: "numeric", month: "2-digit", day: "2-digit", hour: "2-digit", minute: "2-digit" });
  }

  function timeAgo(iso) {
    if (!iso) return "-";
    const t = new Date(iso).getTime();
    if (Number.isNaN(t)) return "-";
    const diff = Math.max(0, Date.now() - t);
    const min = Math.floor(diff / 60000);
    if (min < 1) return "刚刚";
    if (min < 60) return `${min} 分钟前`;
    const hr = Math.floor(min / 60);
    if (hr < 24) return `${hr} 小时前`;
    const day = Math.floor(hr / 24);
    if (day < 30) return `${day} 天前`;
    return fmtDate(iso);
  }

  function fmtDuration(ms) {
    if (ms === null || ms === undefined) return "-";
    if (ms < 1000) return `${ms} ms`;
    return `${(ms / 1000).toFixed(1)} s`;
  }

  function fmtBytes(n) {
    if (!n && n !== 0) return "-";
    if (n < 1024) return `${n} B`;
    if (n < 1024 * 1024) return `${(n / 1024).toFixed(1)} KB`;
    return `${(n / 1024 / 1024).toFixed(1)} MB`;
  }

  function typeMap() {
    const map = {};
    for (const t of state.config?.types || []) map[t.key] = t;
    return map;
  }

  function typeName(key) { return typeMap()[key]?.name || key; }
  function sevLabel(sev) { return state.config?.severities?.[sev] || SEV_LABELS[sev] || sev || "未知"; }
  function sourceLabel(src) { return SOURCE_LABELS[src] || src || "-"; }

  function sevBadge(sev) {
    return h("span", { class: `sev sev-${SEV_LABELS[sev] ? sev : "unknown"}`, text: sevLabel(sev) });
  }

  function statusNode(status) {
    return h("span", { class: `status status-${status || "queued"}`, text: STATUS_LABELS[status] || status || "-" });
  }

  function verifyBadge(status) {
    const [text, cls] = VERIFY_LABELS[status] || VERIFY_LABELS.not_run;
    return h("span", { class: `badge ${cls}`, text });
  }

  function errorText(err) {
    if (!err) return "请求失败";
    if (typeof err.message === "string" && err.message) return err.message;
    return String(err);
  }

  // ------------------------------------------------------------------
  // API
  // ------------------------------------------------------------------
  async function api(path, opts = {}) {
    const options = { cache: "no-store", ...opts };
    if (options.body && typeof options.body !== "string" && !(options.body instanceof FormData)) {
      options.body = JSON.stringify(options.body);
    }
    const headers = { Accept: "application/json", ...(options.headers || {}) };
    if (options.body && !(options.body instanceof FormData) && !headers["Content-Type"]) {
      headers["Content-Type"] = "application/json";
    }
    options.headers = headers;
    let res;
    try {
      res = await fetch(path, options);
    } catch {
      throw new Error("无法连接服务器，请确认服务已启动");
    }
    const text = await res.text();
    let data = null;
    if (text) { try { data = JSON.parse(text); } catch { data = text; } }
    if (!res.ok) {
      let message = `请求失败（HTTP ${res.status}）`;
      if (typeof data === "string" && data) message = data;
      else if (data && typeof data === "object") {
        if (typeof data.detail === "string") message = data.detail;
        else if (Array.isArray(data.errors) && data.errors.length) message = data.errors.join("；");
        else if (typeof data.detail !== "undefined") message = JSON.stringify(data.detail);
      }
      const error = new Error(message);
      error.status = res.status;
      throw error;
    }
    return data;
  }

  // ------------------------------------------------------------------
  // Toast / Modal
  // ------------------------------------------------------------------
  function toast(message, type = "info", duration = 4200) {
    const root = $("#toastRoot");
    const node = h("div", { class: `toast ${type}` },
      h("div", { text: message }),
      h("button", { class: "close", "aria-label": "关闭", onclick: () => node.remove() }, "×"),
    );
    root.append(node);
    setTimeout(() => node.remove(), duration);
  }

  function openModal(title, body, footer, onClose) {
    const root = $("#modalRoot");
    const close = () => {
      backdrop.remove();
      document.removeEventListener("keydown", onKey);
      if (onClose) onClose();
    };
    const onKey = (event) => { if (event.key === "Escape") close(); };
    const bodyNode = h("div", { class: "modal-body" });
    append(bodyNode, [body]);
    const modal = h("div", { class: "modal", role: "dialog", "aria-modal": "true" },
      h("div", { class: "modal-head" },
        h("h3", { text: title }),
        h("button", { class: "modal-close", "aria-label": "关闭", onclick: close, html: ICONS.x }),
      ),
      bodyNode,
      footer ? h("div", { class: "modal-foot" }, footer) : null,
    );
    const backdrop = h("div", { class: "modal-backdrop" }, modal);
    backdrop.addEventListener("click", (event) => { if (event.target === backdrop) close(); });
    document.addEventListener("keydown", onKey);
    root.append(backdrop);
    return close;
  }

  function confirmDialog(title, message, confirmText = "确认", danger = false) {
    return new Promise((resolve) => {
      let settled = false;
      let closeModal = null;
      const finish = (value) => {
        if (settled) return;
        settled = true;
        if (closeModal) closeModal();
        resolve(value);
      };
      const body = h("p", { class: "muted", text: message });
      const footer = h("div", { class: "row" },
        h("button", { class: "btn", onclick: () => finish(false) }, "取消"),
        h("button", { class: `btn ${danger ? "btn-danger" : "btn-primary"}`, onclick: () => finish(true) }, confirmText),
      );
      closeModal = openModal(title, body, footer, () => finish(false));
    });
  }

  async function copyText(text) {
    try {
      await navigator.clipboard.writeText(text);
      toast("已复制到剪贴板", "success", 1800);
    } catch {
      const area = h("textarea", { style: { position: "fixed", opacity: "0" } });
      area.value = text;
      document.body.append(area);
      area.select();
      try { document.execCommand("copy"); toast("已复制到剪贴板", "success", 1800); }
      catch { toast("复制失败，请手动选择", "error"); }
      area.remove();
    }
  }

  // ------------------------------------------------------------------
  // 页面骨架
  // ------------------------------------------------------------------
  function setHeader(title, subtitle) {
    $("#pageTitle").textContent = title;
    $("#pageSubtitle").textContent = subtitle || "";
    document.title = `${title} · VulnLens`;
  }

  function setNav(page) {
    document.querySelectorAll(".nav-item").forEach((item) => {
      item.classList.toggle("active", item.dataset.nav === page);
    });
  }

  function loadingPage() {
    return h("div", { class: "loading-page" },
      h("div", { class: "skeleton" }), h("div", { class: "skeleton" }), h("div", { class: "skeleton" }),
    );
  }

  function emptyState(title, text, action) {
    return h("div", { class: "empty" },
      h("div", { class: "empty-icon", html: ICONS.shield }),
      h("h3", { text: title }),
      h("p", { text: text }),
      action ? h("div", { class: "mt-12" }, action) : null,
    );
  }

  function errorState(message, retry) {
    return h("div", { class: "card card-pad" },
      h("div", { class: "row" },
        h("span", { class: "badge badge-red" }, "加载失败"),
        h("span", { class: "muted", text: message }),
        h("span", { class: "spacer" }),
        retry ? h("button", { class: "btn btn-sm", onclick: retry }, "重试") : null,
      ),
    );
  }

  // ------------------------------------------------------------------
  // 配置 / 状态
  // ------------------------------------------------------------------
  async function loadConfig() {
    try {
      state.config = await api("/api/config");
    } catch (err) {
      state.config = null;
      console.warn("config load failed", err);
    }
    updateEngineUI();
  }

  function updateEngineUI() {
    const dot = $("#engineDot");
    const text = $("#engineText");
    const meta = $("#engineMeta");
    const pill = $("#llmPill");
    const pillText = $("#llmPillText");
    const llm = state.config?.llm;
    if (!llm) {
      dot.className = "dot err";
      text.textContent = "服务不可用";
      meta.textContent = "无法读取配置";
      pillText.textContent = "连接异常";
      pill.querySelector(".dot").className = "dot err";
      return;
    }
    if (llm.configured) {
      dot.className = "dot ok";
      text.textContent = "LLM 深度分析";
      meta.textContent = `${llm.provider} · ${llm.model || "未命名模型"}`;
      pill.querySelector(".dot").className = "dot ok";
      pillText.textContent = llm.model || "LLM 已连接";
      pill.title = "点击测试大模型连接";
    } else {
      dot.className = "dot warn";
      text.textContent = "离线规则引擎";
      meta.textContent = "未配置 LLM_API_KEY，静态分析可用";
      pill.querySelector(".dot").className = "dot warn";
      pillText.textContent = "离线模式";
      pill.title = "未配置大模型，点击查看配置说明";
    }
  }

  async function testLlm() {
    const llm = state.config?.llm;
    if (!llm?.configured) {
      toast("未配置大模型：请在 .env 中设置 LLM_API_KEY 与 LLM_MODEL，然后重启服务。当前离线规则引擎仍可正常使用。", "info", 6500);
      return;
    }
    const pillText = $("#llmPillText");
    const old = pillText.textContent;
    pillText.textContent = "测试中…";
    try {
      const result = await api("/api/llm/test", { method: "POST" });
      toast(`大模型连接正常：${result.model || llm.model}，${result.latency_ms} ms`, "success", 3500);
    } catch (err) {
      toast(`大模型连接失败：${errorText(err)}`, "error", 6000);
    } finally {
      pillText.textContent = old;
    }
  }

  // ------------------------------------------------------------------
  // 总览
  // ------------------------------------------------------------------
  async function renderDashboard(token) {
    setHeader("总览", "基于大语言模型的 Web 代码漏洞智能检测与修复");
    setNav("dashboard");
    const view = $("#view");
    view.replaceChildren(loadingPage());
    try {
      const [stats, recent] = await Promise.all([
        api("/api/stats"),
        api("/api/scans?limit=6"),
      ]);
      if (token !== state.routeToken) return;
      drawDashboard(stats, recent.items || []);
    } catch (err) {
      if (token !== state.routeToken) return;
      view.replaceChildren(errorState(errorText(err), () => renderDashboard(state.routeToken)));
    }
  }

  function drawDashboard(stats, recent) {
    const view = $("#view");
    const sev = stats.by_severity || {};
    const highPlus = (sev.critical || 0) + (sev.high || 0);
    const llmOn = !!state.config?.llm?.configured;

    const hero = h("section", { class: "hero" },
      h("div", { class: "hero-inner" },
        h("div", null,
          h("h2", { text: "让每一行代码，都经得起攻击推演。" }),
          h("p", { text: "VulnLens 将 AST 污点分析、CWE 知识检索与大语言模型结合，对源码与 HTTP 请求包进行可解释的漏洞检测，并给出经过回归验证的修复补丁。" }),
          h("div", { class: "hero-actions" },
            h("a", { class: "btn btn-primary btn-lg", href: "#/new" }, icon("plus"), "发起一次扫描"),
            h("a", { class: "btn btn-lg", href: "#/history" }, "查看扫描记录"),
          ),
          h("div", { class: "kpis" },
            h("span", { class: "kpi" }, h("b", { text: String(state.config?.types?.length || 16) }), "类 CWE 漏洞"),
            h("span", { class: "kpi" }, h("b", { text: "5" }), "门语言深度分析"),
            h("span", { class: "kpi" }, h("b", { text: "4" }), "种输入方式"),
            h("span", { class: "kpi" }, h("b", { text: llmOn ? "LLM" : "离线" }), llmOn ? "混合检测" : "规则引擎"),
          ),
        ),
        h("div", { class: "hero-shield", html: ICONS.shieldLarge }),
      ),
    );

    const cards = h("div", { class: "stat-grid" },
      statCard("累计扫描", stats.total_scans || 0, `近 7 天新增 ${stats.scans_last_7d || 0} 次`, ""),
      statCard("发现问题", stats.total_findings || 0, `${stats.files_total || 0} 个文件已分析`, "stat-accent-blue"),
      statCard("高危及以上", highPlus, "严重 " + (sev.critical || 0) + " · 高危 " + (sev.high || 0), "stat-accent-critical"),
      statCard("已验证修复", stats.patched_files || 0, "补丁通过静态回归", "stat-accent-ok"),
    );

    const recentCard = h("section", { class: "card" },
      h("div", { class: "card-pad", style: { paddingBottom: "6px" } },
        h("div", { class: "section-head", style: { margin: "0 0 10px" } },
          h("div", null, h("h2", { text: "最近扫描" }), h("p", { text: "点击任务查看漏洞详情与修复建议" })),
          h("a", { class: "btn btn-sm btn-ghost", href: "#/history" }, "全部记录"),
        ),
      ),
      recent.length ? recentTable(recent) : emptyState("还没有扫描记录", "上传代码文件或粘贴 HTTP 请求包，开始第一次检测。",
        h("a", { class: "btn btn-primary btn-sm", href: "#/new" }, "新建扫描")),
    );

    const totalForBars = Math.max(1, stats.total_findings || 0);
    const bars = h("div", { class: "sev-bars" },
      ...[["critical", "严重"], ["high", "高危"], ["medium", "中危"], ["low", "低危"], ["info", "信息"]].map(([key, label]) =>
        h("div", { class: "sev-bar-row" },
          h("span", { text: label }),
          h("div", { class: "sev-bar-track" },
            h("div", { class: "sev-bar-fill fill-" + key, style: { width: Math.round(((sev[key] || 0) / totalForBars) * 100) + "%" } }),
          ),
          h("span", { class: "sev-bar-count", text: String(sev[key] || 0) }),
        ),
      ),
    );

    const typeCounts = stats.by_type || {};
    const typeEntries = state.config?.types || [];
    const chips = h("div", { class: "chips" },
      ...typeEntries.slice(0, 12).map((t) => {
        const count = typeCounts[t.key] || 0;
        return h("span", { class: "chip", title: t.cwe },
          h("span", { class: "dot", style: { background: count ? "#0d9488" : "#cbd5e1" } }),
          t.name, h("b", { text: String(count) }),
        );
      }),
    );

    const side = h("div", { class: "grid-2-even", style: { gridTemplateColumns: "1fr" } },
      h("section", { class: "card card-pad" },
        h("div", { class: "section-head", style: { margin: "0 0 8px" } },
          h("div", null, h("h2", { text: "风险分布" }), h("p", { text: "按风险等级统计的全部发现" })),
        ),
        bars,
      ),
      h("section", { class: "card card-pad" },
        h("div", { class: "section-head", style: { margin: "0 0 10px" } },
          h("div", null, h("h2", { text: "检测覆盖" }), h("p", { text: "数字为已发现问题数" })),
        ),
        chips,
        h("div", { class: "mt-12" },
          h("a", { class: "btn btn-sm btn-ghost", href: "#/help" }, "查看检测能力说明"),
        ),
      ),
    );

    const how = h("section", { class: "card card-pad", style: { marginTop: "16px" } },
      h("div", { class: "section-head", style: { margin: "0 0 14px" } },
        h("div", null, h("h2", { text: "工作方式" }), h("p", { text: "混合分析 + 证据校验 + 回归验证" })),
      ),
      h("div", { class: "grid-3", style: { display: "grid", gridTemplateColumns: "repeat(3, minmax(0,1fr))", gap: "14px" } },
        howStep("01", "解析输入", "文件、ZIP、代码片段或 HTTP 请求包，先做安全解包与语法/结构解析。"),
        howStep("02", "混合检测", "Python AST 污点 + 跨语言源汇分析 + CWE 知识检索 + LLM 语义研判。"),
        howStep("03", "校验与修复", "证据回定位、风险统一评级，模型生成补丁后做语法校验与静态回归。"),
      ),
    );

    view.replaceChildren(hero, cards, h("div", { class: "grid-2", style: { marginTop: "16px" } }, recentCard, side), how);
  }

  function statCard(label, value, foot, cls) {
    return h("section", { class: `card stat-card ${cls || ""}` },
      h("div", { class: "stat-label" }, label),
      h("div", { class: "stat-value", text: String(value) }),
      h("div", { class: "stat-foot", text: foot }),
    );
  }

  function howStep(no, title, text) {
    return h("div", { class: "how-step", style: { padding: "14px", border: "1px solid var(--line)", borderRadius: "12px", background: "#fbfcfe" } },
      h("div", { class: "badge badge-teal", text: no }),
      h("h3", { style: { margin: "9px 0 4px", fontSize: "13.5px" }, text: title }),
      h("p", { style: { margin: 0, fontSize: "12px", color: "var(--muted)", lineHeight: "1.6" }, text }),
    );
  }

  function recentTable(items) {
    return h("div", { class: "table-wrap" },
      h("table", { class: "table" },
        h("thead", null, h("tr", null,
          h("th", { text: "任务" }), h("th", { text: "输入" }), h("th", { text: "状态" }),
          h("th", { text: "问题" }), h("th", { text: "时间" }),
        )),
        h("tbody", null, ...items.map((scan) => h("tr", null,
          h("td", { class: "title-cell" }, h("a", { href: `#/scan/${scan.id}`, text: scan.title })),
          h("td", null, h("span", { class: "badge", text: INPUT_LABELS[scan.input_type] || scan.input_type })),
          h("td", null, statusNode(scan.status)),
          h("td", null, h("b", { text: String(scan.summary?.findings ?? "-") })),
          h("td", { class: "time", title: fmtDate(scan.created_at), text: timeAgo(scan.created_at) }),
        ))),
      ),
    );
  }

  // ------------------------------------------------------------------
  // 新建扫描
  // ------------------------------------------------------------------
  const CODE_SAMPLE = `from flask import Flask, request
import os, sqlite3

app = Flask(__name__)

@app.route("/user")
def user():
    uid = request.args.get("id")
    conn = sqlite3.connect("app.db")
    cur = conn.cursor()
    cur.execute(f"SELECT * FROM users WHERE id = {uid}")
    name = request.args.get("name")
    return f"<h1>Hello {name}</h1>"

@app.route("/ping")
def ping():
    host = request.args.get("host")
    os.system("ping -c 1 " + host)
    return "ok"
`;

  const HTTP_SAMPLE = `POST /api/login?next=https://evil.example.com HTTP/1.1
Host: demo.local
User-Agent: Mozilla/5.0 (Windows NT 10.0; Win64; x64)
Accept: application/json
Content-Type: application/json
Cookie: session=demo-session-id

{"username": "admin' OR 1=1--", "password": "demo-pass", "profile": {"avatar": "http://169.254.169.254/latest/meta-data/"}}
`;

  async function renderNew(token) {
    setHeader("新建扫描", "上传代码、压缩包或粘贴请求包，系统将自动完成检测与修复建议");
    setNav("new");
    const view = $("#view");
    state.newFiles = [];
    state.zipFile = null;
    state.newTab = "files";

    const panels = {
      files: buildFilesPanel(),
      zip: buildZipPanel(),
      code: buildCodePanel(),
      http: buildHttpPanel(),
    };

    const tabs = h("div", { class: "tabs", role: "tablist" });
    const tabDefs = [
      ["files", "上传文件", "upload"], ["zip", "上传压缩包", "archive"],
      ["code", "粘贴代码", "code"], ["http", "HTTP 请求包", "globe"],
    ];
    const tabButtons = tabDefs.map(([key, label, ico]) => {
      const btn = h("button", { class: "tab", type: "button", dataset: { tab: key } },
        icon(ico), label);
      btn.addEventListener("click", () => switchTab(key));
      tabs.append(btn);
      return btn;
    });

    function switchTab(key) {
      state.newTab = key;
      tabButtons.forEach((b) => b.classList.toggle("active", b.dataset.tab === key));
      Object.entries(panels).forEach(([k, node]) => node.classList.toggle("hidden", k !== key));
    }

    switchTab("files");

    const titleInput = h("input", { class: "input", type: "text", maxlength: "120", placeholder: "可选，例如：用户中心接口安全审计" });
    const optionLlm = checkbox("optLlm", "使用大模型深度分析", "未配置 API 时自动降级为离线规则引擎", true);
    const optionRepair = checkbox("optRepair", "生成自动修复补丁", "补丁经语法校验与静态回归，不自动写入源文件", true);
    const optionStrict = checkbox("optStrict", "严格证据校验", "丢弃无法在源码中定位的模型结论，降低幻觉", true);
    const optionRedact = checkbox("optRedact", "发送前遮盖密钥", "脱敏后再发送给外部模型，保留变量名与行号", true);

    const submitBtn = h("button", { class: "btn btn-primary btn-lg", type: "submit" }, icon("shield"), "开始安全扫描");

    const form = h("form", { class: "card form-card", onsubmit: async (event) => {
      event.preventDefault();
      await submitScan(submitBtn);
    } },
      h("div", { class: "field", style: { marginBottom: "16px" } },
        h("label", { for: "scanTitle", text: "任务名称（可选）" }), titleInput),
      tabs,
      ...Object.values(panels),
      h("div", { class: "divider" }),
      h("div", { class: "field" },
        h("label", { text: "分析选项" }),
        h("div", { class: "checkbox-grid" }, optionLlm.wrap, optionRepair.wrap, optionStrict.wrap, optionRedact.wrap),
      ),
      h("div", { class: "form-actions" },
        h("div", { class: "muted small" }, "提交后将在后台分析，通常数秒到数分钟；可离开页面稍后查看。"),
        submitBtn,
      ),
    );

    async function submitScan(button) {
      const tab = state.newTab;
      let hasInput = false;
      if (tab === "files") hasInput = state.newFiles.length > 0;
      else if (tab === "zip") hasInput = !!state.zipFile;
      else if (tab === "code") hasInput = !!panels.code.querySelector("textarea").value.trim();
      else hasInput = !!panels.http.querySelector("textarea").value.trim();
      if (!hasInput) {
        toast(tab === "files" ? "请先选择代码文件" : tab === "zip" ? "请选择 ZIP 压缩包" : tab === "code" ? "请粘贴代码" : "请粘贴 HTTP 请求包", "error");
        return;
      }
      const fd = new FormData();
      fd.append("input_type", tab);
      fd.append("title", titleInput.value.trim());
      fd.append("options", JSON.stringify({
        use_llm: optionLlm.input.checked,
        repair: optionRepair.input.checked,
        strict_grounding: optionStrict.input.checked,
        redact_secrets: optionRedact.input.checked,
      }));
      if (tab === "files") {
        for (const f of state.newFiles) fd.append("files", f, f.name);
      } else if (tab === "zip") {
        fd.append("archive", state.zipFile, state.zipFile.name);
      } else if (tab === "code") {
        fd.append("code", panels.code.querySelector("textarea").value);
        fd.append("language", panels.code.querySelector("select").value);
      } else {
        fd.append("http_raw", panels.http.querySelector("textarea").value);
      }
      button.disabled = true;
      const original = button.innerHTML;
      button.replaceChildren(h("span", { class: "spin" }), document.createTextNode("正在创建任务…"));
      try {
        const result = await api("/api/scans", { method: "POST", body: fd });
        toast(`任务已创建：${result.files} 个文件进入分析队列`, "success");
        location.hash = `#/scan/${result.id}`;
      } catch (err) {
        toast(errorText(err), "error", 6500);
        button.disabled = false;
        button.innerHTML = original;
      }
    }

    const side = h("div", { class: "stack", style: { display: "flex", flexDirection: "column", gap: "16px" } },
      h("section", { class: "card card-pad" },
        h("h2", { style: { margin: "0 0 6px", fontSize: "14px" }, text: "当前检测能力" }),
        h("p", { class: "muted small", style: { margin: "0 0 12px" }, text: "深度分析：Python / JavaScript / TypeScript / PHP / Java" }),
        h("div", { class: "chips" },
          ...["SQL 注入", "XSS", "命令执行", "代码注入", "路径遍历", "SSRF", "反序列化", "SSTI", "XXE", "硬编码密钥", "弱加密", "开放重定向"].map((x) => h("span", { class: "chip", text: x })),
        ),
      ),
      state.config?.llm?.configured
        ? h("section", { class: "card card-pad" },
          h("div", { class: "row" }, h("span", { class: "dot ok" }), h("b", { text: "LLM 已就绪" })),
          h("p", { class: "muted small", style: { margin: "8px 0 0" }, text: `模型：${state.config.llm.model}。代码会先做密钥遮盖再发送；不会执行被分析的代码。` }),
        )
        : h("section", { class: "card card-pad" },
          h("div", { class: "row" }, h("span", { class: "dot warn" }), h("b", { text: "当前为离线模式" })),
          h("p", { class: "muted small", style: { margin: "8px 0 8px" }, text: "未配置大模型 API，仍可使用 AST 污点与规则引擎完成检测；整文件自动修复不可用。" }),
          h("a", { class: "btn btn-sm", href: "#/help" }, "查看配置方法"),
        ),
      h("section", { class: "card card-pad" },
        h("div", { class: "security-note" }, icon("lock"),
          h("div", null,
            h("b", { text: "安全边界" }),
            h("div", { style: { marginTop: "2px" }, text: "系统只做静态/被动分析，不执行代码、不向目标发送请求。请仅用于已获授权的代码与请求包。" }),
          ),
        ),
      ),
    );

    view.replaceChildren(h("div", { class: "grid-2" }, form, side));
  }

  function checkbox(id, title, hint, checked) {
    const input = h("input", { type: "checkbox", id, checked });
    const wrap = h("label", { class: "check", for: id },
      input,
      h("span", null, h("b", { text: title }), h("small", { text: hint })),
    );
    return { wrap, input };
  }

  function dropzone(title, text, multiple, onFiles) {
    const input = h("input", { type: "file", class: "hidden", multiple });
    input.accept = ".py,.js,.mjs,.cjs,.jsx,.ts,.tsx,.php,.java,.jsp,.html,.htm,.vue,.xml,.yaml,.yml,.json,.env,.conf,.ini,.properties,.sql,.txt,.md,.go,.rb,.cs,.sh";
    const dz = h("div", { class: "dropzone", tabindex: "0", role: "button" },
      h("div", { class: "dz-icon", html: ICONS.upload }),
      h("h3", { text: title }),
      h("p", { text }),
      input,
    );
    const pick = () => input.click();
    dz.addEventListener("click", (event) => { if (event.target === input) return; pick(); });
    dz.addEventListener("keydown", (event) => { if (event.key === "Enter" || event.key === " ") { event.preventDefault(); pick(); } });
    dz.addEventListener("dragover", (event) => { event.preventDefault(); dz.classList.add("drag"); });
    dz.addEventListener("dragleave", () => dz.classList.remove("drag"));
    dz.addEventListener("drop", (event) => {
      event.preventDefault();
      dz.classList.remove("drag");
      const files = Array.from(event.dataTransfer.files || []);
      if (files.length) { input.files = event.dataTransfer.files; onFiles(files); }
    });
    input.addEventListener("change", () => onFiles(Array.from(input.files || [])));
    return { dz, input };
  }

  function buildFilesPanel() {
    const panel = h("div", { class: "tab-panel" });
    const list = h("div", { class: "file-list" });
    const { dz } = dropzone("拖拽代码文件到此处，或点击选择", "支持多文件；单文件不超过 1 MB，单次最多 20 个文件", true, (files) => {
      state.newFiles = files.slice(0, 20);
      drawList();
    });
    function drawList() {
      clear(list);
      state.newFiles.forEach((file, index) => {
        list.append(h("div", { class: "file-row" },
          h("span", { class: "badge", text: (file.name.split(".").pop() || "txt").toUpperCase() }),
          h("span", { class: "fname", text: file.name }),
          h("span", { class: "fsize", text: fmtBytes(file.size) }),
          h("button", { class: "remove", type: "button", title: "移除", onclick: () => { state.newFiles.splice(index, 1); drawList(); } }, "×"),
        ));
      });
    }
    panel.append(dz, list);
    return panel;
  }

  function buildZipPanel() {
    const panel = h("div", { class: "tab-panel" });
    const info = h("div", { class: "file-list" });
    const { dz } = dropzone("拖拽 ZIP 压缩包到此处，或点击选择", "自动过滤二进制、依赖目录；解压限制 10 MB / 50 个条目", false, (files) => {
      const file = files[0];
      if (!file) return;
      if (!/\.zip$/i.test(file.name)) { toast("请选择 .zip 压缩包", "error"); return; }
      state.zipFile = file;
      clear(info);
      info.append(h("div", { class: "file-row" },
        h("span", { class: "badge badge-blue", text: "ZIP" }),
        h("span", { class: "fname", text: file.name }),
        h("span", { class: "fsize", text: fmtBytes(file.size) }),
        h("button", { class: "remove", type: "button", onclick: () => { state.zipFile = null; clear(info); } }, "×"),
      ));
    });
    panel.append(dz, info);
    return panel;
  }

  function buildCodePanel() {
    const panel = h("div", { class: "tab-panel" });
    const select = h("select", { class: "select" },
      h("option", { value: "auto", text: "自动识别语言" }),
      h("option", { value: "python", text: "Python" }),
      h("option", { value: "javascript", text: "JavaScript" }),
      h("option", { value: "typescript", text: "TypeScript" }),
      h("option", { value: "php", text: "PHP" }),
      h("option", { value: "java", text: "Java" }),
      h("option", { value: "template", text: "HTML / 模板" }),
    );
    const area = h("textarea", { class: "textarea code-input", spellcheck: "false", placeholder: "// 粘贴需要检测的代码片段…" });
    const counter = h("span", { class: "counter", text: "0 行 · 0 字符" });
    area.addEventListener("input", () => {
      const lines = area.value ? area.value.split("\n").length : 0;
      counter.textContent = `${lines} 行 · ${area.value.length} 字符`;
    });
    const sample = h("button", { class: "btn btn-sm btn-ghost", type: "button", onclick: () => {
      area.value = CODE_SAMPLE; area.dispatchEvent(new Event("input"));
    } }, "填入漏洞示例");
    panel.append(
      h("div", { class: "row", style: { marginBottom: "10px" } },
        h("div", { class: "field", style: { width: "220px" } }, h("label", { text: "语言" }), select),
        h("span", { class: "spacer" }), sample,
      ),
      h("div", { class: "field" }, h("label", { text: "代码内容" }), area, counter),
    );
    return panel;
  }

  function buildHttpPanel() {
    const panel = h("div", { class: "tab-panel" });
    const area = h("textarea", { class: "textarea code-input", spellcheck: "false", placeholder: "POST /login HTTP/1.1\nHost: example.com\nContent-Type: application/json\n\n{\"username\":\"admin\"}" });
    const sample = h("button", { class: "btn btn-sm btn-ghost", type: "button", onclick: () => { area.value = HTTP_SAMPLE; } }, "填入示例请求");
    panel.append(
      h("div", { class: "row", style: { marginBottom: "10px" } },
        h("span", { class: "muted small", text: "支持 Raw HTTP 请求（Burp/ZAP 复制）" }),
        h("span", { class: "spacer" }), sample,
      ),
      h("div", { class: "field" }, h("label", { text: "请求包内容" }), area),
      h("div", { class: "security-note", style: { marginTop: "12px" } }, icon("lock"),
        h("div", null, "仅做被动研判，不会向 Host 发送任何请求。请求中的 Cookie / Authorization 在发送给模型前会打码；结果中的“注入面”需要另行在授权范围内验证。")),
    );
    return panel;
  }

  // ------------------------------------------------------------------
  // 历史记录
  // ------------------------------------------------------------------
  async function renderHistory(token) {
    setHeader("扫描记录", "所有任务的检测结果与修复状态");
    setNav("history");
    const view = $("#view");
    const content = h("div");
    const toolbar = h("div", { class: "history-toolbar" },
      h("input", { class: "input", type: "search", placeholder: "搜索任务名称或 ID…", value: state.history.q }),
      h("select", { class: "select" },
        h("option", { value: "", text: "全部状态" }),
        ...Object.entries(STATUS_LABELS).map(([k, v]) => h("option", { value: k, text: v, selected: state.history.status === k })),
      ),
      h("span", { class: "spacer" }),
      h("button", { class: "btn", type: "button", onclick: () => load() }, icon("refresh"), "刷新"),
      h("a", { class: "btn btn-primary", href: "#/new" }, icon("plus"), "新建扫描"),
    );
    const [search, statusSelect] = toolbar.querySelectorAll("input, select");
    let requestSeq = 0;
    const load = async () => {
      const seq = ++requestSeq;
      content.replaceChildren(loadingPage());
      try {
        const params = new URLSearchParams({ limit: String(state.history.limit), offset: String(state.history.offset) });
        if (state.history.q) params.set("q", state.history.q);
        if (state.history.status) params.set("status", state.history.status);
        const data = await api(`/api/scans?${params.toString()}`);
        if (token !== state.routeToken || seq !== requestSeq) return;
        state.history.total = data.total || 0;
        const items = data.items || [];
        const table = items.length ? historyTable(items, load) : emptyState(
          state.history.q || state.history.status ? "没有匹配的扫描" : "还没有扫描记录",
          state.history.q || state.history.status ? "调整筛选条件后重试。" : "发起第一次扫描，结果会自动保存在本地。",
          h("a", { class: "btn btn-primary btn-sm", href: "#/new" }, "新建扫描"),
        );
        const pages = Math.max(1, Math.ceil(state.history.total / state.history.limit));
        const current = Math.floor(state.history.offset / state.history.limit) + 1;
        const pager = h("div", { class: "pagination" },
          h("span", { class: "page-info", text: `共 ${state.history.total} 条 · 第 ${current} / ${pages} 页` }),
          h("button", { class: "btn btn-sm", disabled: state.history.offset <= 0, onclick: () => { state.history.offset = Math.max(0, state.history.offset - state.history.limit); load(); } }, "上一页"),
          h("button", { class: "btn btn-sm", disabled: current >= pages, onclick: () => { state.history.offset += state.history.limit; load(); } }, "下一页"),
        );
        content.replaceChildren(h("div", { class: "card" }, table), pager);
      } catch (err) {
        if (token !== state.routeToken || seq !== requestSeq) return;
        content.replaceChildren(errorState(errorText(err), load));
      }
    };
    const doSearch = debounce(() => {
      state.history.q = search.value.trim();
      state.history.offset = 0;
      load();
    }, 350);
    search.addEventListener("input", doSearch);
    statusSelect.addEventListener("change", () => {
      state.history.status = statusSelect.value;
      state.history.offset = 0;
      load();
    });
    view.replaceChildren(toolbar, content);
    await load();
  }

  function historyTable(items, reload) {
    return h("div", { class: "table-wrap" },
      h("table", { class: "table" },
        h("thead", null, h("tr", null,
          h("th", { text: "任务" }), h("th", { text: "输入" }), h("th", { text: "状态" }),
          h("th", { text: "问题" }), h("th", { text: "耗时" }), h("th", { text: "创建时间" }), h("th", null),
        )),
        h("tbody", null, ...items.map((scan) => h("tr", null,
          h("td", { class: "title-cell" },
            h("a", { href: `#/scan/${scan.id}`, text: scan.title }),
            h("div", { style: { fontSize: "11px", color: "var(--muted)", marginTop: "2px" }, text: scan.id.slice(0, 10) }),
          ),
          h("td", null, h("span", { class: "badge", text: INPUT_LABELS[scan.input_type] || scan.input_type })),
          h("td", null, statusNode(scan.status)),
          h("td", null, h("b", { text: String(scan.summary?.findings ?? "-") })),
          h("td", { class: "time", text: fmtDuration(scan.duration_ms) }),
          h("td", { class: "time", title: fmtDate(scan.created_at), text: timeAgo(scan.created_at) }),
          h("td", null, h("div", { class: "row-actions" },
            h("a", { class: "btn btn-sm btn-ghost", href: `#/scan/${scan.id}` }, "查看"),
            h("button", {
              class: "btn btn-sm btn-ghost", type: "button", title: "删除",
              onclick: async () => {
                const ok = await confirmDialog("删除扫描记录", `确定删除「${scan.title}」及其所有结果？该操作不可恢复。`, "删除", true);
                if (!ok) return;
                try { await api(`/api/scans/${scan.id}`, { method: "DELETE" }); toast("已删除", "success"); reload(); }
                catch (err) { toast(errorText(err), "error"); }
              },
            }, "删除"),
          )),
        ))),
      ),
    );
  }

  // ------------------------------------------------------------------
  // 扫描详情
  // ------------------------------------------------------------------
  async function renderScan(scanId, token) {
    setHeader("扫描详情", "漏洞证据、风险评级与修复建议");
    setNav("history");
    if (!/^[a-f0-9]{32}$/.test(scanId || "")) {
      $("#view").replaceChildren(errorState("无效的任务 ID", () => { location.hash = "#/history"; }));
      return;
    }
    if (state.scanFilterId !== scanId) {
      state.scanFilterId = scanId;
      state.scanFilter = { severity: "all", q: "" };
    }
    $("#view").replaceChildren(loadingPage());
    try {
      const scan = await api(`/api/scans/${scanId}`);
      if (token !== state.routeToken) return;
      drawScan(scan, token);
    } catch (err) {
      if (token !== state.routeToken) return;
      $("#view").replaceChildren(errorState(errorText(err), () => renderScan(scanId, state.routeToken)));
    }
  }

  function scheduleRefresh(scan, token) {
    clearTimeout(state.pollTimer);
    if (scan.status === "queued" || scan.status === "running") {
      state.pollTimer = setTimeout(async () => {
        if (token !== state.routeToken) return;
        const y = window.scrollY;
        try {
          const fresh = await api(`/api/scans/${scan.id}`);
          if (token !== state.routeToken) return;
          drawScan(fresh, token);
          requestAnimationFrame(() => window.scrollTo(0, y));
        } catch (err) {
          console.warn("poll failed", err);
          state.pollTimer = setTimeout(() => scheduleRefresh(scan, token), 3000);
        }
      }, 1200);
    }
  }

  function drawScan(scan, token) {
    const view = $("#view");
    const summary = scan.summary || {};
    const sev = summary.by_severity || {};
    clearTimeout(state.pollTimer);
    setHeader(scan.title, `${INPUT_LABELS[scan.input_type] || scan.input_type} · ${fmtDate(scan.created_at)}`);

    const head = h("section", { class: "card detail-head" },
      h("div", { class: "detail-title" },
        h("div", { class: "row wrap" }, statusNode(scan.status), h("span", { class: "badge", text: INPUT_LABELS[scan.input_type] || scan.input_type })),
        h("h2", { text: scan.title }),
        h("div", { class: "detail-meta" },
          h("span", null, "任务 ", h("code", { class: "mono", text: scan.id.slice(0, 12) })),
          h("span", { text: `创建 ${fmtDate(scan.created_at)}` }),
          h("span", { text: `耗时 ${fmtDuration(scan.duration_ms)}` }),
          h("span", { text: summary.engine === "hybrid" ? `混合引擎 · ${summary.model || "LLM"}` : "静态规则引擎" }),
          h("span", { text: `${summary.analyzed_files || 0} 个文件` }),
          summary.llm_used ? h("span", { text: `${summary.llm_calls || 0} 次 LLM · ${(summary.prompt_tokens || 0) + (summary.completion_tokens || 0)} tokens` }) : null,
        ),
      ),
      h("div", { class: "detail-actions" },
        h("a", { class: "btn btn-sm", href: `/api/scans/${scan.id}/report?format=md`, download: `vulnlens-${scan.id.slice(0, 10)}.md` }, icon("download"), "Markdown"),
        h("a", { class: "btn btn-sm", href: `/api/scans/${scan.id}/report?format=sarif`, download: `vulnlens-${scan.id.slice(0, 10)}.sarif` }, "SARIF"),
        h("a", { class: "btn btn-sm", href: `/api/scans/${scan.id}/report?format=json`, download: `vulnlens-${scan.id.slice(0, 10)}.json` }, "JSON"),
        h("button", {
          class: "btn btn-sm btn-danger", type: "button", disabled: scan.status === "running" || scan.status === "queued",
          onclick: async () => {
            const ok = await confirmDialog("删除扫描", "确定删除该扫描及其全部结果？", "删除", true);
            if (!ok) return;
            try { await api(`/api/scans/${scan.id}`, { method: "DELETE" }); toast("已删除", "success"); location.hash = "#/history"; }
            catch (err) { toast(errorText(err), "error"); }
          },
        }, icon("trash"), "删除"),
      ),
    );

    const nodes = [head];

    if (scan.status === "queued" || scan.status === "running") {
      nodes.push(h("section", { class: "card progress-card", style: { marginTop: "12px" } },
        h("div", { class: "progress-head" },
          h("span", { text: scan.stage || "分析中…" }),
          h("b", { text: `${scan.progress || 0}%` }),
        ),
        h("div", { class: "progress-track" }, h("div", { class: "progress-fill", style: { width: `${Math.max(3, scan.progress || 0)}%` } })),
        h("div", { class: "muted small", style: { marginTop: "8px" }, text: "可以离开此页面，任务会在后台继续；稍后从扫描记录进入即可查看结果。" }),
      ));
    }

    if (scan.status === "failed" || scan.error) {
      nodes.push(h("section", { class: "card card-pad", style: { marginTop: "12px", borderColor: "#fecaca", background: "#fff7f7" } },
        h("div", { class: "row" }, icon("alert"), h("b", { class: "text-critical", text: scan.status === "failed" ? "扫描失败" : "部分内容未完成" })),
        h("p", { class: "small", style: { margin: "6px 0 0", color: "#7f1d1d" }, text: scan.error || "请重新提交任务。" }),
      ));
    }

    nodes.push(h("div", { class: "mini-stats" },
      miniStat(summary.findings ?? scan.findings.length, "问题总数", ""),
      miniStat(sev.critical || 0, "严重", "c-critical"),
      miniStat(sev.high || 0, "高危", "c-high"),
      miniStat(sev.medium || 0, "中危", "c-medium"),
      miniStat(sev.low || 0, "低危", ""),
      miniStat(`${summary.patched_files || 0}/${summary.files || scan.files.length}`, "已验证修复", "c-ok"),
    ));

    if (summary.request) nodes.push(httpCard(summary));
    if (summary.notes?.length) nodes.push(notesCard(summary.notes));

    const findingsSection = buildFindingsSection(scan);
    nodes.push(findingsSection.wrapper);

    if (scan.events?.length) nodes.push(eventsCard(scan.events));

    view.replaceChildren(...nodes);
    scheduleRefresh(scan, token);
  }

  function miniStat(value, label, cls) {
    return h("div", { class: `mini-stat ${cls || ""}` },
      h("div", { class: "n", text: String(value) }),
      h("div", { class: "l", text: label }),
    );
  }

  function httpCard(summary) {
    const req = summary.request;
    const points = summary.http_points || [];
    return h("section", { class: "card card-pad", style: { marginTop: "12px" } },
      h("div", { class: "section-head", style: { margin: "0 0 10px" } },
        h("div", null, h("h2", { text: "HTTP 请求研判" }), h("p", { text: "仅做被动分析，未向目标发送任何请求" })),
      ),
      h("div", { class: "kv-grid" },
        kv("请求方法", req.method || "-"),
        kv("目标", req.target || "-"),
        kv("Host", req.host || "-"),
        kv("请求体类型", req.body_type || "-"),
      ),
      points.length ? h("div", { class: "table-wrap", style: { marginTop: "14px" } },
        h("table", { class: "table http-table" },
          h("thead", null, h("tr", null, h("th", { text: "位置" }), h("th", { text: "参数" }), h("th", { text: "值（敏感字段已打码）" }), h("th", { text: "行号" }))),
          h("tbody", null, ...points.slice(0, 30).map((p) => h("tr", null,
            h("td", null, h("span", { class: "badge", text: p.location })),
            h("td", { class: "mono", text: p.name }),
            h("td", null, h("span", { class: "point-value", title: p.value, text: p.value || "（空）" })),
            h("td", { class: "time", text: String(p.line) }),
          ))),
        ),
      ) : null,
      summary.injection_surfaces?.length ? h("div", { style: { marginTop: "12px" } },
        h("div", { class: "muted small", style: { marginBottom: "6px" }, text: "参数名线索（低置信度）" }),
        h("div", { class: "chips" }, ...summary.injection_surfaces.map((s) =>
          h("span", { class: "chip", title: s.reason }, h("span", { class: "dot", style: { background: "#f59e0b" } }), `${s.name} → ${s.suspected_name}`))),
      ) : null,
    );
  }

  function kv(k, v) {
    return h("div", { class: "kv" }, h("span", { class: "k", text: k }), h("span", { class: "v", text: String(v) }));
  }

  function notesCard(notes) {
    return h("section", { class: "card card-pad", style: { marginTop: "12px" } },
      h("h2", { style: { margin: "0 0 8px", fontSize: "14px" }, text: "说明与限制" }),
      h("ul", { class: "notes-list" }, ...notes.map((n) => h("li", { text: n }))),
    );
  }

  function eventsCard(events) {
    const ordered = [...events].reverse();
    return h("section", { class: "card card-pad", style: { marginTop: "12px" } },
      h("details", null,
        h("summary", { style: { cursor: "pointer", fontWeight: "600", fontSize: "13px" }, text: `分析日志（${events.length}）` }),
        h("div", { class: "timeline", style: { marginTop: "10px" } },
          ...ordered.map((e) => h("div", { class: `timeline-item ${e.level === "error" ? "error" : e.level === "warning" ? "warn" : ""}` },
            h("span", { class: "timeline-dot" }),
            h("div", { class: "timeline-body" }, h("span", { text: e.message }), h("span", { class: "timeline-time", text: fmtDate(e.ts) })),
          )),
        ),
      ),
    );
  }

  function buildFindingsSection(scan) {
    const wrapper = h("div", { style: { marginTop: "20px" } });
    const count = h("span", { class: "filter-count" });
    const root = h("div");
    const severitySelect = h("select", { class: "select" },
      h("option", { value: "all", text: "全部等级" }),
      ...[["critical", "严重"], ["high", "高危"], ["medium", "中危"], ["low", "低危"], ["info", "信息"]].map(([k, v]) =>
        h("option", { value: k, text: v, selected: state.scanFilter.severity === k })),
    );
    const search = h("input", { class: "input grow", type: "search", placeholder: "搜索标题、CWE、代码证据…", value: state.scanFilter.q });
    const redraw = () => {
      const items = filterFindings(scan.findings || [], state.scanFilter);
      count.textContent = `${items.length} / ${(scan.findings || []).length} 条`;
      root.replaceChildren(...buildFindings(scan, items));
    };
    severitySelect.addEventListener("change", () => { state.scanFilter.severity = severitySelect.value; redraw(); });
    search.addEventListener("input", debounce(() => { state.scanFilter.q = search.value.trim(); redraw(); }, 220));
    const bar = h("div", { class: "filter-bar" }, severitySelect, search, count);
    const head = h("div", { class: "section-head" },
      h("div", null, h("h2", { text: "漏洞详情" }), h("p", { text: "按严重程度排序；展开可查看代码证据与修复建议" })),
    );
    wrapper.append(head, bar, root);
    redraw();
    return { wrapper, root };
  }

  function filterFindings(findings, filter) {
    const q = (filter.q || "").toLowerCase();
    return findings.filter((f) => {
      if (filter.severity !== "all" && f.severity !== filter.severity) return false;
      if (!q) return true;
      return [f.title, f.description, f.evidence, f.type, f.cwe, f.meta?.parameter].join(" ").toLowerCase().includes(q);
    });
  }

  function buildFindings(scan, items) {
    if (!(scan.findings || []).length) {
      return [emptyState(scan.status === "running" ? "正在分析…" : "未发现明确漏洞",
        scan.status === "running" ? "已完成的文件会逐步显示结果。" : "本次扫描未命中任何规则或模型结论。该结果不构成安全保证，建议结合人工审计。")];
    }
    if (!items.length) {
      return [emptyState("没有匹配的漏洞", "调整筛选条件或清空搜索词。")];
    }
    const byFile = new Map();
    for (const file of scan.files || []) byFile.set(file.id, { file, items: [] });
    for (const f of items) {
      if (!byFile.has(f.file_id)) byFile.set(f.file_id, { file: { id: f.file_id, path: "未知文件", language: "-" }, items: [] });
      byFile.get(f.file_id).items.push(f);
    }
    const groups = [];
    for (const { file, items: fileItems } of byFile.values()) {
      if (!fileItems.length) continue;
      groups.push(fileGroup(scan, file, fileItems));
    }
    const scannedWithFindings = new Set(items.map((f) => f.file_id));
    const quiet = (scan.files || []).filter((f) => !scannedWithFindings.has(f.id));
    if (quiet.length) {
      groups.push(h("div", { class: "muted small", style: { padding: "4px 2px" }, text: `其余 ${quiet.length} 个文件未发现匹配的问题。` }));
    }
    return groups;
  }

  function fileGroup(scan, file, items) {
    const verify = file.verify_status || "not_run";
    const isHttp = scan.input_type === "http";
    const meta = h("div", { class: "fmeta" },
      `${file.language || "-"} · ${fmtBytes(file.size)} · ${items.length} 个问题`,
    );
    const actions = h("div", { class: "actions" },
      h("button", { class: "btn btn-sm", type: "button", onclick: () => openCodeViewer(scan, file) }, icon("code"), "源码"),
      isHttp ? null : h("button", { class: "btn btn-sm", type: "button", onclick: () => openPatch(scan, file) }, icon("spark"), "修复补丁"),
    );
    const head = h("div", { class: "file-group-head" },
      h("div", { class: "file-icon", html: ICONS.file }),
      h("div", null, h("div", { class: "fpath", text: file.path }), meta),
      h("div", { class: "row", style: { gap: "6px" } }, isHttp ? h("span", { class: "badge badge-blue", text: "被动研判" }) : verifyBadge(verify)),
      actions,
    );
    return h("section", { class: "card file-group" }, head, h("div", null, ...items.map((f) => findingCard(scan, f))));
  }

  function findingCard(scan, f) {
    const sev = SEV_LABELS[f.severity] ? f.severity : "info";
    const meta = f.meta || {};
    const body = h("div", { class: "finding-body" });
    if (f.description) body.append(h("div", { class: "finding-block" }, h("span", { class: "label", text: "成因与可利用性" }), h("span", { text: f.description })));
    if (f.impact) body.append(h("div", { class: "finding-block" }, h("span", { class: "label", text: "影响" }), h("span", { text: f.impact })));
    if (f.remediation) body.append(h("div", { class: "finding-block" }, h("span", { class: "label", text: "修复建议" }), h("span", { text: f.remediation })));
    if (meta.location || meta.parameter) {
      body.append(h("div", { class: "finding-block" },
        h("span", { class: "label", text: "请求位置" }),
        h("span", { text: `${meta.location || "-"} · 参数 ${meta.parameter || "-"}${meta.verification ? " · " + meta.verification : ""}` }),
      ));
    }
    if (f.evidence) {
      body.append(h("div", null,
        h("div", { class: "label", style: { fontSize: "11px", color: "var(--muted)", fontWeight: 700, marginBottom: "5px" }, text: `代码证据（第 ${f.line_start} 行起）` }),
        codeBox(f.evidence, f.line_start, [f.line_start]),
      ));
    }
    if (f.fix_snippet) {
      body.append(h("details", { class: "fix-details" },
        h("summary", { text: "安全写法参考" }),
        h("div", { style: { padding: "0" } }, codeBox(f.fix_snippet, 1, [])),
      ));
    }
    return h("article", { class: `finding sev-border-${sev}` },
      h("div", { class: "finding-head" },
        sevBadge(f.severity),
        h("h3", { class: "finding-title", text: f.title }),
        h("span", { class: "badge", text: `风险 ${Number(f.score || 0).toFixed(1)}` }),
      ),
      h("div", { class: "finding-meta" },
        h("span", { class: "badge badge-outline", text: typeName(f.type) }),
        h("span", { class: "mono", text: f.cwe }),
        h("span", { text: f.line_start === f.line_end ? `第 ${f.line_start} 行` : `第 ${f.line_start}-${f.line_end} 行` }),
        h("span", { text: `置信度 ${Number(f.confidence || 0).toFixed(2)}` }),
        h("span", { class: "badge", text: sourceLabel(f.source) }),
        (f.source === "llm" && f.grounded === false) ? h("span", { class: "badge badge-amber", text: "证据未定位" }) : null,
      ),
      body,
    );
  }

  function codeBox(text, startLine = 1, highlight = []) {
    const box = h("div", { class: "code-box" });
    const lines = String(text).split("\n");
    const hits = new Set(highlight || []);
    lines.forEach((line, index) => {
      const no = startLine + index;
      box.append(h("div", { class: "code-line" + (hits.has(no) ? " hit" : "") },
        h("span", { class: "ln", text: String(no) }),
        h("span", { class: "ct", text: line.length ? line : " " }),
      ));
    });
    return box;
  }

  function diffBox(diff) {
    const box = h("div", { class: "diff-box" });
    for (const line of String(diff || "").split("\n")) {
      let cls = "";
      if (line.startsWith("@@")) cls = "diff-hunk";
      else if (line.startsWith("+") && !line.startsWith("+++")) cls = "diff-add";
      else if (line.startsWith("-") && !line.startsWith("---")) cls = "diff-del";
      box.append(h("div", { class: `diff-line ${cls}`, text: line.length ? line : " " }));
    }
    return box;
  }

  async function openCodeViewer(scan, file) {
    let data;
    try { data = await api(`/api/scans/${scan.id}/files/${file.id}`); }
    catch (err) { toast(errorText(err), "error"); return; }
    const findings = (scan.findings || []).filter((f) => f.file_id === file.id);
    const hits = [];
    for (const f of findings) for (let i = f.line_start; i <= Math.min(f.line_end, f.line_start + 80); i++) hits.push(i);
    const lines = String(data.content || "").split("\n");
    const capped = lines.slice(0, 4000);
    const body = h("div", null,
      h("div", { class: "row wrap", style: { marginBottom: "10px" } },
        h("span", { class: "badge", text: data.language || file.language || "-" }),
        h("span", { class: "muted small", text: `${lines.length} 行 · ${fmtBytes(data.size)}` }),
        findings.length ? h("span", { class: "badge badge-red", text: `${findings.length} 处标记` }) : null,
        h("span", { class: "spacer" }),
        h("button", { class: "btn btn-sm", type: "button", onclick: () => copyText(data.content || "") }, icon("copy"), "复制全文"),
      ),
      codeBox(capped.join("\n"), 1, hits),
      lines.length > capped.length ? h("div", { class: "code-note", text: `文件较大，仅显示前 ${capped.length} 行；完整内容请下载原文件。` }) : null,
    );
    openModal(file.path, body, h("div", { class: "row" },
      h("a", { class: "btn btn-sm", href: `/api/scans/${scan.id}/files/${file.id}/download?kind=original`, download: file.path.split("/").pop() }, icon("download"), "下载原文件"),
      h("button", { class: "btn btn-sm btn-primary", onclick: () => copyText(data.content || "") }, "复制代码"),
    ));
  }

  async function openPatch(scan, file) {
    let data;
    try { data = await api(`/api/scans/${scan.id}/files/${file.id}`); }
    catch (err) { toast(errorText(err), "error"); return; }
    const verify = data.verify_status || "not_run";
    const body = h("div", null,
      h("div", { class: "row wrap", style: { marginBottom: "10px" } },
        verifyBadge(verify),
        h("span", { class: "badge", text: `语法校验：${data.syntax_status || "not_run"}` }),
        h("span", { class: "muted small", text: data.verify_note || "" }),
      ),
      data.patch_explanation ? h("p", { class: "patch-explain", text: data.patch_explanation }) : null,
      data.patched_content
        ? h("div", null,
          h("div", { class: "label", style: { fontSize: "11px", color: "var(--muted)", fontWeight: 700, marginBottom: "5px" }, text: "统一差异（unified diff）" }),
          diffBox(data.patch_diff || "（无差异文本）"),
        )
        : h("div", { class: "empty" },
          h("h3", { text: "未生成修复补丁" }),
          h("p", { text: "离线模式、模型不可用，或该文件超过自动修复上限时不会生成整文件补丁。可参考每条漏洞的修复建议手动修改。" }),
        ),
    );
    const footer = h("div", { class: "row" },
      data.patched_content ? h("a", { class: "btn btn-sm btn-primary", href: `/api/scans/${scan.id}/files/${file.id}/download?kind=patched`, download: `fixed_${file.path.split("/").pop()}` }, icon("download"), "下载修复后文件") : null,
      data.patched_content ? h("button", { class: "btn btn-sm", onclick: () => copyText(data.patched_content || "") }, "复制修复代码") : null,
    );
    openModal(`修复补丁 · ${file.path}`, body, footer);
  }

  // ------------------------------------------------------------------
  // 使用说明
  // ------------------------------------------------------------------
  function renderHelp(token) {
    setHeader("使用说明", "配置、输入方式、结果解读与安全边界");
    setNav("help");
    const llmOn = !!state.config?.llm?.configured;
    const pre = (text) => h("pre", { text });
    const page = h("div", { class: "doc", style: { maxWidth: "980px" } },
      h("section", { class: "card card-pad" },
        h("h2", { style: { marginTop: 0 }, text: "快速开始" }),
        h("p", { text: "VulnLens 是本地部署的 Web 代码安全审计系统。它不会执行被分析的代码，也不会主动向目标发送请求。" }),
        pre("python -m pip install -r requirements.txt\ncopy .env.example .env\n# 编辑 .env，填入 LLM_API_KEY / LLM_BASE_URL / LLM_MODEL\npython run.py\n# 浏览器打开 http://127.0.0.1:8000"),
        h("p", { class: "muted small", text: `当前状态：${llmOn ? "LLM 已配置，将启用混合分析" : "未配置 LLM，处于离线规则模式（仍可使用全部静态检测）"}。` }),
        h("div", { class: "callout", text: "首次运行会自动创建 data/vulnlens.db 与日志目录。默认仅监听 127.0.0.1，请勿直接暴露到公网。" }),
      ),
      h("section", { class: "card card-pad mt-16" },
        h("h2", { style: { marginTop: 0 }, text: "四种输入方式" }),
        h("ul", null,
          h("li", null, h("b", { text: "代码文件：" }), "支持 .py/.js/.ts/.php/.java/.html/.xml/.yaml/.env 等文本源码，单文件 ≤1 MB，单次 ≤20 个。"),
          h("li", null, h("b", { text: "ZIP 压缩包：" }), "自动跳过依赖目录（node_modules/.git 等），防御 zip slip、符号链接与压缩炸弹。"),
          h("li", null, h("b", { text: "代码片段：" }), "直接粘贴，适合快速验证；可选择语言或自动识别。"),
          h("li", null, h("b", { text: "HTTP 请求包：" }), "从 Burp Suite / ZAP 复制 Raw 请求，系统解析 Query、Body、Cookie、Header 中的注入面并匹配攻击载荷。仅做被动研判。"),
        ),
      ),
      h("section", { class: "card card-pad mt-16" },
        h("h2", { style: { marginTop: 0 }, text: "结果怎么看" }),
        h("ul", null,
          h("li", null, h("b", { text: "风险等级：" }), "由类型基础分、证据置信度与上下文统一计算（0–10，参考 CVSS 区间，不等同官方评分）。"),
          h("li", null, h("b", { text: "来源：" }), "规则引擎 / 污点分析 / LLM 推理 / 静态+LLM 融合；融合结果通常置信度更高。"),
          h("li", null, h("b", { text: "证据定位：" }), "LLM 结论的 evidence 必须能在源码中定位；严格模式下无法定位的结论会被丢弃。"),
          h("li", null, h("b", { text: "修复状态：" }), "已通过 = 语法校验通过且静态回归不再命中；待确认 = 语法通过但静态引擎无法验证；未通过 = 仍命中或语法错误。"),
        ),
      ),
      h("section", { class: "card card-pad mt-16" },
        h("h2", { style: { marginTop: 0 }, text: "安全边界与数据处理" }),
        h("ul", null,
          h("li", { text: "只做授权范围内的代码审计与请求包研判；不执行代码，不向目标发送测试流量。" }),
          h("li", { text: "发送给外部模型前默认遮盖密钥字面量；HTTP 请求中的 Authorization/Cookie/password 字段会打码。" }),
          h("li", { text: "源码中可能包含针对 LLM 的提示注入文本，系统将其视为普通数据，并通过结构化输出与证据校验约束模型。" }),
          h("li", { text: "扫描结果保存在本地 SQLite，默认保留 30 天；可在 .env 中调整 SCAN_RETENTION_DAYS。" }),
          h("li", { text: "系统不提供主动验证/利用能力；HTTP 请求包中的“注入面”需要在授权范围内自行回放确认。" }),
        ),
      ),
      h("section", { class: "card card-pad mt-16" },
        h("h2", { style: { marginTop: 0 }, text: "常见问题" }),
        h("h3", { text: "没有 API Key 能用吗？" }),
        h("p", { text: "可以。AST 污点、跨语言规则与知识库修复建议在离线模式全部可用；LLM 深度语义分析与整文件自动修复需要配置模型。" }),
        h("h3", { text: "支持哪些模型？" }),
        h("p", { text: "任何 OpenAI 兼容 /chat/completions 接口（DeepSeek、Qwen、Kimi、智谱、SiliconFlow、vLLM、Ollama），或 Anthropic 原生接口。修改 .env 中 LLM_PROVIDER / LLM_BASE_URL / LLM_MODEL 即可。" }),
        h("h3", { text: "为什么 HTTP 请求包的结果置信度较低？" }),
        h("p", { text: "单个请求包只能说明“请求中包含可疑载荷/参数”，不能证明服务端存在漏洞。系统会明确区分“载荷命中”和“可疑注入面”，后者需要结合响应或日志验证。" }),
        h("h3", { text: "自动修复会直接改我的文件吗？" }),
        h("p", { text: "不会。补丁只保存在数据库中，供预览和下载；必须人工审阅后自行替换源文件。" }),
      ),
      h("section", { class: "card card-pad mt-16" },
        h("h2", { style: { marginTop: 0 }, text: "主要 API" }),
        h("div", { class: "table-wrap" },
          h("table", { class: "table endpoint-table" },
            h("thead", null, h("tr", null, h("th", { text: "方法" }), h("th", { text: "路径" }), h("th", { text: "说明" }))),
            h("tbody", null,
              ...[
                ["POST", "/api/scans", "创建扫描（multipart/form-data）"],
                ["GET", "/api/scans", "分页查询扫描记录"],
                ["GET", "/api/scans/{id}", "扫描详情、文件元数据、漏洞与日志"],
                ["GET", "/api/scans/{id}/files/{fid}", "读取文件内容与修复补丁"],
                ["GET", "/api/scans/{id}/report?format=md|json|sarif", "导出报告"],
                ["DELETE", "/api/scans/{id}", "删除扫描"],
                ["POST", "/api/llm/test", "测试大模型连通性"],
                ["GET", "/api/health", "健康检查"],
              ].map(([method, path, desc]) => h("tr", null,
                h("td", null, h("span", { class: "badge badge-blue", text: method })),
                h("td", null, h("code", { text: path })),
                h("td", { class: "small", text: desc }),
              )),
            ),
          ),
        ),
      ),
    );
    $("#view").replaceChildren(page);
  }

  // ------------------------------------------------------------------
  // 路由与初始化
  // ------------------------------------------------------------------
  function route() {
    clearTimeout(state.pollTimer);
    state.routeToken += 1;
    const token = state.routeToken;
    const hash = location.hash || "#/dashboard";
    const parts = hash.replace(/^#\/?/, "").split("/");
    const page = parts[0] || "dashboard";
    $("#sidebar").classList.remove("open");
    window.scrollTo(0, 0);
    if (page === "dashboard") renderDashboard(token);
    else if (page === "new") renderNew(token);
    else if (page === "history") renderHistory(token);
    else if (page === "scan" && parts[1]) renderScan(parts[1], token);
    else if (page === "help") renderHelp(token);
    else {
      setHeader("页面不存在", "请从左侧导航进入");
      $("#view").replaceChildren(emptyState("找不到这个页面", "链接可能已失效，返回总览继续。", h("a", { class: "btn btn-primary btn-sm", href: "#/dashboard" }, "返回总览")));
    }
  }

  async function init() {
    document.querySelectorAll("[data-icon]").forEach((node) => { node.innerHTML = ICONS[node.dataset.icon] || ""; });
    $("#menuBtn").addEventListener("click", () => $("#sidebar").classList.toggle("open"));
    document.querySelectorAll(".nav-item").forEach((item) => item.addEventListener("click", () => $("#sidebar").classList.remove("open")));
    $("#llmPill").addEventListener("click", testLlm);
    await loadConfig();
    window.addEventListener("hashchange", route);
    route();
  }

  document.addEventListener("DOMContentLoaded", init);
})();
