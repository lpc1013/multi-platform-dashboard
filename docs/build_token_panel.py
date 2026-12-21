# -*- coding: utf-8 -*-
"""build_token_panel.py —— 把 src/assets/template.html 编译成「原生可挂载」的 Shadow DOM 模块。

背景（2026-12-21）：
    Token 面板原本是 /tokens 路由下的独立整页，由 index.html 用 iframe 嵌在 #view-tokens 里。
    iframe 造成外层滚动 / 内层滚动双层割裂、主题同步靠跨文档改样式、视觉层级割裂。
    本脚本把同一份 template.html（唯一渲染源）转换成 src/assets/token_panel.js：

        window.__MountTokenPanel(host, data, opts) -> handle
        handle = { root, setView(v), setDark(d), applyData(nd), refresh() }

    · 样式：:root / body.dark 改写为 :host / :host(.dark)，全部装进 shadow root，
      与主控制台样式彻底隔离（index.html 里的 .card/.view/.tab/#btnRefresh 等同名类不会再互相干扰）。
    · 脚本：整段内联 JS 包进 IIFE，`$` / `$$` 指向 shadow root，`D` 由 data 注入；
      移除 iframe 专属逻辑（location.hash 路由、parent.document 主题、localStorage 主题、
      window.__sse、boot 自动执行）。
    · 挂载：mount(host, data, {view, dark}) 返回 {root, setView, setDark, applyData, refresh}。

运行：  python docs/build_token_panel.py
"""
import os
import re
import json

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
TPL = os.path.join(ROOT, "src", "assets", "template.html")
OUT = os.path.join(ROOT, "src", "assets", "token_panel.js")


def build():
    html = open(TPL, "r", encoding="utf-8").read()

    # ── 抽取三段 ─────────────────────────────────────────────
    m = re.search(r"<style>(.*?)</style>", html, re.S)
    if not m:
        raise SystemExit("template.html 缺少 <style>")
    css = m.group(1)

    m = re.search(r"<body>(.*?)<script id=\"wbd-data\">", html, re.S)
    if not m:
        raise SystemExit("template.html 缺少 body / wbd-data 边界")
    body = m.group(1)

    m = re.search(r"<script id=\"wbd-data\">.*?</script>\s*<script>(.*?)</script>\s*</body>", html, re.S)
    if not m:
        raise SystemExit("template.html 缺少内联脚本")
    js = m.group(1)

    # ── CSS：宿主语境改写 ────────────────────────────────────
    css = re.sub(r"(?m)^:root\{", ":host{", css, count=1)
    css = re.sub(r"(?m)^body\.dark\{", ":host(.dark){", css, count=1)
    css = css.replace("body.dark .seg button.on{", ":host(.dark) .seg button.on{")
    css = css.replace(
        "html,body{height:100%}\nbody{font-family:var(--font);",
        ":host{display:block}\n:host{font-family:var(--font);",
    )
    if "html,body" in css or re.search(r"(?m)^body\b", css):
        raise SystemExit("CSS 改写后仍残留 body 选择器")

    # ── JS：改写 ─────────────────────────────────────────────
    # 1) 选择器指向 shadow root（IIFE 形参 root）
    old = "const $ = s => document.querySelector(s);\nconst $$ = s => Array.from(document.querySelectorAll(s));"
    new = "const $ = s => root.querySelector(s);\nconst $$ = s => Array.from(root.querySelectorAll(s));"
    if old not in js:
        raise SystemExit("未能改写 $ / $$ 选择器")
    js = js.replace(old, new, 1)

    # 2) 数据注入：原 <script id=wbd-data> 的 `var D` 由 mount(host, data) 传入
    js = js.replace("'use strict';\n", "'use strict';\nlet D = data;\n", 1)

    # 3) document 级 keydown → 挂到 host（Shadow DOM 内事件冒泡穿出到 host）
    old = "document.addEventListener('keydown', e => { if (e.key === 'Escape') closeDrawer(); });"
    new = "host.addEventListener('keydown', e => { if (e.key === 'Escape') closeDrawer(); });"
    if old not in js:
        raise SystemExit("未能改写 keydown 监听")
    js = js.replace(old, new, 1)

    # 4) setView 里的 history.replaceState(#v) —— 原生模式不写 location.hash
    js = js.replace("  try { history.replaceState(null, '', '#' + v); } catch (e) {}\n", "", 1)

    # 4b) window.__applyData + window.__sse 整段（iframe 时代与 SSE 用）
    m = re.search(r"window\.__applyData = applyData;\nwindow\.__sse = function \(url\) \{.*?\n\};\n", js, re.S)
    if not m:
        raise SystemExit("未能定位 window.__applyData / __sse 块")
    js = js[:m.start()] + js[m.end():]

    # 4c) 主题同步块（setDark + window.__setDark/__setView + initTheme）整体替换为原生实现
    m = re.search(r"/\* =+\n   主题同步：跟随外层控制台\n   =+ \*/\nfunction setDark\(dark\) \{.*?\n\}\)\(\);\n", js, re.S)
    if not m:
        raise SystemExit("未能定位主题同步块")
    js = js[:m.start()] + js[m.end():]

    # 4d) 启动块：保留 boot 函数，删除自动执行；挂载后由 API 调用
    #     boot 里的 hash 读 / SSE 启用在原生模式全部去掉（视图/主题由宿主传入）
    m = re.search(r"/\* =+\n   启动\n   =+ \*/\nfunction boot\(\) \{.*?\n\}\n", js, re.S)
    if not m:
        raise SystemExit("未能定位 boot 块")
    boot_fn = (
        "function boot() {\n"
        "  const h = (opts && opts.view) ? String(opts.view) : '';\n"
        "  if (VIEWS.some(v => v.v === h)) S.view = h;\n"
        "  if (opts && opts.dark) root.host.classList.add('dark');\n"
        "  renderTabs(); renderFilters();\n"
        "  if (!D.sess.length) { renderEmpty(); return; }\n"
        "  renderView();\n"
        "}\n"
    )
    js = js[:m.start()] + boot_fn + js[m.end():]
    # 删除剩余 boot(); 调用（改为 API 内部调用）
    js = js.replace("\nboot();\n", "\n", 1) if "\nboot();\n" in js else js
    # 模板里的 hash 引导（boot 内原来读 location.hash）已不存在；若还残留直接报错
    js = js.replace("(location.hash || '')", "''")

    # ── 组装模块 ────────────────────────────────────────────
    # 用 json.dumps 生成合法 JS 字符串字面量（cls 尾部追加换行无必要；json 转义 \n \" \\ 全部正确）
    css_lit = json.dumps(css, ensure_ascii=False).replace("</script>", "<\\/script>")
    body_lit = json.dumps(body, ensure_ascii=False).replace("</script>", "<\\/script>")

    module = (
        "(function(){\n"
        "'use strict';\n"
        "/* 自动编译产物：源 = src/assets/template.html，转换器 = docs/build_token_panel.py。\n"
        "   请勿手改本文件；改模板后重新运行 python docs/build_token_panel.py。 */\n"
        "var TOKEN_PANEL_CSS = " + css_lit + ";\n"
        "var TOKEN_PANEL_HTML = " + body_lit + ";\n"
        "window.__MountTokenPanel = function(host, data, opts){\n"
        "  opts = opts || {};\n"
        "  if(!host) return null;\n"
        "  var root = host.shadowRoot || host.attachShadow({mode:'open'});\n"
        "  // 重复挂载（如刷新）：清理旧内容重挂\n"
        "  while(root.firstChild) root.removeChild(root.firstChild);\n"
        "  var st = document.createElement('style'); st.textContent = TOKEN_PANEL_CSS; root.appendChild(st);\n"
        "  var wrap = document.createElement('div'); wrap.innerHTML = TOKEN_PANEL_HTML; root.appendChild(wrap);\n"
        "  var api = null;\n"
        "  (function(root, data, host, opts){\n" + js + "\n"
        "    /* ── 原生挂载 API（供主控制台调用）── */\n"
        "    api = {\n"
        "      setView: function(v){ setView(v); },\n"
        "      setDark: function(d){ root.host.classList.toggle('dark', !!d); if(_LASTA && D.sess.length) renderView(); },\n"
        "      setLive: function(on){ S.live = !!on; var st = $('#stamp'); if(st) st.classList.toggle('off', !S.live); },\n"
        "      applyData: function(nd){ applyData(nd); },\n"
        "      refresh: function(){ var b = $('#btnRefresh'); if(b) b.click(); },\n"
        "      getState: function(){ return S; },\n"
        "      rerender: function(){ if(_LASTA && D.sess.length) renderView(); },\n"
        "      destroy: function(){ if(root) root.innerHTML = ''; }\n"
        "    };\n"
        "    boot();\n"
        "    if(opts && opts.live) api.setLive(true);\n"
        "  })(root, data, host, opts);\n"
        "  return api;\n"
        "};\n"
        "})();\n"
    )
    open(OUT, "w", encoding="utf-8").write(module)
    print("built", OUT, len(module), "chars")


if __name__ == "__main__":
    build()
