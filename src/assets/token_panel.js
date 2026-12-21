(function(){
'use strict';
/* 自动编译产物：源 = src/assets/template.html，转换器 = docs/build_token_panel.py。
   请勿手改本文件；改模板后重新运行 python docs/build_token_panel.py。 */
var TOKEN_PANEL_CSS = "\n/* ============================================================\n   Token 消耗分析工作台 · 独立数据可视化规范\n   基础色板/字体继承主控制台设计令牌；本页单独定义数据可视化规范。\n   ============================================================ */\n*{box-sizing:border-box;margin:0;padding:0}\n:host{\n  /* 表面 / 文字 / 边框 */\n  --bg:#f7f8fa; --card:#ffffff; --ink:#18181b; --ink2:#52525b; --ink3:#71717a; --ink4:#a1a1aa;\n  --line:#e4e4e7; --line-2:#d4d4d8; --line-3:#eef0f2;\n  --row:#f7f8fa; --empty:#f2f3f5; --hover:#f7f8fa; --sel-bg:#efeeff; --sel-fg:#4b41d6; --sel-line:#c5c0ff;\n  --brand:#635bff;\n  --tip-bg:#18181b; --tip-fg:#fff;\n  --sb:#c9d2e0; --sb-h:#aab6c8;\n  /* 语义色：仅用于告警 / 异常 / 状态 */\n  --red:#dc2626; --green:#16a34a; --orange:#d97706;\n  /* 数据可视化令牌：同一数据类型在任何图表中同色 */\n  --c-in:#6366F1; --c-out:#38BDF8; --c-cr:#14B8A6; --c-cw:#A78BFA; --c-other:#94A3B8; --c-bad:#DC2626;\n  --c-credits:#F59E0B; --c-cost:#0EA5E9;\n  --font:-apple-system,BlinkMacSystemFont,\"Segoe UI\",\"PingFang SC\",\"Microsoft YaHei\",sans-serif;\n  --mono:ui-monospace,SFMono-Regular,Consolas,Menlo,\"PingFang SC\",\"Microsoft YaHei\",monospace;\n  --fs-page:24px; --fs-card:16px; --fs-kpi:34px; --fs-body:14px; --fs-aux:12.5px; --fs-cap:12px; --fs-micro:11px;\n  --pad-page:28px; --gap-sec:24px; --gap-card:16px; --pad-card:20px; --r-card:12px;\n  color-scheme:light;\n}\n:host(.dark){\n  --bg:#0d1117; --card:#161b22; --ink:#e6edf3; --ink2:#a1a1aa; --ink3:#8b949e; --ink4:#5a626c;\n  --line:#30363d; --line-2:#3d444d; --line-3:#21262d;\n  --row:#1b2028; --empty:#1d232c; --hover:#1c2128; --sel-bg:#23214a; --sel-fg:#b3adff; --sel-line:#3d3a7a;\n  --brand:#8b83ff;\n  --tip-bg:#e6edf3; --tip-fg:#0d1117;\n  --sb:#3a444f; --sb-h:#5a626c;\n  --red:#f85149; --green:#3fb950; --orange:#d29922;\n  --c-in:#818CF8; --c-out:#38BDF8; --c-cr:#2DD4BF; --c-cw:#A78BFA; --c-other:#64748B; --c-bad:#F87171;\n  --c-credits:#FBBF24; --c-cost:#38BDF8;\n  color-scheme:dark;\n}\n:host{display:block}\n:host{font-family:var(--font);font-size:var(--fs-body);line-height:1.55;color:var(--ink);background:var(--bg);\n  -webkit-font-smoothing:antialiased;overflow-x:hidden}\nbutton,input,select{font-family:inherit}\n::-webkit-scrollbar{width:10px;height:10px}\n::-webkit-scrollbar-thumb{background:var(--sb);border-radius:8px;border:2px solid transparent;background-clip:content-box}\n::-webkit-scrollbar-thumb:hover{background:var(--sb-h);background-clip:content-box}\n::-webkit-scrollbar-track{background:transparent}\n:focus-visible{outline:2px solid var(--brand);outline-offset:2px}\n\n/* ---------- 布局骨架 ---------- */\n.page{max-width:1600px;margin:0 auto;padding:24px var(--pad-page) 56px}\n.page-head{display:flex;align-items:flex-end;justify-content:space-between;gap:16px;flex-wrap:wrap;margin-bottom:18px}\n.ph-l{min-width:0}\n.page-title{font-size:var(--fs-page);font-weight:650;letter-spacing:-.3px;line-height:1.25}\n.page-sub{font-size:var(--fs-cap);color:var(--ink3);margin-top:5px;display:flex;align-items:center;gap:8px;flex-wrap:wrap}\n.ph-r{display:flex;align-items:center;gap:10px;flex-wrap:wrap}\n.stamp{font-size:var(--fs-cap);color:var(--ink3);display:inline-flex;align-items:center;gap:6px}\n.stamp i{width:7px;height:7px;border-radius:50%;background:var(--green);flex:none}\n.stamp.off i{background:var(--ink4)}\n.stamp.err i{background:var(--red)}\n.icon-btn{border:1px solid var(--line-2);background:var(--card);color:var(--ink2);height:34px;min-width:34px;padding:0 10px;border-radius:9px;\n  font-size:var(--fs-aux);cursor:pointer;display:inline-flex;align-items:center;gap:6px;transition:border-color .13s,color .13s,background .13s}\n.icon-btn:hover{border-color:var(--ink4);color:var(--ink)}\n.icon-btn.spin svg{animation:spin .8s linear infinite}\n@keyframes spin{to{transform:rotate(360deg)}}\n\n/* 二级标签页 */\n.tabs{display:flex;gap:2px;border-bottom:1px solid var(--line);margin-bottom:18px;overflow-x:auto;scrollbar-width:none}\n.tabs::-webkit-scrollbar{display:none}\n.tab{appearance:none;border:0;background:none;color:var(--ink3);font-size:var(--fs-body);font-weight:500;padding:10px 14px;cursor:pointer;\n  border-bottom:2px solid transparent;margin-bottom:-1px;white-space:nowrap;display:inline-flex;align-items:center;gap:6px;transition:color .13s}\n.tab:hover{color:var(--ink)}\n.tab.on{color:var(--ink);font-weight:650;border-bottom-color:var(--brand)}\n.tab .tnum{font-size:var(--fs-micro);color:var(--ink4);font-variant-numeric:tabular-nums}\n\n/* 筛选条 */\n.filters{display:flex;align-items:center;gap:10px;flex-wrap:wrap;margin-bottom:18px}\n.seg{display:inline-flex;background:var(--empty);border-radius:9px;padding:3px;gap:2px}\n.seg button{appearance:none;border:0;background:none;color:var(--ink3);font-size:var(--fs-aux);font-weight:500;padding:5px 11px;border-radius:7px;cursor:pointer;white-space:nowrap;transition:background .13s,color .13s}\n.seg button:hover{color:var(--ink)}\n.seg button.on{background:var(--card);color:var(--ink);font-weight:650;box-shadow:0 1px 2px rgba(24,24,27,.08)}\n:host(.dark) .seg button.on{background:#2a313b;box-shadow:none}\n.sel{appearance:none;-webkit-appearance:none;background:var(--card) url(\"data:image/svg+xml;charset=utf-8,%3Csvg xmlns='http://www.w3.org/2000/svg' width='10' height='6' viewBox='0 0 10 6'%3E%3Cpath d='M1 1l4 4 4-4' fill='none' stroke='%238792a2' stroke-width='1.6' stroke-linecap='round'/%3E%3C/svg%3E\") no-repeat right 11px center;\n  border:1px solid var(--line-2);color:var(--ink);font-size:var(--fs-aux);padding:7px 32px 7px 12px;border-radius:9px;cursor:pointer;outline:none;max-width:240px;\n  transition:border-color .13s}\n.sel:hover{border-color:var(--ink4)}\n.sel:focus{border-color:var(--brand);box-shadow:0 0 0 3px rgba(99,91,255,.14)}\n.sel:disabled{opacity:.55;cursor:not-allowed}\n.datepair{display:none;align-items:center;gap:6px;color:var(--ink3);font-size:var(--fs-aux)}\n.datepair.on{display:inline-flex}\n.datepair input{border:1px solid var(--line-2);background:var(--card);color:var(--ink);font-size:var(--fs-aux);padding:6px 8px;border-radius:8px;outline:none}\n.datepair input:focus{border-color:var(--brand)}\n.filter-spacer{margin-left:auto}\n.fmeta{font-size:var(--fs-cap);color:var(--ink3)}\n.qest{display:inline-flex;align-items:center;gap:5px;font-size:var(--fs-micro);color:var(--orange);border:1px solid color-mix(in srgb,var(--orange) 45%,var(--line));\n  border-radius:99px;padding:2px 8px;background:color-mix(in srgb,var(--orange) 8%,var(--card));white-space:nowrap}\n.est-tag{display:inline-block;font-size:var(--fs-micro);color:var(--orange);border:1px solid color-mix(in srgb,var(--orange) 45%,var(--line));border-radius:4px;padding:0 4px;line-height:1.5;margin-left:5px;vertical-align:1px}\n\n/* ---------- KPI 横向指标面板 ---------- */\n.kpi-panel{display:grid;grid-template-columns:1.35fr 1fr 1fr 1fr 1fr;background:var(--card);border:1px solid var(--line);border-radius:var(--r-card);\n  margin-bottom:var(--gap-sec);overflow:hidden}\n.kpi{padding:18px 22px;min-width:0;position:relative}\n.kpi + .kpi::before{content:\"\";position:absolute;left:0;top:18px;bottom:18px;width:1px;background:var(--line)}\n.kpi .k-label{font-size:var(--fs-aux);color:var(--ink3);font-weight:500;white-space:nowrap;overflow:hidden;text-overflow:ellipsis;display:flex;align-items:center;gap:6px}\n.kpi .k-val{font-size:var(--fs-kpi);font-weight:600;letter-spacing:-1px;line-height:1.2;margin-top:6px;color:var(--ink);\n  font-variant-numeric:tabular-nums;white-space:nowrap;overflow:hidden;text-overflow:ellipsis}\n.kpi .k-val small{font-size:14px;font-weight:500;color:var(--ink3);letter-spacing:0;margin-left:3px}\n.kpi .k-delta{font-size:var(--fs-cap);color:var(--ink3);margin-top:5px;white-space:nowrap;overflow:hidden;text-overflow:ellipsis;font-variant-numeric:tabular-nums}\n.kpi .k-delta b{font-weight:600;color:var(--ink2)}\n.kpi .k-delta.up b,.kpi .k-delta.down b{color:var(--ink2)}\n.kpi .k-delta.warn b{color:var(--orange)}\n.kpi .k-delta.bad b{color:var(--red)}\n.kpi .k-sub{font-size:var(--fs-micro);color:var(--ink4);margin-top:3px;white-space:nowrap;overflow:hidden;text-overflow:ellipsis}\n/* 次级指标行：3 项低权重业务指标（缓存省钱 / 使用工具 / AI 耗时），不抢主 KPI 视觉权重 */\n.substats{display:grid;grid-template-columns:repeat(3,minmax(0,1fr));gap:0;margin:-14px 0 var(--gap-sec);background:var(--card);border:1px solid var(--line);border-radius:var(--r-card);overflow:hidden}\n.substats .ss{padding:12px 18px;min-width:0;position:relative;display:flex;align-items:baseline;gap:8px;flex-wrap:wrap}\n.substats .ss + .ss::before{content:\"\";position:absolute;left:0;top:12px;bottom:12px;width:1px;background:var(--line)}\n.substats .ss-k{font-size:var(--fs-cap);color:var(--ink3);white-space:nowrap}\n.substats .ss-v{font-size:var(--fs-t3);font-weight:600;color:var(--ink);font-variant-numeric:tabular-nums;white-space:nowrap}\n.substats .ss-s{font-size:var(--fs-micro);color:var(--ink4);white-space:nowrap;overflow:hidden;text-overflow:ellipsis;flex:1 1 100%;min-width:0}\n\n/* ---------- 卡片 ---------- */\n.card{background:var(--card);border:1px solid var(--line);border-radius:var(--r-card);padding:var(--pad-card);min-width:0}\n.card + .card{margin-top:var(--gap-card)}\n.card-h{display:flex;align-items:baseline;justify-content:space-between;gap:12px;flex-wrap:wrap;margin-bottom:14px}\n.card-h h2{font-size:var(--fs-card);font-weight:650;letter-spacing:-.1px;display:flex;align-items:center;gap:8px;min-width:0}\n.card-h .ch-sub{font-size:var(--fs-cap);color:var(--ink3);font-weight:400}\n.card-h .ch-r{display:flex;align-items:center;gap:8px;flex-wrap:wrap;margin-left:auto}\n.card-foot{font-size:var(--fs-cap);color:var(--ink3);margin-top:12px;line-height:1.6}\n.linkbtn{appearance:none;border:0;background:none;color:var(--brand);font-size:var(--fs-aux);font-weight:600;cursor:pointer;padding:2px 0;white-space:nowrap}\n.linkbtn:hover{text-decoration:underline}\n\n/* ---------- 主图表（趋势） ---------- */\n.chart-ctl{display:flex;align-items:center;gap:8px;flex-wrap:wrap}\n.chart-ctl .seg button{padding:4px 9px;font-size:var(--fs-cap)}\n.chart-ctl .sel{padding:5px 28px 5px 10px;font-size:var(--fs-cap)}\n.trend-head{display:flex;align-items:flex-end;justify-content:space-between;gap:16px;flex-wrap:wrap;margin-bottom:6px}\n.trend-big{min-width:0}\n.trend-big .tb-k{font-size:var(--fs-cap);color:var(--ink3)}\n.trend-big .tb-v{font-size:30px;font-weight:650;letter-spacing:-1px;line-height:1.2;font-variant-numeric:tabular-nums}\n.trend-big .tb-v small{font-size:14px;font-weight:500;color:var(--ink3);margin-left:3px;letter-spacing:0}\n.trend-big .tb-s{font-size:var(--fs-cap);color:var(--ink3);margin-top:2px}\n.trend-svg{display:block;width:100%;height:320px;overflow:visible}\n.chart-legend{display:flex;align-items:center;gap:14px;flex-wrap:wrap;margin-top:10px;font-size:var(--fs-cap);color:var(--ink2)}\n.chart-legend .lg{display:inline-flex;align-items:center;gap:6px;white-space:nowrap}\n.chart-legend .lg i{width:9px;height:9px;border-radius:2px;display:inline-block;flex:none}\n.chart-legend .lg.click{cursor:pointer;user-select:none}\n.chart-legend .lg.off{opacity:.35}\n.chart-legend .lg-sep{width:1px;height:12px;background:var(--line-2)}\n.legend-inline{display:inline-flex;align-items:center;gap:5px}\n.legend-inline i{width:8px;height:8px;border-radius:2px;display:inline-block}\n\n/* ---------- 两列区块 ---------- */\n.grid2{display:grid;grid-template-columns:1fr 1fr;gap:var(--gap-card);margin-top:var(--gap-card);align-items:start}\n.grid2 > .card + .card{margin-top:0}\n\n/* ---------- 横向条形排行 ---------- */\n.rank{display:flex;flex-direction:column;gap:14px}\n.rank-row{display:grid;grid-template-columns:minmax(0,1fr) auto;gap:4px 14px;align-items:baseline;cursor:pointer}\n.rank-row.static{cursor:default}\n.rank-name{font-size:var(--fs-body);color:var(--ink);font-weight:500;white-space:nowrap;overflow:hidden;text-overflow:ellipsis;min-width:0}\n.rank-name .rk{display:inline-block;width:18px;color:var(--ink4);font-size:var(--fs-cap);font-variant-numeric:tabular-nums}\n.rank-nums{display:flex;align-items:baseline;gap:10px;font-variant-numeric:tabular-nums;white-space:nowrap}\n.rank-nums b{font-size:var(--fs-body);font-weight:650;color:var(--ink)}\n.rank-nums em{font-style:normal;font-size:var(--fs-cap);color:var(--ink3);min-width:44px;text-align:right}\n.rank-bar{grid-column:1/-1;height:8px;border-radius:4px;background:var(--empty);overflow:hidden}\n.rank-bar i{display:block;height:100%;border-radius:4px;background:var(--brand);min-width:2px;transition:width .35s ease}\n.rank-row:hover .rank-bar i{filter:brightness(1.08)}\n.rank-more{margin-top:14px;padding-top:12px;border-top:1px solid var(--line-3);display:flex;justify-content:space-between;align-items:center}\n\n/* ---------- 活动热力图 ---------- */\n.heat-ctl{display:flex;align-items:center;gap:8px;flex-wrap:wrap}\n.cal{display:flex;gap:10px;align-items:flex-start;overflow-x:auto;padding-bottom:4px}\n.cal-months{display:flex;flex-direction:column;gap:2px;min-width:0}\n.cal-week{display:flex;gap:3px}\n.cal-ml{position:relative;height:16px;font-size:var(--fs-micro);color:var(--ink3)}\n.cal-ml span{position:absolute;top:0;white-space:nowrap}\n.cal-days{display:flex;flex-direction:column;gap:3px;padding-top:16px;flex:none}\n.cal-days span{height:11px;font-size:9.5px;line-height:11px;color:var(--ink4);white-space:nowrap}\n.cal-grid{display:flex;gap:3px;padding-top:16px}\n.cal-col{display:flex;flex-direction:column;gap:3px}\n.cal-cell{width:11px;height:11px;border-radius:2px;background:var(--empty);flex:none}\n.cal-cell.l1,.hour-cell.l1{background:color-mix(in srgb,var(--c-in) 22%,var(--empty))}\n.cal-cell.l2,.hour-cell.l2{background:color-mix(in srgb,var(--c-in) 42%,var(--empty))}\n.cal-cell.l3,.hour-cell.l3{background:color-mix(in srgb,var(--c-in) 64%,var(--empty))}\n.cal-cell.l4,.hour-cell.l4{background:color-mix(in srgb,var(--c-in) 86%,var(--empty))}\n.heat-legend{display:inline-flex;align-items:center;gap:4px;font-size:var(--fs-micro);color:var(--ink3);white-space:nowrap}\n.heat-legend i{width:10px;height:10px;border-radius:2px;display:inline-block;background:var(--empty)}\n.heat-legend i.l1{background:color-mix(in srgb,var(--c-in) 22%,var(--empty))}\n.heat-legend i.l2{background:color-mix(in srgb,var(--c-in) 42%,var(--empty))}\n.heat-legend i.l3{background:color-mix(in srgb,var(--c-in) 64%,var(--empty))}\n.heat-legend i.l4{background:color-mix(in srgb,var(--c-in) 86%,var(--empty))}\n.hourmap{display:grid;grid-template-columns:repeat(24,minmax(0,1fr));gap:3px;margin-top:2px}\n.hour-col{display:flex;flex-direction:column;gap:3px;min-width:0}\n.hour-cell{height:11px;border-radius:2px;background:var(--empty)}\n.hour-lab{font-size:9.5px;color:var(--ink4);text-align:center;margin-top:4px;font-variant-numeric:tabular-nums;overflow:hidden}\n.hour-lab.odd{visibility:hidden}\n.hm-y{display:flex;flex-direction:column;justify-content:space-between;height:calc(7*14px - 3px);font-size:9.5px;color:var(--ink4);flex:none;padding-right:2px}\n.hm-wrap{display:flex;gap:8px;align-items:stretch}\n.hm-body{flex:1;min-width:0}\n.heat-sum{display:flex;gap:18px;flex-wrap:wrap;margin-bottom:14px;font-size:var(--fs-aux);color:var(--ink3)}\n.heat-sum b{color:var(--ink);font-weight:650;font-variant-numeric:tabular-nums}\n\n/* ---------- 表格 ---------- */\n.tbl-wrap{overflow-x:auto;border:1px solid var(--line-3);border-radius:10px;max-height:460px;overflow-y:auto;position:relative}\ntable.rt{width:100%;border-collapse:collapse;font-size:13.5px}\ntable.rt th{position:sticky;top:0;z-index:2;background:var(--card);text-align:left;color:var(--ink3);font-weight:500;font-size:13px;\n  padding:9px 12px;border-bottom:1px solid var(--line);white-space:nowrap;user-select:none}\ntable.rt th.sort{cursor:pointer}\ntable.rt th.sort:hover{color:var(--ink)}\ntable.rt th .arr{display:inline-block;width:10px;margin-left:2px;color:var(--ink4);font-size:9px}\ntable.rt th.sorted .arr{color:var(--brand)}\ntable.rt td{padding:0 12px;height:46px;border-bottom:1px solid var(--line-3);color:var(--ink2);white-space:nowrap;font-variant-numeric:tabular-nums}\ntable.rt tr:last-child td{border-bottom:0}\ntable.rt tbody tr{cursor:pointer;transition:background .1s}\ntable.rt tbody tr:hover{background:var(--hover)}\ntable.rt td.num,table.rt th.num{text-align:right}\ntable.rt td.name{color:var(--ink);font-weight:500;max-width:320px;overflow:hidden;text-overflow:ellipsis}\ntable.rt td .cell-sub{display:block;font-size:var(--fs-micro);color:var(--ink4);margin-top:-1px;line-height:1.2}\ntable.rt td.mono{font-family:var(--mono);font-size:12.5px}\n.pager{display:flex;align-items:center;justify-content:space-between;gap:12px;margin-top:12px;font-size:var(--fs-cap);color:var(--ink3);flex-wrap:wrap}\n.pager .pg-btns{display:flex;align-items:center;gap:6px}\n.pager button{appearance:none;border:1px solid var(--line-2);background:var(--card);color:var(--ink2);height:28px;min-width:28px;padding:0 8px;border-radius:7px;font-size:var(--fs-cap);cursor:pointer}\n.pager button:hover:not(:disabled){border-color:var(--ink4);color:var(--ink)}\n.pager button:disabled{opacity:.4;cursor:not-allowed}\n.pager button.on{background:var(--sel-bg);border-color:var(--sel-line);color:var(--sel-fg);font-weight:650}\n.tbl-tools{display:flex;align-items:center;gap:8px;flex-wrap:wrap}\n.tbl-search{border:1px solid var(--line-2);background:var(--card);color:var(--ink);font-size:var(--fs-aux);padding:6px 10px;border-radius:8px;outline:none;width:180px}\n.tbl-search:focus{border-color:var(--brand)}\n.empty{font-size:var(--fs-body);color:var(--ink3);padding:34px 0;text-align:center}\n.empty small{display:block;font-size:var(--fs-cap);margin-top:6px;color:var(--ink4)}\n\n/* ---------- 模型分析 ---------- */\n.mtoolbar{display:flex;align-items:center;gap:8px;flex-wrap:wrap;margin-bottom:14px}\n.mtoolbar .tbl-search{width:220px}\n.mtable td.name{max-width:280px}\n.mtag{display:inline-block;font-size:var(--fs-micro);color:var(--ink3);background:var(--empty);border-radius:5px;padding:1px 6px;margin-left:6px;vertical-align:1px}\n.mini-trend{display:inline-block;vertical-align:middle}\n\n/* ---------- 抽屉 ---------- */\n.drawer-mask{position:fixed;inset:0;background:rgba(15,18,24,.38);z-index:80;opacity:0;pointer-events:none;transition:opacity .18s}\n.drawer-mask.on{opacity:1;pointer-events:auto}\n.drawer{position:fixed;top:0;right:0;bottom:0;width:min(560px,94vw);background:var(--card);border-left:1px solid var(--line);z-index:81;\n  transform:translateX(102%);transition:transform .2s ease;display:flex;flex-direction:column}\n.drawer.on{transform:none}\n.dr-head{display:flex;align-items:flex-start;justify-content:space-between;gap:12px;padding:18px 22px 14px;border-bottom:1px solid var(--line)}\n.dr-title{font-size:17px;font-weight:650;letter-spacing:-.2px;line-height:1.35;word-break:break-word}\n.dr-sub{font-size:var(--fs-cap);color:var(--ink3);margin-top:4px}\n.dr-close{appearance:none;border:1px solid var(--line-2);background:var(--card);color:var(--ink2);width:30px;height:30px;border-radius:8px;cursor:pointer;font-size:16px;line-height:1;flex:none}\n.dr-close:hover{color:var(--ink);border-color:var(--ink4)}\n.dr-body{padding:16px 22px 28px;overflow-y:auto;flex:1}\n.dr-stats{display:grid;grid-template-columns:repeat(2,minmax(0,1fr));gap:10px;margin-bottom:16px}\n.dr-stat{background:var(--empty);border-radius:9px;padding:10px 12px;min-width:0}\n.dr-stat .ds-k{font-size:var(--fs-micro);color:var(--ink3)}\n.dr-stat .ds-v{font-size:17px;font-weight:650;font-variant-numeric:tabular-nums;margin-top:1px;white-space:nowrap;overflow:hidden;text-overflow:ellipsis}\n.dr-stat .ds-v small{font-size:var(--fs-micro);font-weight:500;color:var(--ink3);margin-left:2px}\n.dr-sec{font-size:var(--fs-aux);font-weight:650;color:var(--ink2);margin:16px 0 8px}\n.dr-list{display:flex;flex-direction:column;gap:8px}\n.dr-list .dl-row{display:flex;align-items:center;gap:8px;font-size:var(--fs-aux);color:var(--ink2)}\n.dr-list .dl-row .dl-n{flex:1;min-width:0;overflow:hidden;text-overflow:ellipsis;white-space:nowrap}\n.dr-list .dl-row b{font-variant-numeric:tabular-nums;font-weight:600;color:var(--ink)}\n.dr-list .dl-row em{font-style:normal;color:var(--ink3);font-size:var(--fs-cap);min-width:46px;text-align:right}\n.dr-chart{display:block;width:100%;height:150px}\n.dr-note{font-size:var(--fs-cap);color:var(--ink3);line-height:1.65;margin-top:10px}\n\n/* ---------- 积分与成本 ---------- */\n.split{display:grid;grid-template-columns:1fr 1fr;gap:var(--gap-card);align-items:start}\n.split > .card + .card{margin-top:0}\n.caliber{display:grid;grid-template-columns:repeat(3,minmax(0,1fr));gap:12px}\n.caliber .cl{border:1px solid var(--line-3);border-radius:10px;padding:12px 14px;min-width:0}\n.caliber .cl .cl-k{font-size:var(--fs-cap);color:var(--ink3);display:flex;align-items:center;gap:6px}\n.caliber .cl .cl-k i{width:8px;height:8px;border-radius:2px;display:inline-block;flex:none}\n.caliber .cl .cl-v{font-size:19px;font-weight:650;font-variant-numeric:tabular-nums;margin-top:4px;letter-spacing:-.3px;white-space:nowrap;overflow:hidden;text-overflow:ellipsis}\n.caliber .cl .cl-s{font-size:var(--fs-micro);color:var(--ink3);margin-top:3px;line-height:1.5}\n.fnote{margin-top:14px}\n.fnote summary{width:fit-content;cursor:pointer;user-select:none;list-style:none;font-size:var(--fs-cap);font-weight:600;color:var(--ink3);\n  padding:5px 11px;border-radius:8px;background:var(--empty)}\n.fnote summary::-webkit-details-marker{display:none}\n.fnote summary::before{content:\"▸ \";font-size:10px}\n.fnote[open] summary::before{content:\"▾ \"}\n.fnote summary:hover{color:var(--ink2)}\n.fnote[open] summary{margin-bottom:8px}\n.fnote .fnbody{font-size:var(--fs-cap);line-height:1.8;color:var(--ink2);background:var(--empty);border-radius:10px;padding:12px 14px}\n.fnote .fnbody b{color:var(--ink)}\n\n/* ---------- Tooltip ---------- */\n#tip{position:fixed;z-index:99;pointer-events:none;opacity:0;transition:opacity .08s;background:var(--tip-bg);color:var(--tip-fg);\n  padding:8px 11px;border-radius:8px;font-size:var(--fs-cap);line-height:1.6;white-space:pre;max-width:320px;\n  box-shadow:0 4px 16px rgba(0,0,0,.18)}\n\n/* ---------- 加载 / 错误 ---------- */\n.skel{display:none}\n.skel.on{display:block}\n.skel .sk-line{height:14px;border-radius:6px;background:linear-gradient(90deg,var(--empty),var(--line-3),var(--empty));background-size:200% 100%;animation:shim 1.2s linear infinite}\n@keyframes shim{to{background-position:-200% 0}}\n.errbox{border:1px solid var(--red);background:color-mix(in srgb,var(--red) 8%,var(--card));color:var(--ink);border-radius:10px;padding:14px 16px;font-size:var(--fs-aux);line-height:1.7}\n.errbox b{color:var(--red)}\n\n/* ---------- 响应式 ---------- */\n@media (max-width:1200px){\n  .kpi-panel{grid-template-columns:repeat(3,minmax(0,1fr))}\n  .kpi:nth-child(4)::before{display:none}\n  .kpi:nth-child(n+4){border-top:1px solid var(--line)}\n  .kpi .k-val{font-size:28px}\n}\n@media (max-width:960px){\n  :root{--pad-page:16px;--gap-sec:18px;--gap-card:12px;--pad-card:16px}\n  .page{padding-top:16px}\n  .page-title{font-size:21px}\n  .grid2,.split{grid-template-columns:minmax(0,1fr)}\n  .caliber{grid-template-columns:minmax(0,1fr)}\n  .trend-svg{height:260px}\n  .substats{grid-template-columns:minmax(0,1fr)}\n  .substats .ss + .ss::before{top:0;bottom:0;left:18px;right:18px;width:auto;height:1px}\n}\n@media (max-width:640px){\n  .kpi-panel{grid-template-columns:repeat(2,minmax(0,1fr))}\n  .kpi{padding:14px 14px}\n  .kpi .k-val{font-size:24px;letter-spacing:-.6px}\n  .kpi:nth-child(odd)::before{display:none}\n  .kpi:nth-child(n+3){border-top:1px solid var(--line)}\n  .kpi:nth-child(2)::before,.kpi:nth-child(4)::before{display:block}\n  .filters{gap:8px}\n  .filter-spacer{display:none}\n  .trend-svg{height:230px}\n  .page-head{gap:10px}\n  .chart-ctl{width:100%}\n  .tbl-search{width:100%}\n  .tbl-tools{width:100%}\n  .trend-big .tb-v{font-size:24px}\n  .dr-stats{grid-template-columns:1fr 1fr}\n}\n@media (prefers-reduced-motion:reduce){\n  *,*::before,*::after{animation:none!important;transition:none!important}\n}\n";
var TOKEN_PANEL_HTML = "\n<div class=\"page\" id=\"page\">\n\n  <div class=\"page-head\">\n    <div class=\"ph-l\">\n      <div class=\"page-title\">Token 消耗</div>\n      <div class=\"page-sub\" id=\"pageSub\">各平台用量明细</div>\n    </div>\n    <div class=\"ph-r\">\n      <span class=\"stamp\" id=\"stamp\"><i></i><span id=\"stampTxt\">数据截至 —</span></span>\n      <button class=\"icon-btn\" id=\"btnRefresh\" title=\"刷新数据\" type=\"button\">\n        <svg width=\"14\" height=\"14\" viewBox=\"0 0 24 24\" fill=\"none\" stroke=\"currentColor\" stroke-width=\"2\" stroke-linecap=\"round\" stroke-linejoin=\"round\"><path d=\"M21 12a9 9 0 1 1-2.6-6.4\"/><path d=\"M21 3v6h-6\"/></svg>\n        刷新\n      </button>\n    </div>\n  </div>\n\n  <nav class=\"tabs\" id=\"tabs\" role=\"tablist\"></nav>\n\n  <div class=\"filters\" id=\"filters\">\n    <div class=\"seg\" id=\"rangeSeg\" role=\"group\" aria-label=\"时间范围\"></div>\n    <span class=\"datepair\" id=\"datePair\">\n      <input type=\"date\" id=\"dStart\" aria-label=\"起始日期\">\n      <span>至</span>\n      <input type=\"date\" id=\"dEnd\" aria-label=\"结束日期\">\n    </span>\n    <select class=\"sel\" id=\"platSel\" title=\"按平台筛选\"><option value=\"\">全部平台</option></select>\n    <select class=\"sel\" id=\"modelSel\" title=\"按模型筛选\"><option value=\"\">全部模型</option></select>\n    <select class=\"sel\" id=\"acctSel\" title=\"按账号筛选\"><option value=\"-1\">全部账号</option></select>\n    <span class=\"filter-spacer\"></span>\n    <span class=\"qest\" id=\"qest\" title=\"Qoder 新版客户端/CLI 日志把 token 字段写成 0：输入按上下文占比×校准窗口估算，输出按回复文本长度估算；请求数/会话/积分为日志原文\"></span>\n    <span class=\"fmeta\" id=\"fmeta\"></span>\n  </div>\n\n  <div id=\"viewHost\">\n    <!-- 用量概览 -->\n    <section class=\"view\" data-view=\"overview\" id=\"view-overview\">\n      <div class=\"kpi-panel\" id=\"kpiPanel\"></div>\n      <div class=\"substats\" id=\"subStats\"></div>\n\n      <div class=\"card\" id=\"trendCard\">\n        <div class=\"trend-head\">\n          <div class=\"trend-big\">\n            <div class=\"tb-k\" id=\"trendK\">总消耗 Token</div>\n            <div class=\"tb-v\" id=\"trendV\">—</div>\n            <div class=\"tb-s\" id=\"trendS\"></div>\n          </div>\n          <div class=\"chart-ctl\" id=\"trendCtl\">\n            <div class=\"seg\" id=\"tgMetric\" title=\"指标\"></div>\n            <select class=\"sel\" id=\"tgGran\" title=\"时间粒度\"></select>\n            <select class=\"sel\" id=\"tgGroup\" title=\"分组\"></select>\n            <div class=\"seg\" id=\"tgKind\" title=\"图表类型\"></div>\n          </div>\n        </div>\n        <svg class=\"trend-svg\" id=\"trendSvg\" role=\"img\" aria-label=\"消耗趋势图\"></svg>\n        <div class=\"chart-legend\" id=\"trendLegend\"></div>\n      </div>\n\n      <div class=\"grid2\">\n        <div class=\"card\">\n          <div class=\"card-h\"><h2>模型消耗排行 <span class=\"ch-sub\" id=\"ovModelSub\"></span></h2></div>\n          <div class=\"rank\" id=\"ovModelRank\"></div>\n          <div class=\"rank-more\"><span class=\"ch-sub\" style=\"font-size:var(--fs-cap);color:var(--ink3)\" id=\"ovModelMore\"></span><button class=\"linkbtn\" id=\"ovModelAll\" type=\"button\">查看全部模型 →</button></div>\n        </div>\n        <div class=\"card\">\n          <div class=\"card-h\"><h2>平台消耗 <span class=\"ch-sub\" id=\"ovPlatSub\"></span></h2></div>\n          <div class=\"rank\" id=\"ovPlatRank\"></div>\n          <div class=\"rank-more\"><span style=\"font-size:var(--fs-cap);color:var(--ink3)\" id=\"ovPlatMore\"></span><button class=\"linkbtn\" id=\"ovPlatAll\" type=\"button\">按平台下钻 →</button></div>\n        </div>\n      </div>\n\n      <div class=\"card\" style=\"margin-top:var(--gap-card)\">\n        <div class=\"card-h\">\n          <h2>使用活跃度 <span class=\"ch-sub\" id=\"heatSub\"></span></h2>\n          <div class=\"heat-ctl\">\n            <div class=\"seg\" id=\"heatMode\"></div>\n            <span class=\"heat-legend\"><span>少</span><i></i><i class=\"l1\"></i><i class=\"l2\"></i><i class=\"l3\"></i><i class=\"l4\"></i><span>多</span></span>\n          </div>\n        </div>\n        <div class=\"heat-sum\" id=\"heatSum\"></div>\n        <div id=\"heatHost\"></div>\n      </div>\n\n      <div class=\"card\" style=\"margin-top:var(--gap-card)\">\n        <div class=\"card-h\">\n          <h2>最近使用记录 <span class=\"ch-sub\" id=\"recSub\"></span></h2>\n          <div class=\"tbl-tools\">\n            <input class=\"tbl-search\" id=\"recSearch\" placeholder=\"搜索模型 / 项目 / 会话…\" aria-label=\"搜索记录\">\n            <button class=\"linkbtn\" id=\"recExport\" type=\"button\">导出 CSV</button>\n          </div>\n        </div>\n        <div class=\"tbl-wrap\" id=\"recTableWrap\"></div>\n        <div class=\"pager\" id=\"recPager\"></div>\n      </div>\n    </section>\n\n    <!-- 模型分析 -->\n    <section class=\"view\" data-view=\"models\" id=\"view-models\" style=\"display:none\">\n      <div class=\"card\">\n        <div class=\"card-h\"><h2>模型消耗排行 <span class=\"ch-sub\" id=\"mdSub\"></span></h2></div>\n        <div class=\"mtoolbar\">\n          <input class=\"tbl-search\" id=\"mdSearch\" placeholder=\"搜索模型…\" aria-label=\"搜索模型\">\n          <span style=\"font-size:var(--fs-cap);color:var(--ink3)\" id=\"mdSortHint\">点击列名排序</span>\n        </div>\n        <div class=\"tbl-wrap\" id=\"mdTableWrap\" style=\"max-height:none\"></div>\n      </div>\n      <div class=\"grid2\">\n        <div class=\"card\">\n          <div class=\"card-h\"><h2>单次请求分布 <span class=\"ch-sub\" id=\"distSub\"></span></h2></div>\n          <svg id=\"distSvg\" style=\"display:block;width:100%;height:auto\" role=\"img\" aria-label=\"单次请求 token 分布\"></svg>\n          <div class=\"card-foot\" id=\"distFoot\"></div>\n        </div>\n        <div class=\"card\">\n          <div class=\"card-h\"><h2>模型 × Token 类型构成</h2></div>\n          <div id=\"mdTypeHost\"></div>\n        </div>\n      </div>\n    </section>\n\n    <!-- 项目分析 -->\n    <section class=\"view\" data-view=\"projects\" id=\"view-projects\" style=\"display:none\">\n      <div class=\"card\">\n        <div class=\"card-h\">\n          <h2>项目消耗排行 <span class=\"ch-sub\" id=\"pjSub\"></span></h2>\n          <div class=\"tbl-tools\">\n            <input class=\"tbl-search\" id=\"pjSearch\" placeholder=\"搜索项目 / 会话…\" aria-label=\"搜索项目\">\n            <div class=\"seg\" id=\"pjMode\"></div>\n          </div>\n        </div>\n        <div class=\"tbl-wrap\" id=\"pjTableWrap\" style=\"max-height:none\"></div>\n      </div>\n      <div class=\"card\">\n        <div class=\"card-h\"><h2>项目消耗排行（前 10）</h2></div>\n        <div class=\"rank\" id=\"pjRank\"></div>\n      </div>\n    </section>\n\n    <!-- 积分与成本 -->\n    <section class=\"view\" data-view=\"credit\" id=\"view-credit\" style=\"display:none\">\n      <div class=\"card\">\n        <div class=\"card-h\"><h2>口径与金额 <span class=\"ch-sub\" id=\"credSub\"></span></h2></div>\n        <div class=\"caliber\" id=\"caliber\"></div>\n        <div class=\"card-foot\" id=\"caliberFoot\"></div>\n      </div>\n      <div class=\"split\" style=\"margin-top:var(--gap-card)\">\n        <div class=\"card\">\n          <div class=\"card-h\"><h2>积分消耗排行 · 按模型</h2></div>\n          <div class=\"rank\" id=\"credModelRank\"></div>\n        </div>\n        <div class=\"card\">\n          <div class=\"card-h\"><h2>积分消耗排行 · 按项目</h2></div>\n          <div class=\"rank\" id=\"credProjRank\"></div>\n        </div>\n      </div>\n      <div class=\"card\" style=\"margin-top:var(--gap-card)\">\n        <div class=\"card-h\"><h2>各账号消耗</h2></div>\n        <div class=\"rank\" id=\"acctRank\"></div>\n      </div>\n      <details class=\"fnote\" id=\"fnCredit\">\n        <summary>计价口径与数据来源说明</summary>\n        <div class=\"fnbody\" id=\"fnCreditBody\"></div>\n      </details>\n    </section>\n  </div>\n\n  <div id=\"emptyHost\"></div>\n</div>\n\n<div class=\"drawer-mask\" id=\"drawerMask\"></div>\n<aside class=\"drawer\" id=\"drawer\" aria-hidden=\"true\">\n  <div class=\"dr-head\">\n    <div style=\"min-width:0\"><div class=\"dr-title\" id=\"drTitle\">—</div><div class=\"dr-sub\" id=\"drSub\"></div></div>\n    <button class=\"dr-close\" id=\"drClose\" type=\"button\" aria-label=\"关闭\">×</button>\n  </div>\n  <div class=\"dr-body\" id=\"drBody\"></div>\n</aside>\n\n<div id=\"tip\"></div>\n\n";
window.__MountTokenPanel = function(host, data, opts){
  opts = opts || {};
  if(!host) return null;
  var root = host.shadowRoot || host.attachShadow({mode:'open'});
  // 重复挂载（如刷新）：清理旧内容重挂
  while(root.firstChild) root.removeChild(root.firstChild);
  var st = document.createElement('style'); st.textContent = TOKEN_PANEL_CSS; root.appendChild(st);
  var wrap = document.createElement('div'); wrap.innerHTML = TOKEN_PANEL_HTML; root.appendChild(wrap);
  var api = null;
  (function(root, data, host, opts){

/* ============================================================
   Token 消耗分析工作台 · 渲染与交互
   数据载荷 D 字段（wb-usage-tracker 采集内核 + token_panel.py 合并）：
     D.models[]  模型名            D.ws[]      工作空间名
     D.sess[]    会话 {w,id,t,st,r,by,tk,a,p}
                 r = [tsMin, modelIdx, total, in, out, cacheHit, cacheWrite, credit]
                 total = in + out；cacheHit/cacheWrite 是 in 的子集（不得与 in 重复叠加）
     D.accts[]   账号名（脱敏）     D._platforms[] 平台名   D.acctPlatform[] 账号→平台回退
     D._prices{模型:[输入,输出,缓存命中]} 元/百万 token（API 牌价，理论）
     D._mult{模型:倍率}           D._memb{hi,mo,yr,src}  积分→人民币折算
     D._qoderMeta{estReq,exactReq,credits,gate}  Qoder 估算标记
     D.gen / D.genMs             采集时间
   ============================================================ */
'use strict';
let D = data;
const $ = s => root.querySelector(s);
const $$ = s => Array.from(root.querySelectorAll(s));
const esc = s => String(s == null ? '' : s).replace(/&/g,'&amp;').replace(/</g,'&lt;').replace(/>/g,'&gt;').replace(/"/g,'&quot;');
const nf = n => Math.round(n).toLocaleString('en-US');
const MONO = 'var(--mono)';
const DAY = 86400000;

/* ---------- 数据安全默认值 ---------- */
if (!D || typeof D !== 'object') D = {};
D.models = Array.isArray(D.models) ? D.models : [];
D.ws = Array.isArray(D.ws) ? D.ws : [];
D.sess = Array.isArray(D.sess) ? D.sess : [];
D.accts = Array.isArray(D.accts) ? D.accts : [];
D._platforms = Array.isArray(D._platforms) ? D._platforms : [];
D.acctPlatform = Array.isArray(D.acctPlatform) ? D.acctPlatform : [];
const PRICES = D._prices || {};
const MULT = Object.assign({}, D._mult || {});
const MEMB = Object.assign({ hi:0.0498, mo:0.035, yr:0.028, src:'' }, D._memb || {});
const QM = D._qoderMeta || {};
const FITM = D._fitModels || {};
const PRICE_SRC = D._priceSrc || '';
const GEN = D.genMs || Date.now();
const PLATFORMS = (D._platforms.length ? D._platforms.slice() : ['WorkBuddy 国内版','WorkBuddy 国际版','Qoder','Codex']);
const platOf = s => s.p || D.acctPlatform[s.a] || '未归属';
const priceOf = mi => PRICES[D.models[mi]] || [2, 8, 0.4];
const multOf = name => {
  const n = String(name || '').toLowerCase();
  for (const k in MULT) { if (k === '_fetched_at') continue; if (n.startsWith(k)) return +MULT[k]; }
  return 1.0;
};
/* 每条请求的「理论 API 直购价（元）」：缓存命中按缓存价、其余输入按输入价、输出按输出价；
   缓存写入（cw）在 WorkBuddy/Codex 口径里是 in 的子集（实测 cw=0），不重复计费。
   Qoder 无外部 API 牌价 → 不计入 API 直购价（与旧版口径一致）。 */
function apiCostOf(mi, it, ot, ch, cw, plat) {
  if (plat === 'Qoder') return 0;
  const pp = priceOf(mi);
  const hit = Math.max(0, Math.min(ch || 0, it));
  const rest = Math.max(0, it - hit);
  return (hit * pp[2] + rest * pp[0] + ot * pp[1]) / 1e6;
}
function creditOf(mi, tt) { return tt / 1e6 * multOf(D.models[mi]); }

/* ---------- 统一数字单位 ---------- */
function fmtUnit(n, digits) {
  n = +n || 0;
  const a = Math.abs(n);
  if (a >= 1e8) return (n / 1e8).toFixed(digits == null ? 2 : digits) + ' 亿';
  if (a >= 1e4) return (n / 1e4).toFixed(digits == null ? 2 : digits) + ' 万';
  if (a >= 1e3) return Math.round(n).toLocaleString('en-US');
  return String(Math.round(n));
}
function fmtTok(n) { return fmtUnit(n, 2); }
function fmtCredits(n) {
  n = +n || 0;
  if (n >= 1e4) return (n / 1e4).toFixed(2) + ' 万';
  return n >= 100 ? Math.round(n).toLocaleString('en-US') : n.toFixed(2);
}
function fmtYuan(n) {
  n = +n || 0;
  if (n >= 1e4) return '¥' + (n / 1e4).toFixed(2) + ' 万';
  if (n >= 100) return '¥' + Math.round(n).toLocaleString('en-US');
  return '¥' + n.toFixed(2);
}
function pct(a, b) { return b > 0 ? (a / b * 100) : 0; }
function fmtPct(a, b, d) { return b > 0 ? (a / b * 100).toFixed(d == null ? 1 : d) + '%' : '—'; }

/* ---------- 时间 ---------- */
const pad2 = x => String(x).padStart(2, '0');
function dayKey(ms) { const d = new Date(ms); return d.getFullYear() + '-' + pad2(d.getMonth() + 1) + '-' + pad2(d.getDate()); }
function hm(tsMin) { return new Date(tsMin * 60000); }
function fdate(d) { return (d.getMonth() + 1) + '-' + pad2(d.getDate()); }
function ftime(d) { return pad2(d.getHours()) + ':' + pad2(d.getMinutes()); }
function fdt(ms) { const d = new Date(ms); return (d.getMonth() + 1) + '-' + pad2(d.getDate()) + ' ' + pad2(d.getHours()) + ':' + pad2(d.getMinutes()); }

/* ---------- 全局筛选状态 ---------- */
const S = {
  view: 'overview',
  range: '30d',            // 1d | 7d | 30d | all | custom
  customStart: 0,          // 毫秒戳（与 GEN / B.lo 同单位）
  customEnd: 0,
  plat: '', model: -1, acct: -1,
  trend: { metric: 'tokens', gran: 'day', group: 'type', kind: 'bar' },
  heatMode: 'calendar',
  recPage: 1, recSort: { k: 'ts', dir: -1 }, recQ: '',
  mdQ: '', mdSort: { k: 'tokens', dir: -1 },
  pjMode: 'project', pjQ: '',
  pjPage: 1, pjSort: { k: 'tokens', dir: -1 },
  sel: null,               // 趋势图选中点索引
  legendOff: {},           // 趋势图图例隐藏集合
};
const RANGES = [
  { v:'1d', t:'今日' }, { v:'7d', t:'7天' }, { v:'30d', t:'30天' }, { v:'all', t:'全部' }, { v:'custom', t:'自定义' }
];
const VIEWS = [
  { v:'overview', t:'用量概览' }, { v:'models', t:'模型分析' }, { v:'projects', t:'项目分析' }, { v:'credit', t:'积分与成本' }
];
const PLAT_COLOR = {
  'WorkBuddy 国内版': 'var(--c-in)', 'WorkBuddy 国际版': 'var(--c-out)', 'Qoder': 'var(--c-cw)', 'Codex': 'var(--c-other)', '未归属': 'var(--c-other)'
};
const platColor = p => PLAT_COLOR[p] || 'var(--c-other)';

function rangeBounds() {
  if (S.range === 'all') return { lo: 0, hi: Infinity, label: '全部时间', days: null };
  if (S.range === 'custom') {
    const lo = S.customStart || 0, hi = S.customEnd || Infinity;
    return { lo, hi, label: '自定义区间', days: (hi - lo) / DAY };
  }
  const n = S.range === '1d' ? 1 : S.range === '7d' ? 7 : 30;
  const lo = GEN - n * DAY;
  return { lo, hi: Infinity, label: n === 1 ? '今日' : '最近 ' + n + ' 天', days: n };
}
const inRange = (r, B) => { const ts = r[0] * 60000; return ts >= B.lo && ts < B.hi; };
const sessPass = s => {
  if (S.plat && platOf(s) !== S.plat) return false;
  if (S.acct >= 0 && s.a !== S.acct) return false;
  return true;
};
const modelPass = r => S.model < 0 || r[1] === S.model;

/* ============================================================
   聚合：一次遍历得到当前筛选/时间窗下的全部统计
   ============================================================ */
function aggregate() {
  const B = rangeBounds();
  const A = {
    B, tot:0, inp:0, out:0, hit:0, cw:0, reqs:0, nsess:0, cost:0, saved:0, creds:0,
    ocred:0, ocredN:0, ocredWB:0, ocredQ:0, turns:0,
    mTot:new Array(D.models.length).fill(0), mIn:new Array(D.models.length).fill(0), mOut:new Array(D.models.length).fill(0),
    mHit:new Array(D.models.length).fill(0), mReq:new Array(D.models.length).fill(0), mCred:new Array(D.models.length).fill(0),
    mApi:new Array(D.models.length).fill(0), mSess:new Array(D.models.length).fill(0),
    platTot:{}, wsTot:{}, acctTot:{},
    daily:new Map(),            // dayKey -> {tot,inp,out,hit,req,cred,cost}
    sessAgg:[], busy:0, tools:{},
    prev:{ tot:0, reqs:0 },
  };
  const mSessSet = new Set();
  for (const s of D.sess) {
    if (!sessPass(s)) continue;
    const plat = platOf(s);
    const isQ = plat === 'Qoder';
    let tt = 0, tn = 0, first = 0, last = 0;
    for (const r of s.r) {
      if (!inRange(r, B)) continue;
      if (!modelPass(r)) continue;
      const ts = r[0] * 60000, d = hm(r[0]);
      const dk = dayKey(ts);
      const tt2 = r[2], it = r[3], ot = r[4], ch = Math.max(0, Math.min(r[5] || 0, it)), cw = Math.max(0, Math.min(r[6] || 0, it - ch));
      const mi = r[1];
      const api = apiCostOf(mi, it, ot, ch, cw, plat);
      const cred = isQ ? (r[7] != null ? r[7] : 0) : (r[7] != null ? r[7] : creditOf(mi, tt2));
      // 合计
      A.tot += tt2; A.inp += it; A.out += ot; A.hit += ch; A.cw += cw; A.reqs++;
      A.cost += api;
      A.saved += ch * (priceOf(mi)[0] - priceOf(mi)[2]) / 1e6;
      A.creds += cred;
      if (r[7] != null) { A.ocred += r[7]; A.ocredN++; if (isQ) A.ocredQ += r[7]; else A.ocredWB += r[7]; }
      // 模型
      A.mTot[mi] += tt2; A.mIn[mi] += it; A.mOut[mi] += ot; A.mHit[mi] += ch; A.mReq[mi]++;
      A.mCred[mi] += cred; A.mApi[mi] += api;
      mSessSet.add(mi + '\u0000' + s);
      // 平台 / 工作空间 / 账号
      const pt = A.platTot[plat] || (A.platTot[plat] = { tot:0, req:0, cred:0, sess:new Set() });
      pt.tot += tt2; pt.req++; pt.cred += cred; pt.sess.add(s);
      const wt = A.wsTot[s.w] || (A.wsTot[s.w] = { tot:0, req:0, cred:0, sess:new Set(), in:0, out:0, hit:0 });
      wt.tot += tt2; wt.req++; wt.cred += cred; wt.sess.add(s); wt.in += it; wt.out += ot; wt.hit += ch;
      const ai = s.a >= 0 ? s.a : -1;
      const at = A.acctTot[ai] || (A.acctTot[ai] = { tot:0, req:0, cred:0, sess:new Set() });
      at.tot += tt2; at.req++; at.cred += cred; at.sess.add(s);
      // 日聚合
      let dg = A.daily.get(dk);
      if (!dg) { dg = { tot:0, inp:0, out:0, hit:0, req:0, cred:0, cost:0, ms:ts }; A.daily.set(dk, dg); }
      dg.tot += tt2; dg.inp += it; dg.out += ot; dg.hit += ch; dg.req++; dg.cred += cred; dg.cost += api;
      // 会话级
      tn++; tt += tt2;
      if (!first) first = r[0];
      last = r[0];
    }
    if (tn) {
      A.nsess++;
      A.busy += s.by || 0;
      const tk = s.tk || {};
      for (const k in tk) A.tools[k] = (A.tools[k] || 0) + tk[k];
      A.sessAgg.push({ s, tt, tn, first, last, plat });
    }
  }
  // 每模型会话数
  for (const key of mSessSet) { const mi = +key.split('\u0000')[0]; A.mSess[mi]++; }
  // 上期（等长窗口，仅用于有明确窗口的区间）
  const span = B.days != null ? B.days * DAY : null;
  if (span && B.lo > 0) {
    const pLo = B.lo - span, pHi = B.lo;
    for (const s of D.sess) {
      if (!sessPass(s)) continue;
      for (const r of s.r) {
        if (!modelPass(r)) continue;
        const ts = r[0] * 60000;
        if (ts >= pLo && ts < pHi) { A.prev.tot += r[2]; A.prev.reqs++; }
      }
    }
  }
  return A;
}

/* ============================================================
   工具：Tooltip
   ============================================================ */
const TIP = { el: null };
function tipShow(html, ev) {
  const el = TIP.el || (TIP.el = $('#tip'));
  el.textContent = html;
  el.style.opacity = '1';
  const r = el.getBoundingClientRect();
  let x = ev.clientX + 14, y = ev.clientY + 14;
  if (x + r.width > innerWidth - 8) x = ev.clientX - r.width - 12;
  if (y + r.height > innerHeight - 8) y = ev.clientY - r.height - 12;
  el.style.left = Math.max(6, x) + 'px'; el.style.top = Math.max(6, y) + 'px';
}
function tipHide() { const el = TIP.el || $('#tip'); if (el) el.style.opacity = '0'; }
function bindTip(el, text) {
  el.addEventListener('mousemove', ev => tipShow(text, ev));
  el.addEventListener('mouseleave', tipHide);
}

/* ============================================================
   顶部：标签页 / 筛选器 / 状态
   ============================================================ */
function renderTabs() {
  const host = $('#tabs');
  host.innerHTML = VIEWS.map(v =>
    '<button class="tab' + (S.view === v.v ? ' on' : '') + '" data-view="' + v.v + '" role="tab" aria-selected="' + (S.view === v.v) + '">' + v.t + '</button>'
  ).join('');
  host.querySelectorAll('.tab').forEach(b => b.addEventListener('click', () => setView(b.dataset.view)));
}
function setView(v) {
  if (!VIEWS.some(x => x.v === v)) v = 'overview';
  S.view = v;
  $$('#tabs .tab').forEach(b => { const on = b.dataset.view === v; b.classList.toggle('on', on); b.setAttribute('aria-selected', on); });
  $$('#viewHost .view').forEach(sec => { sec.style.display = sec.dataset.view === v ? '' : 'none'; });
  renderView();
}
function renderFilters() {
  const seg = $('#rangeSeg');
  seg.innerHTML = RANGES.map(r => '<button data-r="' + r.v + '" class="' + (S.range === r.v ? 'on' : '') + '">' + r.t + '</button>').join('');
  seg.querySelectorAll('button').forEach(b => b.addEventListener('click', () => {
    S.range = b.dataset.r; S.sel = null;
    $('#datePair').classList.toggle('on', S.range === 'custom');
    renderFilters(); renderView();
  }));
  $('#datePair').classList.toggle('on', S.range === 'custom');
  // 平台
  const ps = $('#platSel');
  ps.innerHTML = '<option value="">全部平台</option>' + PLATFORMS.map(p => '<option value="' + esc(p) + '"' + (S.plat === p ? ' selected' : '') + '>' + esc(p) + '</option>').join('');
  // 模型（按全量用量降序，便于查找）
  const order = modelOrderAll();
  const ms = $('#modelSel');
  ms.innerHTML = '<option value="">全部模型</option>' + order.map(mi =>
    '<option value="' + mi + '"' + (S.model === mi ? ' selected' : '') + '>' + esc(D.models[mi]) + '</option>').join('');
  // 账号
  const as = $('#acctSel');
  let ah = '<option value="-1">全部账号</option>';
  D.accts.forEach((nm, i) => { ah += '<option value="' + i + '"' + (S.acct === i ? ' selected' : '') + '>' + esc(nm) + '</option>'; });
  as.innerHTML = ah;
  const B = rangeBounds();
  $('#fmeta').textContent = B.days ? ('窗口 ' + Math.round(B.days) + ' 天') : '';
  // Qoder 估算口径提示：仅当数据里含估算请求时显示
  const qe = $('#qest');
  if (QM && QM.estReq > 0) { qe.style.display = ''; qe.textContent = 'Qoder 估算 ' + nf(QM.estReq) + ' 条'; }
  else { qe.style.display = 'none'; }
  $('#btnRefresh').classList.toggle('spin', !!S.refreshing);
  $('#stampTxt').textContent = '数据截至 ' + (D.gen || '—');
  const st = $('#stamp');
  st.classList.toggle('off', !S.live);
  st.title = (D._sys ? D._sys + ' · ' : '') + (QM.estReq > 0 ? 'Qoder 含估算 ' + nf(QM.estReq) + ' 条' : '');
}
let _modelOrderAll = null;
function modelOrderAll() {
  if (_modelOrderAll) return _modelOrderAll;
  const tot = new Array(D.models.length).fill(0);
  for (const s of D.sess) for (const r of s.r) tot[r[1]] += r[2];
  _modelOrderAll = D.models.map((m, i) => i).filter(i => tot[i] > 0).sort((a, b) => tot[b] - tot[a]);
  return _modelOrderAll;
}
$('#platSel').addEventListener('change', e => { S.plat = e.target.value; S.acct = -1; S.sel = null; renderFilters(); renderView(); });
$('#modelSel').addEventListener('change', e => { S.model = +e.target.value; S.sel = null; renderFilters(); renderView(); });
$('#acctSel').addEventListener('change', e => { S.acct = +e.target.value; S.sel = null; renderFilters(); renderView(); });
function applyCustom() {
  const sv = $('#dStart').value, ev = $('#dEnd').value;
  if (!sv && !ev) return;
  // 统一用毫秒（与 rangeBounds 的 B.lo/B.hi 同单位），避免与分钟戳混算
  const sLo = sv ? new Date(sv + 'T00:00:00').getTime() : 0;
  const sHi = ev ? (new Date(ev + 'T00:00:00').getTime() + DAY) : 0;
  // 两端都填且起 > 止 → 自动交换，避免空窗口
  if (sLo && sHi && sLo > sHi) { S.customStart = sHi - DAY; S.customEnd = sLo + DAY; }
  else { S.customStart = sLo; S.customEnd = sHi; }
  S.sel = null; renderView();
}
$('#dStart').addEventListener('change', applyCustom);
$('#dEnd').addEventListener('change', applyCustom);
$('#btnRefresh').addEventListener('click', () => {
  S.refreshing = true; renderFilters();
  fetch('/api/tokens?force=1', { cache: 'no-store' }).then(r => r.json()).then(nd => { applyData(nd); S.refreshing = false; renderFilters(); })
    .catch(() => { S.refreshing = false; renderFilters(); });
});

/* ============================================================
   KPI 面板
   ============================================================ */
function deltaHTML(cur, prev) {
  // 用量变化用中性色（消耗增加不等于好），不机械标红绿
  if (!prev || prev <= 0) return '<div class="k-delta">&nbsp;</div>';
  const d = (cur - prev) / prev * 100;
  if (!isFinite(d)) return '<div class="k-delta">&nbsp;</div>';
  if (Math.abs(d) < 0.05) return '<div class="k-delta">较上期 <b>持平</b></div>';
  return '<div class="k-delta">较上期 <b>' + (d > 0 ? '+' : '') + d.toFixed(1) + '%</b></div>';
}
function renderKpis(A) {
  const host = $('#kpiPanel');
  const days = A.daily.size || 1;
  const scopeQ = S.plat === 'Qoder' || (S.acct >= 0 && D.accts[S.acct] === 'Qoder');
  const mixed = !S.plat && S.acct < 0 && A.ocredQ > 0 && A.ocredWB > 0;
  const hitRate = A.inp > 0 ? A.hit / A.inp * 100 : 0;
  const items = [
    { k: '总消耗 Token', v: fmtTok(A.tot), d: deltaHTML(A.tot, A.prev.tot), s: '窗口 ' + (A.B.days ? Math.round(A.B.days) + ' 天' : '全部') + ' · ' + nf(A.nsess) + ' 个会话' },
    { k: '输入 Token', v: fmtTok(A.inp), d: '', s: '含缓存命中 ' + fmtTok(A.hit) + '（' + hitRate.toFixed(1) + '%）' },
    { k: '输出 Token', v: fmtTok(A.out), d: '', s: '输入 / 输出 ' + (A.out ? Math.round(A.inp / A.out) : 0) + ':1' },
    { k: '请求次数', v: nf(A.reqs), d: deltaHTML(A.reqs, A.prev.reqs), s: '日均 ' + nf(A.reqs / days) + ' 次' },
    { k: '积分消耗', v: fmtCredits(scopeQ ? A.ocredQ : (mixed ? A.ocred : (A.ocredWB || A.ocred))), d: '', s: scopeQ ? 'Qoder 积分（估算）' : (mixed ? 'WB + Qoder 独立计费' : '实际积分 · 覆盖 ' + (A.reqs ? Math.round(A.ocredN / A.reqs * 100) : 0) + '%') },
  ];
  host.innerHTML = items.map(x =>
    '<div class="kpi"><div class="k-label">' + esc(x.k) + '</div><div class="k-val">' + x.v + '</div>' +
    (x.d || '<div class="k-delta">&nbsp;</div>') +
    '<div class="k-sub">' + x.s + '</div></div>'
  ).join('');
  // 次级指标：缓存省钱 / 使用工具 / AI 耗时（低权重，但保留业务信息）
  const tkArr = Object.entries(A.tools).sort((a, b) => b[1] - a[1]);
  const busyMin = A.busy / 60;
  const busyTxt = busyMin >= 60 ? (busyMin / 60).toFixed(1) + ' 小时' : Math.round(busyMin) + ' 分钟';
  const sub = [
    { k: '缓存省钱（API 口径）', v: A.saved > 0 ? fmtYuan(A.saved) : '—', s: '缓存命中按输入价折算可省 · 命中率 ' + hitRate.toFixed(1) + '%' },
    { k: '使用工具', v: tkArr.length + ' 个', s: tkArr.length ? ('主力 ' + tkArr[0][0] + ' · ' + nf(tkArr[0][1]) + ' 次') : '窗口内无工具调用' },
    { k: 'AI 耗时', v: busyTxt, s: '事件间隔 ≤5 分钟合并 · 会话累计' },
  ];
  const ss = $('#subStats');
  if (ss) ss.innerHTML = sub.map(x =>
    '<div class="ss"><span class="ss-k">' + x.k + '</span><span class="ss-v">' + x.v + '</span><span class="ss-s" title="' + esc(x.s) + '">' + x.s + '</span></div>'
  ).join('');
}

/* ============================================================
   主图表：消耗趋势（指标 × 粒度 × 分组 × 图表类型）
   ============================================================ */
const METRICS = [
  { v:'tokens', t:'Token' }, { v:'reqs', t:'请求' }, { v:'credits', t:'积分' }
];
const GRANS = [
  { v:'hour', t:'小时' }, { v:'day', t:'天' }, { v:'week', t:'周' }, { v:'month', t:'月' }
];
const GROUPS = [
  { v:'type', t:'Token 类型' }, { v:'model', t:'模型' }, { v:'platform', t:'平台' }
];
const KINDS = [ { v:'bar', t:'柱状' }, { v:'area', t:'面积' } ];
const TYPE_COLORS = [ ['输入', 'var(--c-in)'], ['输出', 'var(--c-out)'], ['缓存读取', 'var(--c-cr)'] ];
const MODEL_PALETTE = ['#6366F1','#38BDF8','#14B8A6','#F59E0B','#A78BFA','#F472B6','#FB7185','#84CC16','#94A3B8','#0EA5E9','#E879F9','#FBBF24'];
function renderTrendControls() {
  const T = S.trend;
  $('#tgMetric').innerHTML = METRICS.map(m => '<button data-v="' + m.v + '" class="' + (T.metric === m.v ? 'on' : '') + '">' + m.t + '</button>').join('');
  $('#tgGran').innerHTML = GRANS.map(g => '<option value="' + g.v + '"' + (T.gran === g.v ? ' selected' : '') + '>' + g.t + '</option>').join('');
  $('#tgGroup').innerHTML = GROUPS.map(g => '<option value="' + g.v + '"' + (T.group === g.v ? ' selected' : '') + '>' + g.t + '</option>').join('');
  $('#tgKind').innerHTML = KINDS.map(k => '<button data-v="' + k.v + '" class="' + (T.kind === k.v ? 'on' : '') + '">' + k.t + '</button>').join('');
  $$('#tgMetric button').forEach(b => b.addEventListener('click', () => { T.metric = b.dataset.v; S.sel = null; S.legendOff = {}; renderTrendControls(); renderTrend(); }));
  $$('#tgKind button').forEach(b => b.addEventListener('click', () => { T.kind = b.dataset.v; S.sel = null; renderTrendControls(); renderTrend(); }));
  $('#tgGran').onchange = e => { T.gran = e.target.value; S.sel = null; renderTrend(); };
  $('#tgGroup').onchange = e => { T.group = e.target.value; S.sel = null; S.legendOff = {}; renderTrend(); };
}
function bucketKey(tsMin, gran) {
  const d = hm(tsMin);
  if (gran === 'hour') return d.getFullYear() + '-' + pad2(d.getMonth() + 1) + '-' + pad2(d.getDate()) + 'T' + pad2(d.getHours());
  if (gran === 'day') return dayKey(d.getTime());
  if (gran === 'week') {
    const t = new Date(d.getFullYear(), d.getMonth(), d.getDate());
    t.setDate(t.getDate() - ((t.getDay() + 6) % 7)); // 周一为起点
    return 'W' + dayKey(t.getTime());
  }
  return 'M' + d.getFullYear() + '-' + pad2(d.getMonth() + 1);
}
function bucketLabel(key, gran) {
  if (gran === 'hour') { const [dd, hh] = key.split('T'); return dd.slice(5) + ' ' + hh + ':00'; }
  if (gran === 'day') return key.slice(5);
  if (gran === 'week') return '周 ' + key.slice(6, 8) + '/' + key.slice(9, 11);   // key = W2026-12-14 → 周 12/14
  return key.slice(1, 5) + '/' + key.slice(6, 8);                                  // key = M2026-12 → 2026/12
}
function bucketSortKey(key) { return key; }
function buildTrendSeries(A) {
  const T = S.trend, B = A.B;
  // 「Token 类型」只对 Token 指标有意义；请求/积分指标自动改按模型分组
  const group = (T.group === 'type' && T.metric !== 'tokens') ? 'model' : T.group;
  // 确定 buckets（窗口内有请求的时间点；不允许伪造空桶）
  const set = new Set();
  for (const s of D.sess) {
    if (!sessPass(s)) continue;
    for (const r of s.r) {
      if (!inRange(r, B) || !modelPass(r)) continue;
      set.add(bucketKey(r[0], T.gran));
    }
  }
  const keys = Array.from(set).sort(bucketSortKey);
  const cats = []; const catIdx = new Map();
  const val = new Map(); // bucketKey -> {cat -> value}
  const add = (k, cat, v) => {
    if (!catIdx.has(cat)) { catIdx.set(cat, cats.length); cats.push(cat); }
    let m = val.get(k); if (!m) { m = {}; val.set(k, m); }
    m[cat] = (m[cat] || 0) + v;
  };
  // 单条请求在指定口径下的数值
  const credOf = (s, r) => (r[7] != null ? r[7] : (platOf(s) === 'Qoder' ? 0 : creditOf(r[1], r[2])));
  for (const s of D.sess) {
    if (!sessPass(s)) continue;
    const plat = platOf(s);
    for (const r of s.r) {
      if (!inRange(r, B) || !modelPass(r)) continue;
      const k = bucketKey(r[0], T.gran);
      if (T.metric === 'tokens') {
        if (group === 'type') {
          const it = r[3], ot = r[4], ch = Math.max(0, Math.min(r[5] || 0, it));
          const rest = Math.max(0, it - ch);
          // 缓存命中是输入的子集：堆叠时把「输入」拆成 未命中 + 缓存读取，二者相加 = 输入，不重复计算
          add(k, '输入（未命中）', rest); add(k, '缓存读取', ch); add(k, '输出', ot);
        } else if (group === 'model') add(k, D.models[r[1]], r[2]);
        else add(k, plat, r[2]);
      } else if (T.metric === 'reqs') {
        if (group === 'model') add(k, D.models[r[1]], 1);
        else add(k, plat, 1);
      } else {
        const v = credOf(s, r);
        if (group === 'model') add(k, D.models[r[1]], v);
        else add(k, plat, v);
      }
    }
  }
  let catsFinal = cats;
  if (group === 'type') catsFinal = ['输入（未命中）', '缓存读取', '输出'].filter(c => cats.includes(c));
  const totals = {}; catsFinal.forEach(c => { let s = 0; for (const k of keys) s += (val.get(k) || {})[c] || 0; totals[c] = s; });
  catsFinal.sort((a, b) => totals[b] - totals[a]);
  return { keys, cats: catsFinal, val, totals, group };
}
function catColor(cat, i, group) {
  group = group || S.trend.group;
  if (group === 'type') {
    if (cat === '输入（未命中）') return 'var(--c-in)';
    if (cat === '缓存读取') return 'var(--c-cr)';
    if (cat === '输出') return 'var(--c-out)';
  }
  if (group === 'platform') return platColor(cat);
  return MODEL_PALETTE[i % MODEL_PALETTE.length];
}
function metricUnit(metric) { return metric === 'tokens' ? ' Token' : metric === 'reqs' ? ' 次' : ' 积分'; }
function metricFmt(v, metric) {
  if (metric === 'tokens') return fmtTok(v);
  if (metric === 'credits') return fmtCredits(v);
  return v >= 1e4 ? (v / 1e4).toFixed(1) + ' 万' : nf(v);
}
function niceMax(v) {
  if (v <= 0) return 1;
  const e = Math.floor(Math.log10(v)); const f = v / Math.pow(10, e);
  const nf2 = f <= 1 ? 1 : f <= 2 ? 2 : f <= 2.5 ? 2.5 : f <= 5 ? 5 : 10;
  return nf2 * Math.pow(10, e);
}
function renderTrend(A) {
  A = A || _LASTA || aggregate();
  const T = S.trend;
  const svg = $('#trendSvg');
  const W = svg.clientWidth || 800, H = svg.clientHeight || 320;
  const pL = 58, pR = 16, pT = 14, pB = 30;
  const { keys, cats, val, totals, group } = buildTrendSeries(A);
  const visible = cats.filter(c => !S.legendOff[c]);
  const grand = keys.reduce((s, k) => s + cats.reduce((s2, c) => s2 + ((val.get(k) || {})[c] || 0), 0), 0);
  // 头部大数字
  $('#trendK').textContent = T.metric === 'tokens' ? '总消耗 Token' : T.metric === 'reqs' ? '请求次数' : '积分消耗';
  $('#trendV').innerHTML = metricFmt(grand, T.metric);
  const granT = (GRANS.find(g => g.v === T.gran) || {}).t || '';
  const groupT = (GROUPS.find(g => g.v === group) || {}).t || '';
  $('#trendS').textContent = keys.length ? ('按' + granT + '聚合 · ' + groupT + (group !== T.group ? '（请求/积分按模型分组）' : '') + ' · 共 ' + keys.length + ' 个时间点') : '';
  if (!keys.length || !cats.length) {
    svg.innerHTML = '<text x="' + (W / 2) + '" y="' + (H / 2) + '" text-anchor="middle" font-size="13" fill="var(--ink3)">该时间范围内无数据</text>';
    $('#trendLegend').innerHTML = '';
    return;
  }
  // 堆叠最大值
  let maxV = 0;
  for (const k of keys) { let s = 0; for (const c of visible) s += ((val.get(k) || {})[c] || 0); if (s > maxV) maxV = s; }
  const yMax = niceMax(maxV * 1.12);
  const x0 = pL, x1 = W - pR, y0 = pT, y1 = H - pB;
  const plotW = x1 - x0, plotH = y1 - y0;
  const n = keys.length;
  const band = plotW / n;
  const bw = Math.max(2, Math.min(42, band * 0.62));
  const yOf = v => y1 - (v / yMax) * plotH;
  let g = '';
  // 网格与 Y 轴
  const ticks = 4;
  for (let i = 0; i <= ticks; i++) {
    const v = yMax * i / ticks, y = yOf(v);
    g += '<line x1="' + x0 + '" y1="' + y.toFixed(1) + '" x2="' + x1 + '" y2="' + y.toFixed(1) + '" stroke="var(--line-3)" stroke-width="1"/>';
    g += '<text x="' + (x0 - 8) + '" y="' + (y + 4).toFixed(1) + '" text-anchor="end" font-size="11" fill="var(--ink3)" font-variant-numeric="tabular-nums">' + metricFmt(v, T.metric) + '</text>';
  }
  // 堆叠柱 / 面积
  const body = [];
  const hitBands = [];
  if (T.kind === 'bar') {
    for (let i = 0; i < n; i++) {
      const k = keys[i]; const m = val.get(k) || {};
      let cum = 0;
      const cx = x0 + band * i + band / 2;
      for (const c of visible) {
        const v = m[c] || 0; if (v <= 0) continue;
        const h = v / yMax * plotH;
        const y = y1 - cum - h;
        const col = catColor(c, cats.indexOf(c), group);
        body.push('<rect x="' + (cx - bw / 2).toFixed(1) + '" y="' + y.toFixed(1) + '" width="' + bw.toFixed(1) + '" height="' + Math.max(0.5, h).toFixed(1) + '" rx="' + (bw > 6 ? 2 : 1) + '" fill="' + col + '" pointer-events="none"/>');
        cum += h;
      }
      // 命中带
      hitBands.push('<rect x="' + (x0 + band * i).toFixed(1) + '" y="' + y0 + '" width="' + band.toFixed(1) + '" height="' + plotH + '" fill="transparent" data-i="' + i + '"/>');
    }
  } else {
    // 面积图：每个类别一条堆叠曲线（按可见类别顺序）
    const xs = keys.map((k, i) => x0 + band * i + band / 2);
    let base = new Array(n).fill(0);
    for (const c of visible) {
      const top = keys.map((k, i) => base[i] + (((val.get(k) || {})[c]) || 0));
      const col = catColor(c, cats.indexOf(c), group);
      const pts = top.map((v, i) => [xs[i], yOf(v)]);
      const ptsB = base.map((v, i) => [xs[i], yOf(v)]);
      const d = 'M' + pts.map(p => p[0].toFixed(1) + ' ' + p[1].toFixed(1)).join(' L') +
        ' L' + ptsB.slice().reverse().map(p => p[0].toFixed(1) + ' ' + p[1].toFixed(1)).join(' L') + ' Z';
      body.push('<path d="' + d + '" fill="' + col + '" fill-opacity="0.75" pointer-events="none"/>');
      body.push('<path d="M' + pts.map(p => p[0].toFixed(1) + ' ' + p[1].toFixed(1)).join(' L') + '" fill="none" stroke="' + col + '" stroke-width="1.5" pointer-events="none"/>');
      base = top;
    }
    hitBands.push('<rect x="' + x0 + '" y="' + y0 + '" width="' + plotW + '" height="' + plotH + '" fill="transparent" id="trendHit"/>');
  }
  // X 轴标签（避免拥挤）
  const maxLabels = Math.max(2, Math.floor(plotW / 64));
  const step = Math.ceil(n / maxLabels);
  let xl = '';
  for (let i = 0; i < n; i++) {
    if (i % step === 0 || i === n - 1) {
      const cx = x0 + band * i + band / 2;
      xl += '<text x="' + cx.toFixed(1) + '" y="' + (y1 + 18) + '" text-anchor="middle" font-size="11" fill="var(--ink3)" font-variant-numeric="tabular-nums">' + esc(bucketLabel(keys[i], T.gran)) + '</text>';
    }
  }
  // 选中竖线
  let selLine = '';
  if (S.sel != null && S.sel >= 0 && S.sel < n) {
    const cx = x0 + band * S.sel + band / 2;
    selLine = '<line x1="' + cx.toFixed(1) + '" y1="' + y0 + '" x2="' + cx.toFixed(1) + '" y2="' + y1 + '" stroke="var(--ink3)" stroke-width="1" stroke-dasharray="3 3"/>';
  }
  svg.innerHTML = '<g>' + g + selLine + body.join('') + hitBands.join('') + xl + '</g>';
  // 交互：命中带
  if (T.kind === 'bar') {
    svg.querySelectorAll('[data-i]').forEach(r => {
      r.addEventListener('mousemove', ev => {
        const i = +r.dataset.i; const k = keys[i]; const m = val.get(k) || {};
        const lines = [bucketLabel(k, T.gran) + ' · 合计 ' + metricFmt(visible.reduce((s, c) => s + (m[c] || 0), 0), T.metric)];
        visible.forEach(c => { if ((m[c] || 0) > 0) lines.push('  ' + c + '  ' + metricFmt(m[c], T.metric)); });
        tipShow(lines.join('\n'), ev);
      });
      r.addEventListener('click', () => { S.sel = (+r.dataset.i === S.sel ? null : +r.dataset.i); renderTrend(A); });
    });
  } else {
    const hit = svg.querySelector('#trendHit');
    if (hit) hit.addEventListener('mousemove', ev => {
      const rect = svg.getBoundingClientRect();
      const rx = (ev.clientX - rect.left) / rect.width * W;
      const i = Math.max(0, Math.min(n - 1, Math.floor((rx - x0) / band)));
      const k = keys[i]; const m = val.get(k) || {};
      const lines = [bucketLabel(k, T.gran) + ' · 合计 ' + metricFmt(visible.reduce((s, c) => s + (m[c] || 0), 0), T.metric)];
      visible.forEach(c => { if ((m[c] || 0) > 0) lines.push('  ' + c + '  ' + metricFmt(m[c], T.metric)); });
      tipShow(lines.join('\n'), ev);
    });
    if (hit) hit.addEventListener('click', ev => {
      const rect = svg.getBoundingClientRect();
      const rx = (ev.clientX - rect.left) / rect.width * W;
      const i = Math.max(0, Math.min(n - 1, Math.floor((rx - x0) / band)));
      S.sel = (i === S.sel ? null : i); renderTrend(A);
    });
    if (hit) hit.addEventListener('mouseleave', tipHide);
  }
  // 图例
  $('#trendLegend').innerHTML = cats.map((c, i) =>
    '<span class="lg click' + (S.legendOff[c] ? ' off' : '') + '" data-c="' + esc(c) + '"><i style="background:' + catColor(c, i, group) + '"></i>' + esc(c) + '</span>'
  ).join('') + '<span class="lg-sep"></span><span class="lg" style="color:var(--ink3)">点击图例可隐藏/显示；点击图形查看该时间点明细</span>';
  $$('#trendLegend .lg.click').forEach(el => el.addEventListener('click', () => {
    const c = el.dataset.c;
    if (S.legendOff[c]) delete S.legendOff[c]; else S.legendOff[c] = 1;
    renderTrend(A);
  }));
}

/* ============================================================
   用量概览：模型排行 / 平台排行 / 热力图 / 最近记录
   ============================================================ */
function renderOverviewRanks(A) {
  const order = modelOrderAll().filter(mi => A.mTot[mi] > 0).sort((a, b) => A.mTot[b] - A.mTot[a]);
  const top = order.slice(0, 5);
  const mx = top.length ? A.mTot[top[0]] : 1;
  $('#ovModelSub').textContent = 'TOP ' + Math.min(5, order.length) + ' / 共 ' + order.length + ' 个';
  const isQoderModel = mi => String(D.models[mi] || '').indexOf('Qoder·') === 0 || String(D.models[mi] || '').indexOf('Qoder ·') === 0;
  $('#ovModelRank').innerHTML = top.map((mi, i) =>
    '<div class="rank-row" data-mi="' + mi + '" title="' + esc(D.models[mi]) + '">' +
    '<div class="rank-name"><span class="rk">' + (i + 1) + '</span>' + esc(D.models[mi]) + (isQoderModel(mi) && QM.estReq > 0 ? '<span class="est-tag">估算</span>' : '') + '</div>' +
    '<div class="rank-nums"><b>' + fmtTok(A.mTot[mi]) + '</b><em>' + fmtPct(A.mTot[mi], A.tot) + '</em></div>' +
    '<div class="rank-bar"><i style="width:' + Math.max(1, A.mTot[mi] / mx * 100).toFixed(1) + '%;background:' + MODEL_PALETTE[i % MODEL_PALETTE.length] + '"></i></div></div>'
  ).join('') || '<div class="empty">该时间范围内无数据</div>';
  $('#ovModelMore').textContent = order.length > 5 ? '其余 ' + (order.length - 5) + ' 个模型合计 ' + fmtTok(order.slice(5).reduce((s, mi) => s + A.mTot[mi], 0)) : '';
  $('#ovModelRank').querySelectorAll('.rank-row').forEach(r => r.addEventListener('click', () => openModelDrawer(+r.dataset.mi)));

  const plats = Object.keys(A.platTot).filter(p => A.platTot[p].tot > 0).sort((a, b) => A.platTot[b].tot - A.platTot[a].tot);
  const pmx = plats.length ? A.platTot[plats[0]].tot : 1;
  $('#ovPlatSub').textContent = plats.length + ' 个平台';
  $('#ovPlatRank').innerHTML = plats.map((p, i) =>
    '<div class="rank-row" data-p="' + esc(p) + '">' +
    '<div class="rank-name"><span class="rk">' + (i + 1) + '</span>' + esc(p) + (p === 'Qoder' && QM.estReq > 0 ? '<span class="est-tag">估算</span>' : '') + '</div>' +
    '<div class="rank-nums"><b>' + fmtTok(A.platTot[p].tot) + '</b><em>' + fmtPct(A.platTot[p].tot, A.tot) + '</em></div>' +
    '<div class="rank-bar"><i style="width:' + Math.max(1, A.platTot[p].tot / pmx * 100).toFixed(1) + '%;background:' + platColor(p) + '"></i></div></div>'
  ).join('') || '<div class="empty">该时间范围内无数据</div>';
  $('#ovPlatMore').textContent = plats.length ? ('会话 ' + plats.reduce((s, p) => s + A.platTot[p].sess.size, 0) + ' 个 · 请求 ' + nf(plats.reduce((s, p) => s + A.platTot[p].req, 0)) + ' 次') : '';
  $('#ovPlatRank').querySelectorAll('.rank-row').forEach(r => r.addEventListener('click', () => {
    S.plat = (S.plat === r.dataset.p ? '' : r.dataset.p); S.acct = -1; renderFilters(); renderView();
  }));
}

/* ---------- 热力图 ---------- */
function renderHeatControls() {
  $('#heatMode').innerHTML = [['calendar', '年度活动日历'], ['hour', '星期 × 小时']].map(m =>
    '<button data-v="' + m[0] + '" class="' + (S.heatMode === m[0] ? 'on' : '') + '">' + m[1] + '</button>').join('');
  $$('#heatMode button').forEach(b => b.addEventListener('click', () => { S.heatMode = b.dataset.v; renderHeatControls(); renderHeat(); }));
}
function renderHeat() {
  const B = rangeBounds();
  const host = $('#heatHost');
  const byDay = new Map(); // dayKey -> tot
  const byHour = Array.from({ length: 7 }, () => new Array(24).fill(0)); // 0=周一
  let tot = 0, activeDays = new Set(), peak = { d: '', v: 0 };
  for (const s of D.sess) {
    if (!sessPass(s)) continue;
    for (const r of s.r) {
      if (!inRange(r, B) || !modelPass(r)) continue;
      const d = hm(r[0]); const dk = dayKey(d.getTime());
      byDay.set(dk, (byDay.get(dk) || 0) + r[2]);
      byHour[(d.getDay() + 6) % 7][d.getHours()] += r[2];
      tot += r[2]; activeDays.add(dk);
    }
  }
  const maxDay = Math.max(1, ...byDay.values());
  for (const [d, v] of byDay) if (v > peak.v) peak = { d, v };
  // 汇总
  const spanDays = B.days != null ? Math.round(B.days) : (() => {
    let mn = Infinity, mx = 0; for (const s of D.sess) for (const r of s.r) { if (r[0] < mn) mn = r[0]; if (r[0] > mx) mx = r[0]; }
    return mx > mn ? Math.ceil((mx - mn) / 1440) + 1 : 1;
  })();
  const avgActive = activeDays.size ? tot / activeDays.size : 0;
  // 最长连续活跃
  const dayList = Array.from(byDay.keys()).sort();
  let streak = 0, best = 0, prev = null;
  for (const d of dayList) {
    const t = new Date(d + 'T00:00:00').getTime();
    streak = (prev != null && t - prev === DAY) ? streak + 1 : 1;
    if (streak > best) best = streak;
    prev = t;
  }
  $('#heatSum').innerHTML =
    '<span>活跃天数 <b>' + activeDays.size + '</b> / ' + spanDays + ' 天</span>' +
    '<span>日均消耗 <b>' + fmtTok(avgActive) + '</b></span>' +
    '<span>峰值 <b>' + (peak.d ? peak.d + ' · ' + fmtTok(peak.v) : '—') + '</b></span>' +
    '<span>最长连续 <b>' + best + ' 天</b></span>';
  $('#heatSub').textContent = S.heatMode === 'calendar' ? ('最近 ' + Math.max(spanDays, 1) + ' 天') : '按星期 × 小时聚合';

  if (S.heatMode === 'calendar') {
    // 生成日历：从今天往前推到周一
    const end = new Date(GEN); end.setHours(0, 0, 0, 0);
    const start = new Date(end); start.setDate(start.getDate() - (byDay.size ? Math.min(spanDays, 371) : 90));
    // 起点对齐到周一
    const sWeek = new Date(start); sWeek.setDate(sWeek.getDate() - ((sWeek.getDay() + 6) % 7));
    const weeks = []; let cur = new Date(sWeek);
    while (cur <= end) { weeks.push(new Date(cur)); cur.setDate(cur.getDate() + 7); }
    // 月份标签：每列首个日期所在月变化处
    let months = '';
    let lastM = -1;
    weeks.forEach((w, i) => {
      if (w.getMonth() !== lastM) { lastM = w.getMonth(); months += '<span style="left:' + (i * 14) + 'px">' + (w.getMonth() + 1) + '月</span>'; }
    });
    const lv = v => v <= 0 ? 0 : Math.min(4, Math.max(1, Math.ceil(v / maxDay * 4)));
    let cols = '';
    weeks.forEach((w) => {
      let col = '';
      for (let k = 0; k < 7; k++) {
        const d = new Date(w); d.setDate(d.getDate() + k);
        if (d > end) { col += '<i class="cal-cell" style="visibility:hidden"></i>'; continue; }
        const dk = dayKey(d.getTime()); const v = byDay.get(dk) || 0;
        col += '<i class="cal-cell l' + lv(v) + '" data-tip="' + dk + ' · ' + fmtTok(v) + ' Token"></i>';
      }
      cols += '<div class="cal-col">' + col + '</div>';
    });
    host.innerHTML = '<div class="cal"><div class="cal-days"><span></span><span>一</span><span></span><span>三</span><span></span><span>五</span><span></span></div>' +
      '<div class="cal-months"><div class="cal-ml" style="min-width:' + (weeks.length * 14) + 'px">' + months + '</div><div class="cal-grid">' + cols + '</div></div></div>';
  } else {
    const maxH = Math.max(1, ...byHour.flat());
    const lv = v => v <= 0 ? 0 : Math.min(4, Math.max(1, Math.ceil(v / maxH * 4)));
    const names = ['一', '二', '三', '四', '五', '六', '日'];
    let cols = '';
    for (let h = 0; h < 24; h++) {
      let c = '';
      for (let d = 0; d < 7; d++) {
        c += '<i class="hour-cell' + (byHour[d][h] ? ' l' + lv(byHour[d][h]) : '') + '" data-tip="周' + names[d] + ' ' + pad2(h) + ':00 · ' + fmtTok(byHour[d][h]) + ' Token"></i>';
      }
      cols += '<div class="hour-col">' + c + '<div class="hour-lab' + (h % 2 ? ' odd' : '') + '">' + pad2(h) + '</div></div>';
    }
    host.innerHTML = '<div class="hm-wrap"><div class="hm-y"><span>一</span><span>三</span><span>五</span><span>日</span></div><div class="hm-body">' + cols + '</div></div>';
  }
  host.querySelectorAll('[data-tip]').forEach(el => bindTip(el, el.dataset.tip));
}

/* ---------- 最近记录（表格 + 分页 + 排序 + 导出） ---------- */
let _recRows = null;
function collectRequests() {
  const B = rangeBounds();
  const rows = [];
  for (const s of D.sess) {
    if (!sessPass(s)) continue;
    for (const r of s.r) {
      if (!inRange(r, B) || !modelPass(r)) continue;
      rows.push({
        ts: r[0] * 60000, mi: r[1], plat: platOf(s), ws: D.ws[s.w] || '—', sess: s.t || '(无标题会话)', sid: s.id || '',
        tt: r[2], it: r[3], ot: r[4], ch: Math.max(0, Math.min(r[5] || 0, r[3])), cred: r[7],
        cost: apiCostOf(r[1], r[3], r[4], r[5], r[6], platOf(s)),
      });
    }
  }
  return rows;
}
const REC_PAGE = 10;
function recSorted() {
  _recRows = collectRequests();   // 每次按当前筛选重算（筛选变化即时生效）
  let rows = _recRows;
  if (S.recQ) {
    const q = S.recQ.toLowerCase();
    rows = rows.filter(r => (D.models[r.mi] || '').toLowerCase().includes(q) || r.ws.toLowerCase().includes(q) || r.sess.toLowerCase().includes(q) || r.plat.toLowerCase().includes(q));
  }
  const { k, dir } = S.recSort;
  rows = rows.slice().sort((a, b) => {
    let va = a[k], vb = b[k];
    if (k === 'model') { va = D.models[a.mi]; vb = D.models[b.mi]; }
    if (k === 'ts') { va = a.ts; vb = b.ts; }
    if (typeof va === 'string') return dir * va.localeCompare(vb);
    return dir * ((va || 0) - (vb || 0));
  });
  return rows;
}
function renderRecTable() {
  const rows = recSorted();
  const pages = Math.max(1, Math.ceil(rows.length / REC_PAGE));
  if (S.recPage > pages) S.recPage = pages;
  const start = (S.recPage - 1) * REC_PAGE;
  const page = rows.slice(start, start + REC_PAGE);
  const cols = [
    { k: 'ts', t: '时间', n: 1 }, { k: 'plat', t: '平台', n: 0 }, { k: 'model', t: '模型', n: 0 },
    { k: 'ws', t: '项目', n: 0 }, { k: 'sess', t: '会话', n: 0 },
    { k: 'it', t: '输入', n: 1 }, { k: 'ot', t: '输出', n: 1 }, { k: 'ch', t: '缓存命中', n: 1 }, { k: 'tt', t: '合计', n: 1 },
  ];
  const th = cols.map(c => {
    const sorted = S.recSort.k === c.k;
    return '<th class="sort' + (sorted ? ' sorted' : '') + (c.n ? ' num' : '') + '" data-k="' + c.k + '">' + c.t +
      '<span class="arr">' + (sorted ? (S.recSort.dir < 0 ? '▼' : '▲') : '') + '</span></th>';
  }).join('');
  const body = page.map(r =>
    '<tr data-ts="' + r.ts + '" data-mi="' + r.mi + '">' +
    '<td class="mono">' + fdt(r.ts) + '</td>' +
    '<td>' + esc(r.plat) + '</td>' +
    '<td class="name" title="' + esc(D.models[r.mi]) + '">' + esc(D.models[r.mi]) + '</td>' +
    '<td class="name" title="' + esc(r.ws) + '">' + esc(r.ws) + '</td>' +
    '<td class="name" title="' + esc(r.sess) + '" style="max-width:200px">' + esc(r.sess) + '</td>' +
    '<td class="num">' + fmtTok(r.it) + '</td>' +
    '<td class="num">' + fmtTok(r.ot) + '</td>' +
    '<td class="num">' + fmtTok(r.ch) + '</td>' +
    '<td class="num" style="font-weight:600;color:var(--ink)">' + fmtTok(r.tt) + '</td>' +
    '</tr>'
  ).join('');
  $('#recTableWrap').innerHTML = rows.length
    ? '<table class="rt"><thead><tr>' + th + '</tr></thead><tbody>' + body + '</tbody></table>'
    : '<div class="empty">没有匹配的记录<small>试试调整筛选条件或搜索词</small></div>';
  $('#recTableWrap').querySelectorAll('th.sort').forEach(th2 => th2.addEventListener('click', () => {
    const k = th2.dataset.k;
    if (S.recSort.k === k) S.recSort.dir *= -1; else { S.recSort.k = k; S.recSort.dir = k === 'ts' ? -1 : -1; }
    S.recPage = 1; renderRecTable();
  }));
  $('#recTableWrap').querySelectorAll('tbody tr').forEach(tr => tr.addEventListener('click', () => openModelDrawer(+tr.dataset.mi, +tr.dataset.ts)));
  $('#recSub').textContent = '共 ' + nf(rows.length) + ' 条' + (S.recQ ? '（已搜索）' : '');
  // 分页器
  const pg = $('#recPager');
  let btns = '';
  const from = Math.max(1, S.recPage - 2), to = Math.min(pages, from + 4);
  for (let p = from; p <= to; p++) btns += '<button class="' + (p === S.recPage ? 'on' : '') + '" data-p="' + p + '">' + p + '</button>';
  pg.innerHTML = '<span>第 ' + S.recPage + ' / ' + pages + ' 页 · 每页 ' + REC_PAGE + ' 条</span>' +
    '<div class="pg-btns"><button data-p="' + (S.recPage - 1) + '"' + (S.recPage <= 1 ? ' disabled' : '') + '>‹</button>' + btns +
    '<button data-p="' + (S.recPage + 1) + '"' + (S.recPage >= pages ? ' disabled' : '') + '>›</button></div>';
  pg.querySelectorAll('button[data-p]').forEach(b => b.addEventListener('click', () => {
    const p = +b.dataset.p; if (p >= 1 && p <= pages) { S.recPage = p; renderRecTable(); }
  }));
}
$('#recSearch').addEventListener('input', e => { S.recQ = e.target.value.trim(); S.recPage = 1; renderRecTable(); });
$('#recExport').addEventListener('click', () => {
  const rows = recSorted();
  const head = ['时间', '平台', '模型', '项目', '会话', '输入Token', '输出Token', '缓存命中', '合计Token'];
  const escCsv = v => '"' + String(v).replace(/"/g, '""') + '"';
  const lines = [head.join(',')].concat(rows.map(r => [fdt(r.ts), r.plat, D.models[r.mi], r.ws, r.sess, r.it, r.ot, r.ch, r.tt].map(escCsv).join(',')));
  const blob = new Blob(['\ufeff' + lines.join('\r\n')], { type: 'text/csv;charset=utf-8' });
  const a = document.createElement('a'); a.href = URL.createObjectURL(blob);
  a.download = 'token_records_' + dayKey(Date.now()) + '.csv'; a.click();
  setTimeout(() => URL.revokeObjectURL(a.href), 3000);
});
$('#ovModelAll').addEventListener('click', () => setView('models'));
$('#ovPlatAll').addEventListener('click', () => { S.plat = ''; renderFilters(); renderView(); });

/* ============================================================
   模型分析
   ============================================================ */
function renderModelsView(A) {
  const order = modelOrderAll().filter(mi => A.mTot[mi] > 0).sort((a, b) => A.mTot[b] - A.mTot[a]);
  const q = S.mdQ.toLowerCase();
  const list = order.filter(mi => !q || D.models[mi].toLowerCase().includes(q));
  const { k, dir } = S.mdSort;
  list.sort((a, b) => {
    let va, vb;
    if (k === 'name') { va = D.models[a]; vb = D.models[b]; return dir * va.localeCompare(vb); }
    const map = { tokens: A.mTot, reqs: A.mReq, sess: A.mSess, cred: A.mCred, api: A.mApi };
    va = map[k][a] || 0; vb = map[k][b] || 0; return dir * (va - vb);
  });
  $('#mdSub').textContent = list.length + ' 个模型 · 合计 ' + fmtTok(A.tot);
  const cols = [
    { k: 'name', t: '模型', n: 0 }, { k: 'tokens', t: 'Token 消耗', n: 1 }, { k: 'reqs', t: '请求次数', n: 1 },
    { k: 'sess', t: '会话', n: 1 }, { k: 'cred', t: '积分', n: 1 }, { k: 'api', t: 'API 直购价（理论）', n: 1 },
  ];
  const th = cols.map(c => '<th class="sort' + (S.mdSort.k === c.k ? ' sorted' : '') + (c.n ? ' num' : '') + '" data-k="' + c.k + '">' + c.t + '<span class="arr">' + (S.mdSort.k === c.k ? (S.mdSort.dir < 0 ? '▼' : '▲') : '') + '</span></th>').join('');
  const mx = list.length ? A.mTot[list[0]] : 1;
  const body = list.map((mi, i) => {
    const share = pct(A.mTot[mi], A.tot);
    return '<tr data-mi="' + mi + '">' +
      '<td class="name" title="' + esc(D.models[mi]) + '">' + esc(D.models[mi]) + '</td>' +
      '<td class="num"><div style="display:flex;align-items:center;gap:8px;justify-content:flex-end"><span style="flex:none;font-weight:600;color:var(--ink)">' + fmtTok(A.mTot[mi]) + '</span>' +
      '<span style="width:120px;height:8px;border-radius:4px;background:var(--empty);overflow:hidden;flex:none"><i style="display:block;height:100%;width:' + Math.max(1, A.mTot[mi] / mx * 100).toFixed(1) + '%;background:' + MODEL_PALETTE[i % MODEL_PALETTE.length] + ';border-radius:4px"></i></span>' +
      '<span style="flex:none;width:44px;text-align:right;color:var(--ink3)">' + share.toFixed(1) + '%</span></div></td>' +
      '<td class="num">' + nf(A.mReq[mi]) + '</td>' +
      '<td class="num">' + nf(A.mSess[mi]) + '</td>' +
      '<td class="num">' + (A.mCred[mi] ? fmtCredits(A.mCred[mi]) : '—') + '</td>' +
      '<td class="num">' + (A.mApi[mi] ? fmtYuan(A.mApi[mi]) : '—') + '</td></tr>';
  }).join('');
  $('#mdTableWrap').innerHTML = list.length
    ? '<table class="rt mtable"><thead><tr>' + th + '</tr></thead><tbody>' + body + '</tbody></table>'
    : '<div class="empty">没有匹配的模型</div>';
  $('#mdTableWrap').querySelectorAll('th.sort').forEach(th2 => th2.addEventListener('click', () => {
    const kk = th2.dataset.k;
    if (S.mdSort.k === kk) S.mdSort.dir *= -1; else { S.mdSort.k = kk; S.mdSort.dir = kk === 'name' ? 1 : -1; }
    renderModelsView(A);
  }));
  $('#mdTableWrap').querySelectorAll('tbody tr').forEach(tr => tr.addEventListener('click', () => openModelDrawer(+tr.dataset.mi)));
  renderDist(A);
  renderModelType(A);
}
$('#mdSearch').addEventListener('input', e => { S.mdQ = e.target.value.trim(); renderView(); });

/* 单次请求分布：每个模型一条分布形状（各自归一），50% 与 90% 分位 */
function renderDist(A) {
  const svg = $('#distSvg'); const W = svg.clientWidth || 500;
  svg.setAttribute('viewBox', '0 0 ' + W + ' 320');
  const B = rangeBounds();
  const bym = {};
  for (const s of D.sess) {
    if (!sessPass(s)) continue;
    for (const r of s.r) {
      if (!inRange(r, B) || !modelPass(r)) continue;
      (bym[r[1]] = bym[r[1]] || []).push(r[2]);
    }
  }
  const rows = Object.keys(bym).map(Number).sort((a, b) => bym[b].length - bym[a].length).slice(0, 8);
  if (!rows.length) { svg.innerHTML = '<text x="16" y="30" font-size="12" fill="var(--ink3)">该时间范围内无数据</text>'; svg.setAttribute('height', 60); return; }
  const st = rows.map(m => {
    const a = bym[m].slice().sort((x, y) => x - y); const n = a.length;
    const p = q => a[Math.min(n - 1, Math.ceil(q * n) - 1)];
    return { m, n, p50: p(.5), p90: p(.9) };
  });
  const all = []; rows.forEach(m => all.push(...bym[m]));
  const sorted = all.slice().sort((a, b) => a - b);
  const gpct = q => sorted[Math.min(sorted.length - 1, Math.ceil(q * sorted.length) - 1)];
  const gp50 = gpct(.5), gp90 = gpct(.9);
  const cap = Math.max(1e5, Math.ceil(gpct(.995) * 1.06 / 5e4) * 5e4);
  const nameW = Math.min(140, Math.max(...rows.map(m => D.models[m].length)) * 7.2 + 8);
  const cntX = nameW + 8, x50 = cntX + 52, x90 = x50 + 62, lw = x90 + 84, barW = 56;
  const X = v => lw + (W - lw - 8) * Math.min(1, v / cap);
  const pScale = Math.max(st.reduce((a, s) => Math.max(a, s.p90), 0), 1);
  const rh = 42, bh = 22, pT = 22;
  const axY = pT + st.length * rh + 2;
  const K = 36, cntM = st.map(() => new Array(K).fill(0));
  for (let ri = 0; ri < st.length; ri++) for (const v of bym[st[ri].m]) { const i = Math.min(K - 1, Math.floor(v / cap * K)); cntM[ri][i]++; }
  let out = '<line x1="' + X(gp50).toFixed(1) + '" y1="' + (pT - 8) + '" x2="' + X(gp50).toFixed(1) + '" y2="' + axY + '" stroke="var(--c-bad)" stroke-width="1" stroke-dasharray="3 3"/>' +
    '<text x="' + (X(gp50) + 4).toFixed(1) + '" y="' + (pT - 4) + '" font-size="11" fill="var(--ink3)">全局 50% · ' + fmtTok(gp50) + '</text>' +
    '<text x="0" y="' + (pT - 4) + '" font-size="11" fill="var(--ink3)">模型</text>' +
    '<text x="' + cntX + '" y="' + (pT - 4) + '" font-size="11" fill="var(--ink3)">次数</text>' +
    '<text x="' + x50 + '" y="' + (pT - 4) + '" font-size="11" fill="var(--ink3)">50%</text>' +
    '<text x="' + x90 + '" y="' + (pT - 4) + '" font-size="11" fill="var(--ink3)">90%</text>';
  st.forEach((s, ri) => {
    const col = MODEL_PALETTE[ri % MODEL_PALETTE.length];
    const baseY = pT + ri * rh + 26;
    const raw = cntM[ri], sm = raw.map((v, i) => ((raw[i - 1] || 0) + 2 * v + (raw[i + 1] || 0)) / 4);
    const mx = Math.max(...sm, 1e-9);
    let d = 'M' + lw.toFixed(1) + ' ' + baseY;
    for (let i = 0; i < K; i++) { const x = lw + (W - lw - 8) * (i + 0.5) / K; d += ' L' + x.toFixed(1) + ' ' + (baseY - sm[i] / mx * bh).toFixed(1); }
    d += ' L' + (W - 8).toFixed(1) + ' ' + baseY + ' Z';
    const tip = D.models[s.m] + '\n' + nf(s.n) + ' 次 · 50% ' + fmtTok(s.p50) + ' · 90% ' + fmtTok(s.p90);
    out += '<path d="' + d + '" fill="' + col + '" fill-opacity="0.3" stroke="' + col + '" stroke-width="0.9" data-tip="' + esc(tip) + '"/>' +
      '<line x1="' + X(s.p50).toFixed(1) + '" y1="' + (baseY - bh - 1) + '" x2="' + X(s.p50).toFixed(1) + '" y2="' + baseY + '" stroke="' + col + '" stroke-width="1.8"/>' +
      '<circle cx="' + X(s.p90).toFixed(1) + '" cy="' + (baseY - 4) + '" r="2.4" fill="var(--ink3)"/>' +
      '<text x="0" y="' + (baseY - 6) + '" font-size="11.5" fill="var(--ink)">' + esc(D.models[s.m]) + '</text>' +
      '<text x="' + cntX + '" y="' + (baseY - 6) + '" font-size="11.5" fill="var(--ink)">' + nf(s.n) + '</text>' +
      '<text x="' + x50 + '" y="' + (baseY - 10) + '" font-size="12" fill="var(--ink)">' + fmtTok(s.p50) + '</text>' +
      '<rect x="' + x50 + '" y="' + (baseY - 6) + '" width="' + barW + '" height="5" rx="2" fill="var(--empty)"/>' +
      '<rect x="' + x50 + '" y="' + (baseY - 6) + '" width="' + Math.max(1.2, s.p50 / pScale * barW).toFixed(1) + '" height="5" rx="2" fill="' + col + '"/>' +
      '<text x="' + x90 + '" y="' + (baseY - 10) + '" font-size="12" fill="var(--ink)">' + fmtTok(s.p90) + '</text>' +
      '<rect x="' + x90 + '" y="' + (baseY - 6) + '" width="' + barW + '" height="5" rx="2" fill="var(--empty)"/>' +
      '<rect x="' + x90 + '" y="' + (baseY - 6) + '" width="' + Math.max(1.2, s.p90 / pScale * barW).toFixed(1) + '" height="5" rx="2" fill="' + col + '" fill-opacity="0.5"/>';
  });
  let tks = '<line x1="' + lw + '" y1="' + axY + '" x2="' + (W - 8) + '" y2="' + axY + '" stroke="var(--line-2)"/>';
  const stepT = 1e5;
  for (let v = 0; v <= cap; v += stepT) {
    const x = X(v);
    tks += '<line x1="' + x.toFixed(1) + '" y1="' + axY + '" x2="' + x.toFixed(1) + '" y2="' + (axY + 3) + '" stroke="var(--line-2)"/>' +
      '<text x="' + x.toFixed(1) + '" y="' + (axY + 14) + '" font-size="10.5" fill="var(--ink3)" text-anchor="middle">' + (v === 0 ? '0' : (v / 1e4) + '万') + '</text>';
  }
  const H = axY + 20;
  svg.setAttribute('viewBox', '0 0 ' + W + ' ' + H); svg.setAttribute('height', H);
  svg.innerHTML = out + tks;
  svg.querySelectorAll('[data-tip]').forEach(el => bindTip(el, el.dataset.tip));
  $('#distSub').textContent = 'TOP ' + st.length + ' 模型 · 共 ' + nf(all.length) + ' 次';
  $('#distFoot').textContent = '每模型一条分布形状（各自归一）· 竖线 = 该模型 50% 分位 · 圆点 = 90% 分位 · 虚线 = 全局 50% 分位';
}
/* 模型 × Token 类型构成：每个模型一条堆叠横条（输入未命中 / 缓存读取 / 输出） */
function renderModelType(A) {
  const order = modelOrderAll().filter(mi => A.mTot[mi] > 0).sort((a, b) => A.mTot[b] - A.mTot[a]).slice(0, 10);
  if (!order.length) { $('#mdTypeHost').innerHTML = '<div class="empty">该时间范围内无数据</div>'; return; }
  const mx = A.mTot[order[0]];
  let h = '<div class="rank" style="gap:12px">';
  for (const mi of order) {
    const inp = A.mIn[mi], out = A.mOut[mi], hit = A.mHit[mi];
    const rest = Math.max(0, inp - hit), tt = A.mTot[mi];
    const w = tt / mx * 100;
    const p1 = rest / tt * 100, p2 = hit / tt * 100, p3 = out / tt * 100;
    h += '<div class="rank-row static" style="grid-template-columns:1fr auto" title="' + esc(D.models[mi]) + '">' +
      '<div class="rank-name">' + esc(D.models[mi]) + '</div>' +
      '<div class="rank-nums"><b>' + fmtTok(tt) + '</b><em>' + (A.inp ? (hit / (A.inp || 1) * 100).toFixed(0) + '% 缓存' : '—') + '</em></div>' +
      '<div class="rank-bar" style="width:' + w.toFixed(1) + '%;display:flex;background:transparent">' +
      '<i style="width:' + p1.toFixed(1) + '%;background:var(--c-in);border-radius:4px 0 0 4px;min-width:0"></i>' +
      '<i style="width:' + p2.toFixed(1) + '%;background:var(--c-cr);border-radius:0;min-width:0"></i>' +
      '<i style="width:' + p3.toFixed(1) + '%;background:var(--c-out);border-radius:0 4px 4px 0;min-width:0"></i></div></div>';
  }
  h += '</div><div class="chart-legend" style="margin-top:14px"><span class="lg"><i style="background:var(--c-in)"></i>输入（未命中）</span><span class="lg"><i style="background:var(--c-cr)"></i>缓存读取</span><span class="lg"><i style="background:var(--c-out)"></i>输出</span></div>';
  $('#mdTypeHost').innerHTML = h;
}

/* ============================================================
   项目分析
   ============================================================ */
function renderProjectsView(A) {
  const mode = S.pjMode; // project | session
  const q = S.pjQ.toLowerCase();
  // 项目行
  let rows = Object.keys(A.wsTot).map(w => {
    const x = A.wsTot[w];
    return { w, name: D.ws[w] || '—', tot: x.tot, req: x.req, sess: x.sess.size, cred: x.cred, inp: x.in, out: x.out, hit: x.hit };
  }).sort((a, b) => b.tot - a.tot);
  if (mode === 'session') {
    rows = A.sessAgg.map(x => ({ w: x.s.w, name: x.s.t || '(无标题会话)', tot: x.tt, req: x.tn, sess: 1, cred: 0, sid: x.s.id, plat: x.plat, first: x.first, last: x.last }))
      .sort((a, b) => b.tot - a.tot);
  }
  if (q) rows = rows.filter(r => r.name.toLowerCase().includes(q));
  const total = A.tot;
  const top = rows.slice(0, 10);
  // 排行（前 10）
  const mx = top.length ? top[0].tot : 1;
  $('#pjRank').innerHTML = top.map((r, i) =>
    '<div class="rank-row" data-w="' + esc(r.w) + '" data-name="' + esc(r.name) + '">' +
    '<div class="rank-name"><span class="rk">' + (i + 1) + '</span>' + esc(r.name) + '</div>' +
    '<div class="rank-nums"><b>' + fmtTok(r.tot) + '</b><em>' + fmtPct(r.tot, total) + '</em></div>' +
    '<div class="rank-bar"><i style="width:' + Math.max(1, r.tot / mx * 100).toFixed(1) + '%"></i></div></div>'
  ).join('') || '<div class="empty">该时间范围内无数据</div>';
  $('#pjRank').querySelectorAll('.rank-row').forEach(r => r.addEventListener('click', () => {
    if (mode === 'project') openProjectDrawer(+r.dataset.w); else openSessionDrawer(r.dataset.name);
  }));
  // 表格
  const cols = mode === 'project'
    ? [{ k: 'name', t: '项目' }, { k: 'tot', t: 'Token 消耗', n: 1 }, { k: 'req', t: '请求次数', n: 1 }, { k: 'sess', t: '会话', n: 1 }, { k: 'share', t: '使用占比', n: 1 }]
    : [{ k: 'name', t: '会话' }, { k: 'tot', t: 'Token 消耗', n: 1 }, { k: 'req', t: '请求次数', n: 1 }, { k: 'share', t: '使用占比', n: 1 }];
  const th = cols.map(c => '<th class="sort' + (S.pjSort.k === c.k ? ' sorted' : '') + (c.n ? ' num' : '') + '" data-k="' + c.k + '">' + c.t + '<span class="arr">' + (S.pjSort.k === c.k ? (S.pjSort.dir < 0 ? '▼' : '▲') : '') + '</span></th>').join('');
  const { k, dir } = S.pjSort;
  rows = rows.slice().sort((a, b) => {
    if (k === 'name') return dir * a.name.localeCompare(b.name);
    if (k === 'share') return dir * (a.tot - b.tot);
    return dir * ((a[k] || 0) - (b[k] || 0));
  });
  const pages = Math.max(1, Math.ceil(rows.length / 20));
  if (S.pjPage > pages) S.pjPage = pages;
  const page = rows.slice((S.pjPage - 1) * 20, S.pjPage * 20);
  const body = page.map(r =>
    '<tr data-w="' + esc(r.w) + '" data-name="' + esc(r.name) + '">' +
    '<td class="name" title="' + esc(r.name) + '">' + esc(r.name) + '</td>' +
    '<td class="num" style="font-weight:600;color:var(--ink)">' + fmtTok(r.tot) + '</td>' +
    '<td class="num">' + nf(r.req) + '</td>' +
    (mode === 'project' ? '<td class="num">' + nf(r.sess) + '</td>' : '') +
    '<td class="num">' + fmtPct(r.tot, total) + '</td></tr>'
  ).join('');
  $('#pjTableWrap').innerHTML = rows.length
    ? '<table class="rt"><thead><tr>' + th + '</tr></thead><tbody>' + body + '</tbody></table>' +
      '<div class="pager" style="padding:0 12px"><span>第 ' + S.pjPage + ' / ' + pages + ' 页 · 共 ' + nf(rows.length) + ' 项</span><div class="pg-btns"><button data-p="' + (S.pjPage - 1) + '"' + (S.pjPage <= 1 ? ' disabled' : '') + '>‹</button><button data-p="' + (S.pjPage + 1) + '"' + (S.pjPage >= pages ? ' disabled' : '') + '>›</button></div></div>'
    : '<div class="empty">没有匹配的项目</div>';
  $('#pjTableWrap').querySelectorAll('th.sort').forEach(th2 => th2.addEventListener('click', () => {
    const kk = th2.dataset.k;
    if (S.pjSort.k === kk) S.pjSort.dir *= -1; else { S.pjSort.k = kk; S.pjSort.dir = kk === 'name' ? 1 : -1; }
    renderProjectsView(A);
  }));
  $('#pjTableWrap').querySelectorAll('tbody tr').forEach(tr => tr.addEventListener('click', () => {
    if (mode === 'project') openProjectDrawer(+tr.dataset.w); else openSessionDrawer(tr.dataset.name);
  }));
  $('#pjTableWrap').querySelectorAll('.pager button[data-p]').forEach(b => b.addEventListener('click', () => {
    const p = +b.dataset.p; if (p >= 1 && p <= pages) { S.pjPage = p; renderProjectsView(A); }
  }));
  $('#pjSub').textContent = (mode === 'project' ? rows.length + ' 个项目' : rows.length + ' 个会话') + ' · 合计 ' + fmtTok(total);
}
$('#pjSearch').addEventListener('input', e => { S.pjQ = e.target.value.trim(); S.pjPage = 1; renderView(); });
function renderPjMode() {
  $('#pjMode').innerHTML = [['project', '按项目'], ['session', '按会话']].map(m =>
    '<button data-v="' + m[0] + '" class="' + (S.pjMode === m[0] ? 'on' : '') + '">' + m[1] + '</button>').join('');
  $$('#pjMode button').forEach(b => b.addEventListener('click', () => {
    S.pjMode = b.dataset.v; S.pjPage = 1; S.pjSort = { k: 'tot', dir: -1 }; renderPjMode(); renderView();
  }));
}

/* ============================================================
   积分与成本
   ============================================================ */
function renderCreditView(A) {
  const scopeQ = S.plat === 'Qoder' || (S.acct >= 0 && D.accts[S.acct] === 'Qoder');
  const mixed = !S.plat && S.acct < 0 && A.ocredQ > 0 && A.ocredWB > 0;
  const showCred = scopeQ ? A.ocredQ : A.ocred;
  const yuanLo = A.ocredWB * MEMB.yr, yuanHi = A.ocredWB * MEMB.hi;
  const cover = A.reqs ? Math.round(A.ocredN / A.reqs * 100) : 0;
  $('#credSub').textContent = '三类金额分别统计，不可互换';
  $('#caliber').innerHTML = [
    { k: '官方实际积分', c: 'var(--c-credits)', v: fmtCredits(showCred), s: '日志逐请求 credit 汇总 · 覆盖率 ' + cover + '%' + (mixed ? ' · WB + Qoder 独立计费' : '') },
    { k: '积分折合人民币', c: 'var(--c-credits)', v: scopeQ ? '—' : (fmtYuan(yuanLo) + ' ~ ' + fmtYuan(yuanHi)), s: scopeQ ? 'Qoder 积分不折算' : ('按 ' + MEMB.hi + ' 元/积分（原价）~ ' + MEMB.yr + ' 元/积分（年包）') },
    { k: '同用量 API 直购价（理论）', c: 'var(--c-cost)', v: scopeQ ? '—' : fmtYuan(A.cost), s: scopeQ ? '无外部 API 牌价' : '按厂商牌价计算，非实际支出' },
  ].map(x =>
    '<div class="cl"><div class="cl-k"><i style="background:' + x.c + '"></i>' + x.k + '</div><div class="cl-v">' + x.v + '</div><div class="cl-s">' + x.s + '</div></div>'
  ).join('');
  $('#caliberFoot').innerHTML = '「官方实际积分」= 日志逐请求 credit 汇总，与 App 账单同源；「积分折合人民币」按会员档位单价折算（仅 WB 口径）；' +
    '「API 直购价」为按厂商牌价的理论费用，非实际支出。缓存命中部分按缓存价计，不重复计费。' +
    (A.saved > 0 ? ' 窗口内缓存命中按输入价折算可省 ' + fmtYuan(A.saved) + '。' : '');

  // 积分排行：按模型
  const mOrder = D.models.map((m, i) => i).filter(i => A.mCred[i] > 0).sort((a, b) => A.mCred[b] - A.mCred[a]).slice(0, 8);
  const mTotC = A.creds || 1;
  const mmx = mOrder.length ? A.mCred[mOrder[0]] : 1;
  $('#credModelRank').innerHTML = mOrder.map((mi, i) =>
    '<div class="rank-row" data-mi="' + mi + '" title="' + esc(D.models[mi]) + '">' +
    '<div class="rank-name"><span class="rk">' + (i + 1) + '</span>' + esc(D.models[mi]) + '</div>' +
    '<div class="rank-nums"><b>' + fmtCredits(A.mCred[mi]) + '</b><em>' + fmtPct(A.mCred[mi], mTotC) + '</em></div>' +
    '<div class="rank-bar"><i style="width:' + Math.max(1, A.mCred[mi] / mmx * 100).toFixed(1) + '%;background:' + MODEL_PALETTE[i % MODEL_PALETTE.length] + '"></i></div></div>'
  ).join('') || '<div class="empty">无积分数据</div>';
  $('#credModelRank').querySelectorAll('.rank-row').forEach(r => r.addEventListener('click', () => openModelDrawer(+r.dataset.mi)));

  // 按项目
  const pOrder = Object.keys(A.wsTot).filter(w => A.wsTot[w].cred > 0).sort((a, b) => A.wsTot[b].cred - A.wsTot[a].cred).slice(0, 8);
  const pmx = pOrder.length ? A.wsTot[pOrder[0]].cred : 1;
  $('#credProjRank').innerHTML = pOrder.map((w, i) =>
    '<div class="rank-row" data-w="' + esc(w) + '">' +
    '<div class="rank-name"><span class="rk">' + (i + 1) + '</span>' + esc(D.ws[w] || '—') + '</div>' +
    '<div class="rank-nums"><b>' + fmtCredits(A.wsTot[w].cred) + '</b><em>' + fmtPct(A.wsTot[w].cred, mTotC) + '</em></div>' +
    '<div class="rank-bar"><i style="width:' + Math.max(1, A.wsTot[w].cred / pmx * 100).toFixed(1) + '%;background:var(--c-credits)"></i></div></div>'
  ).join('') || '<div class="empty">无积分数据</div>';
  $('#credProjRank').querySelectorAll('.rank-row').forEach(r => r.addEventListener('click', () => openProjectDrawer(+r.dataset.w)));

  // 各账号消耗
  const aKeys = Object.keys(A.acctTot).map(Number).filter(k => A.acctTot[k].tot > 0).sort((a, b) => A.acctTot[b].tot - A.acctTot[a].tot);
  const amx = aKeys.length ? A.acctTot[aKeys[0]].tot : 1;
  $('#acctRank').innerHTML = aKeys.map((ai, i) => {
    const x = A.acctTot[ai];
    const nm = ai >= 0 ? (D.accts[ai] || '账号 ' + ai) : '未知 / 未归属';
    return '<div class="rank-row' + (ai >= 0 ? '' : ' static') + '" data-acct="' + ai + '">' +
      '<div class="rank-name"><span class="rk">' + (i + 1) + '</span>' + esc(nm) + '</div>' +
      '<div class="rank-nums"><b>' + fmtTok(x.tot) + '</b><em>' + fmtPct(x.tot, A.tot) + '</em></div>' +
      '<div class="rank-bar"><i style="width:' + Math.max(1, x.tot / amx * 100).toFixed(1) + '%;background:var(--c-in)"></i></div></div>';
  }).join('') || '<div class="empty">该时间范围内无数据</div>';
  $('#acctRank').querySelectorAll('.rank-row[data-acct]').forEach(r => r.addEventListener('click', () => {
    const v = +r.dataset.acct; S.acct = (S.acct === v ? -1 : v); renderFilters(); renderView();
  }));

  // 口径说明
  const fmKeys = Object.keys(FITM).sort((a, b) => FITM[b].n - FITM[a].n).slice(0, 3);
  const fitTxt = fmKeys.length
    ? '本机逐模型实测计费（回归 R² 按模型内计算）：' + fmKeys.map(m => esc(m) + ' 每 1M 输入 ' + FITM[m].a + ' / 每 1M 输出 ' + FITM[m].b + ' 积分（R²=' + FITM[m].r2 + '）').join('；') + '。'
    : '本机样本不足，未做计费公式回归。';
  $('#fnCreditBody').innerHTML =
    '<b>官方实际积分</b>：日志逐请求 credit 汇总（覆盖率 ' + cover + '%），与 App 账单同源。' + fitTxt +
    '<br><b>积分单价</b>：1 积分 ≈ ' + MEMB.hi + ' 元（月付原价）／' + MEMB.mo + '（连续包月）／' + MEMB.yr + '（连续包年）。来源：' + esc(MEMB.src || '—') + '。' +
    '<br><b>同用量 API 直购价</b>：按厂商牌价的理论费用，非实际支出。价格源：' + esc(PRICE_SRC || '内置表') + '。缓存命中部分按缓存价计，缓存写入不重复计费。' +
    (QM.estReq > 0 ? '<br><b>Qoder 口径</b>：新版客户端/CLI 的日志把 token 字段恒写成 0，本页按每条请求的 <code>context_usage_ratio</code> × 会话校准窗口（200k / 400k / 1M）估算输入，输出按回复文本长度估算；请求数、会话与积分取自日志原文（全量 估算 ' + nf(QM.estReq) + ' 条 / 精确 ' + nf(QM.exactReq) + ' 条）。' + (QM.gate ? '用户环境变量 QODERCN_EXPOSE_TOKEN_USAGE=1 已写入（重启 Qoder 后新会话生效）。' : '设置 QODERCN_EXPOSE_TOKEN_USAGE=1 并重启 Qoder 后，新会话可记录真实 token。') + ' 跨平台合计时，WorkBuddy 与 Qoder 的「积分」各自独立计费，不可互换；金额估算与 API 直购价仅按 WorkBuddy 统计，Qoder 不参与折算。' : '');
}

/* ============================================================
   抽屉：模型详情 / 项目详情 / 会话详情
   ============================================================ */
let _drawerKind = null, _drawerArg = null;
function openDrawer(html) {
  $('#drBody').innerHTML = html;
  $('#drawer').classList.add('on'); $('#drawer').setAttribute('aria-hidden', 'false'); $('#drawerMask').classList.add('on');
}
function closeDrawer() {
  $('#drawer').classList.remove('on'); $('#drawer').setAttribute('aria-hidden', 'true'); $('#drawerMask').classList.remove('on');
}
$('#drClose').addEventListener('click', closeDrawer);
$('#drawerMask').addEventListener('click', closeDrawer);
host.addEventListener('keydown', e => { if (e.key === 'Escape') closeDrawer(); });

function sparkSVG(pts, color) {
  const W = 500, H = 110, pL = 6, pR = 6, pT = 8, pB = 16;
  if (!pts.length) return '<div class="empty" style="padding:14px 0">无趋势数据</div>';
  const mx = Math.max(1, ...pts.map(p => p[1]));
  const n = pts.length;
  const x = i => pL + (W - pL - pR) * (n === 1 ? 0.5 : i / (n - 1));
  const y = v => pT + (H - pT - pB) * (1 - v / mx);
  const line = pts.map((p, i) => (i ? 'L' : 'M') + x(i).toFixed(1) + ' ' + y(p[1]).toFixed(1)).join(' ');
  const area = line + ' L' + x(n - 1).toFixed(1) + ' ' + (H - pB) + ' L' + x(0).toFixed(1) + ' ' + (H - pB) + ' Z';
  let ticks = '';
  const step = Math.max(1, Math.ceil(n / 5));
  pts.forEach((p, i) => { if (i % step === 0 || i === n - 1) ticks += '<text x="' + x(i).toFixed(1) + '" y="' + (H - 3) + '" text-anchor="middle" font-size="9.5" fill="var(--ink3)">' + esc(p[2]) + '</text>'; });
  return '<svg class="dr-chart" viewBox="0 0 ' + W + ' ' + H + '" preserveAspectRatio="none">' +
    '<path d="' + area + '" fill="' + color + '" fill-opacity="0.12"/><path d="' + line + '" fill="none" stroke="' + color + '" stroke-width="1.8"/>' +
    ticks + '</svg>';
}
function drStats(items) {
  return '<div class="dr-stats">' + items.map(x =>
    '<div class="dr-stat"><div class="ds-k">' + x.k + '</div><div class="ds-v">' + x.v + (x.u ? '<small>' + x.u + '</small>' : '') + '</div></div>'
  ).join('') + '</div>';
}
function drList(rows, color) {
  const mx = rows.length ? Math.max(...rows.map(r => r.v)) : 1;
  return '<div class="dr-list">' + rows.map(r =>
    '<div class="dl-row"><span class="dl-n" title="' + esc(r.n) + '">' + esc(r.n) + '</span>' +
    '<span style="width:80px;height:6px;border-radius:3px;background:var(--empty);overflow:hidden;flex:none"><i style="display:block;height:100%;width:' + Math.max(2, r.v / mx * 100).toFixed(1) + '%;background:' + (r.c || color) + ';border-radius:3px"></i></span>' +
    '<b>' + r.s + '</b><em>' + (r.e || '') + '</em></div>'
  ).join('') + '</div>';
}
function openModelDrawer(mi, ts) {
  _drawerKind = 'model'; _drawerArg = { mi, ts };
  const A = _LASTA || aggregate();
  const name = D.models[mi];
  const B = rangeBounds();
  // 趋势（按天）
  const byDay = new Map(); let tot = 0, req = 0, inp = 0, out = 0, hit = 0, cred = 0, cost = 0;
  const byWs = {}, byPlat = {};
  for (const s of D.sess) {
    if (!sessPass(s)) continue;
    for (const r of s.r) {
      if (r[1] !== mi || !inRange(r, B)) continue;
      const ts2 = r[0] * 60000; const dk = dayKey(ts2);
      byDay.set(dk, (byDay.get(dk) || 0) + r[2]);
      tot += r[2]; req++; inp += r[3]; out += r[4]; hit += Math.min(r[5] || 0, r[3]);
      const cr = r[7] != null ? r[7] : creditOf(mi, r[2]); cred += cr;
      cost += apiCostOf(mi, r[3], r[4], r[5], r[6], platOf(s));
      const w = D.ws[s.w] || '—'; (byWs[w] = byWs[w] || { v: 0, cred: 0 }); byWs[w].v += r[2]; byWs[w].cred += cr;
      const p = platOf(s); (byPlat[p] = byPlat[p] || { v: 0 }); byPlat[p].v += r[2];
    }
  }
  const pts = Array.from(byDay.entries()).sort((a, b) => a[0] < b[0] ? -1 : 1).map(([d, v]) => [d, v, d.slice(5)]);
  const wsRows = Object.entries(byWs).sort((a, b) => b[1].v - a[1].v).slice(0, 6).map(([n, x]) => ({ n, v: x.v, s: fmtTok(x.v), e: fmtPct(x.v, tot) }));
  const platRows = Object.entries(byPlat).sort((a, b) => b[1].v - a[1].v).map(([n, x]) => ({ n, v: x.v, s: fmtTok(x.v), e: fmtPct(x.v, tot), c: platColor(n) }));
  const hitRate = inp ? hit / inp * 100 : 0;
  $('#drTitle').textContent = name;
  $('#drSub').textContent = '模型详情 · ' + (B.label || '当前窗口') + ' · 按 ' + (S.plat || '全部平台') + (S.acct >= 0 ? ' / ' + D.accts[S.acct] : '');
  $('#drBody').innerHTML =
    drStats([
      { k: 'Token 消耗', v: fmtTok(tot) }, { k: '请求次数', v: nf(req) },
      { k: '输入 / 输出', v: fmtTok(inp) + ' / ' + fmtTok(out) },
      { k: '缓存命中率', v: hitRate.toFixed(1), u: '%' },
      { k: '积分', v: cred ? fmtCredits(cred) : '—' }, { k: 'API 直购价（理论）', v: cost ? fmtYuan(cost) : '—' },
    ]) +
    '<div class="dr-sec">消耗趋势（按天）</div>' + sparkSVG(pts, MODEL_PALETTE[0]) +
    '<div class="dr-sec">按项目</div>' + (wsRows.length ? drList(wsRows, MODEL_PALETTE[0]) : '<div class="empty" style="padding:10px 0">—</div>') +
    '<div class="dr-sec">按平台</div>' + (platRows.length ? drList(platRows, 'var(--c-in)') : '<div class="empty" style="padding:10px 0">—</div>') +
    '<div class="dr-note">' + (ts ? '已定位到所选记录时间点。' : '') + '统计口径：' + esc(B.label || '当前窗口') + '；缓存命中为输入的子集。</div>';
  openDrawer($('#drBody').innerHTML);
}
function openProjectDrawer(wi) {
  _drawerKind = 'project'; _drawerArg = wi;
  const A = _LASTA || aggregate();
  const name = D.ws[wi] || '—';
  const B = rangeBounds();
  let tot = 0, req = 0, cred = 0, inp = 0, out = 0, hit = 0, ns = 0;
  const byModel = {}, byDay = new Map(), sess = [];
  for (const x of A.sessAgg) {
    if (x.s.w !== wi) continue;
    ns++; sess.push(x);
    tot += x.tt; req += x.tn;
    for (const r of x.s.r) {
      if (!inRange(r, B) || !modelPass(r)) continue;
      const nm = D.models[r[1]];
      const m = byModel[nm] || (byModel[nm] = { v: 0, cred: 0, req: 0, hit: 0, inp: 0 });
      m.v += r[2]; m.req++; m.inp += r[3]; m.hit += Math.min(r[5] || 0, r[3]);
      m.cred += r[7] != null ? r[7] : creditOf(r[1], r[2]);
      inp += r[3]; out += r[4]; hit += Math.min(r[5] || 0, r[3]); cred += r[7] != null ? r[7] : creditOf(r[1], r[2]);
      const dk = dayKey(r[0] * 60000); byDay.set(dk, (byDay.get(dk) || 0) + r[2]);
    }
  }
  const mRows = Object.entries(byModel).sort((a, b) => b[1].v - a[1].v).slice(0, 6).map(([n, x]) => ({ n, v: x.v, s: fmtTok(x.v), e: fmtPct(x.v, tot), c: 'var(--c-in)' }));
  const sRows = sess.sort((a, b) => b.tt - a.tt).slice(0, 8).map(x => ({ n: x.s.t || '(无标题会话)', v: x.tt, s: fmtTok(x.tt), e: x.tn + ' 轮', c: 'var(--c-in)' }));
  const pts = Array.from(byDay.entries()).sort((a, b) => a[0] < b[0] ? -1 : 1).map(([d, v]) => [d, v, d.slice(5)]);
  $('#drTitle').textContent = name;
  $('#drSub').textContent = '项目详情 · ' + (B.label || '当前窗口') + ' · ' + nf(ns) + ' 个会话';
  $('#drBody').innerHTML =
    drStats([
      { k: 'Token 消耗', v: fmtTok(tot) }, { k: '请求次数', v: nf(req) },
      { k: '会话数', v: nf(ns) }, { k: '缓存命中率', v: (inp ? hit / inp * 100 : 0).toFixed(1), u: '%' },
      { k: '积分', v: cred ? fmtCredits(cred) : '—' }, { k: '使用占比', v: fmtPct(tot, A.tot) },
    ]) +
    '<div class="dr-sec">消耗趋势（按天）</div>' + sparkSVG(pts, 'var(--c-in)') +
    '<div class="dr-sec">使用过的模型</div>' + (mRows.length ? drList(mRows, 'var(--c-in)') : '<div class="empty" style="padding:10px 0">—</div>') +
    '<div class="dr-sec">主要会话</div>' + (sRows.length ? drList(sRows, 'var(--c-cr)') : '<div class="empty" style="padding:10px 0">—</div>') +
    '<div class="dr-note">统计口径：' + esc(B.label || '当前窗口') + '；会话按消耗降序。</div>';
  openDrawer($('#drBody').innerHTML);
}
function openSessionDrawer(sessionTitle) {
  _drawerKind = 'session'; _drawerArg = sessionTitle;
  const A = _LASTA || aggregate();
  const B = rangeBounds();
  const xs = A.sessAgg.filter(x => (x.s.t || '(无标题会话)') === sessionTitle).sort((a, b) => b.tt - a.tt);
  if (!xs.length) return;
  const x = xs[0]; const s = x.s;
  const reqs = s.r.filter(r => inRange(r, B) && modelPass(r));
  const byModel = {}; let inp = 0, out = 0, hit = 0;
  for (const r of reqs) {
    const nm = D.models[r[1]]; (byModel[nm] = byModel[nm] || 0); byModel[nm] += r[2];
    inp += r[3]; out += r[4]; hit += Math.min(r[5] || 0, r[3]);
  }
  const mRows = Object.entries(byModel).sort((a, b) => b[1] - a[1]).map(([n, v]) => ({ n, v, s: fmtTok(v), e: fmtPct(v, x.tt), c: 'var(--c-in)' }));
  const pts = []; const byDay = new Map();
  for (const r of reqs) { const dk = dayKey(r[0] * 60000); byDay.set(dk, (byDay.get(dk) || 0) + r[2]); }
  for (const [d, v] of Array.from(byDay.entries()).sort((a, b) => a[0] < b[0] ? -1 : 1)) pts.push([d, v, d.slice(5)]);
  $('#drTitle').textContent = s.t || '(无标题会话)';
  $('#drSub').textContent = '会话详情 · ' + (D.ws[s.w] || '—') + ' · ' + x.plat + ' · ' + fdt(x.first * 60000) + ' → ' + fdt(x.last * 60000);
  $('#drBody').innerHTML =
    drStats([
      { k: 'Token 消耗', v: fmtTok(x.tt) }, { k: '请求次数', v: nf(x.tn) },
      { k: '输入 / 输出', v: fmtTok(inp) + ' / ' + fmtTok(out) },
      { k: '缓存命中率', v: (inp ? hit / inp * 100 : 0).toFixed(1), u: '%' },
    ]) +
    '<div class="dr-sec">消耗趋势（按天）</div>' + sparkSVG(pts, 'var(--c-in)') +
    '<div class="dr-sec">模型构成</div>' + (mRows.length ? drList(mRows, 'var(--c-in)') : '<div class="empty" style="padding:10px 0">—</div>') +
    '<div class="dr-note">同一标题可能对应多个会话，此处取消耗最高的一个。</div>';
  openDrawer($('#drBody').innerHTML);
}

/* ============================================================
   视图调度
   ============================================================ */
let _LASTA = null;
function renderView() {
  if (!D.sess.length) { renderEmpty(); return; }
  $('#viewHost').style.display = '';
  const A = aggregate(); _LASTA = A;
  if (S.view === 'overview') {
    renderKpis(A); renderTrendControls(); renderTrend(A); renderOverviewRanks(A); renderHeatControls(); renderHeat(); renderRecTable();
    $('#emptyHost').innerHTML = '';
  } else if (S.view === 'models') {
    renderModelsView(A);
  } else if (S.view === 'projects') {
    renderPjMode(); renderProjectsView(A);
  } else if (S.view === 'credit') {
    renderCreditView(A);
  }
}
function renderEmpty() {
  $('#viewHost').style.display = 'none';
  $('#emptyHost').innerHTML = '<div class="card" style="max-width:560px;margin:40px auto;text-align:left">' +
    '<div style="font-size:18px;font-weight:650;margin-bottom:8px">还没有可统计的使用数据</div>' +
    '<div style="font-size:var(--fs-body);color:var(--ink2);line-height:1.9">看板数据来自本机会话日志（<code>~/.workbuddy/projects/**/*.jsonl</code>、<code>~/.workbuddy-ai/projects/**/*.jsonl</code>、<code>~/.qoder-cn/projects/**/*.jsonl</code>）。首次使用请：<br>' +
    '1. 正常使用 WorkBuddy 跑几个任务（产生对话与工具调用）<br>2. 重新生成看板<br>3. 数据积累越久，趋势与推算越准</div>' +
    '<div style="font-size:var(--fs-cap);color:var(--ink3);margin-top:12px">检测时间 ' + esc(D.gen || '—') + ' · 本页不包含任何数据，不会外发</div></div>';
}

/* ============================================================
   数据更新（SSE / 刷新）：保留筛选与视图状态
   ============================================================ */
function applyData(nd) {
  if (!nd || !nd.sess) return;
  D = nd;
  D.models = D.models || []; D.ws = D.ws || []; D.sess = D.sess || []; D.accts = D.accts || [];
  D._platforms = D._platforms || []; D.acctPlatform = D.acctPlatform || [];
  _modelOrderAll = null; _recRows = null; _LASTA = null;
  // 保持筛选有效性
  if (S.plat && !(D._platforms || []).includes(S.plat)) S.plat = '';
  if (S.acct >= 0 && S.acct >= D.accts.length) S.acct = -1;
  if (S.model >= 0 && S.model >= D.models.length) S.model = -1;
  renderFilters(); renderView();
}


function boot() {
  const h = (opts && opts.view) ? String(opts.view) : '';
  if (VIEWS.some(v => v.v === h)) S.view = h;
  if (opts && opts.dark) root.host.classList.add('dark');
  renderTabs(); renderFilters();
  if (!D.sess.length) { renderEmpty(); return; }
  renderView();
}
let _wzT = null;
window.addEventListener('resize', () => {
  clearTimeout(_wzT); _wzT = setTimeout(() => { if (_LASTA && D.sess.length) renderView(); }, 160);
});

    /* ── 原生挂载 API（供主控制台调用）── */
    api = {
      setView: function(v){ setView(v); },
      setDark: function(d){ root.host.classList.toggle('dark', !!d); if(_LASTA && D.sess.length) renderView(); },
      setLive: function(on){ S.live = !!on; var st = $('#stamp'); if(st) st.classList.toggle('off', !S.live); },
      applyData: function(nd){ applyData(nd); },
      refresh: function(){ var b = $('#btnRefresh'); if(b) b.click(); },
      getState: function(){ return S; },
      rerender: function(){ if(_LASTA && D.sess.length) renderView(); },
      destroy: function(){ if(root) root.innerHTML = ''; }
    };
    boot();
    if(opts && opts.live) api.setLive(true);
  })(root, data, host, opts);
  return api;
};
})();
