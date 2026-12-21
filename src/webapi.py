# -*- coding: utf-8 -*-
"""
webapi.py —— HTTP 路由层（2026-10-13 从 server.py 抽出）
Handler：全部 GET/POST 路由（/api/state、/api/run、/api/account/*、/v1/* 反代…）
+ 本机来源防护（防 DNS rebinding / CSRF）。
server.py 保留启动编排（Server / _already_running / main），只负责「起服务」。
"""
import os
import sys
import json
import time
import threading
import http.server
import urllib.parse

HERE = os.path.dirname(os.path.abspath(__file__))
if HERE not in sys.path:
    sys.path.insert(0, HERE)

import data_dir
import errors   # except 兜底分支用 errors.sanitize_client_message——只 from-import 的话 NameError 会让安全网自身崩溃
from errors import DashboardError, sanitize_client_message
from registry import PORT, LOCAL_IMPORT_PLATFORMS
from logstore import log, LOG
import cred_store
from cred_store import (
    CRED_FILES, WB_LOGIN_FILE,
    read_json as _read_json, write_json as _write_json,
    wb_match as _wb_match,
    save_cred as _save_cred,
    alloc_account_name as _alloc_account_name,
    dedupe_store as _dedupe_store,
    cred_store_set as _cred_store_set,
    cred_store_remove as _cred_store_remove,
)
from tasks import (
    collect_state, run_tasks, start_job, JOBS, BLOGINS, CLAIM_JOBS,
    _invalidate_state, _has_playwright, _new_blogin, _run_blogin,
    _new_claim_job, _run_claim_job, _claim_progress,
)
from account_service import (
    _wb_store_append, _oauth_save, _dumate_web_save, _lingxi_web_save,
    _trae_oauth_save, _codearts_oauth_save, _officeace_login_save,
    _qwenwork_oauth_save, ensure_identity,
)
from platforms._util import exp_epoch as _exp_epoch

try:
    import workbuddy_login as wblogin
except Exception as _e:
    wblogin = None
    print("⚠ 未加载 workbuddy_login，网页端 WorkBuddy 短信登录将不可用：%s" % _e)

# ── oauth 各平铺模块直连（三期拆分：oauth_login.py 薄壳已删除）──────────
# 顶层只牵 stdlib + requests（可选），playwright 全部在函数内延迟导入 → 顶部导入安全。
# 命名冲突注意：tasks.start_job 是「平台签到任务」，oauth 的「登录任务」同名
# → 登录侧一律加 _oauth_ 前缀别名，调用点不再有 oauth_login.* 间接层。
try:
    from oauth_common import PROVIDERS as _OAUTH_PROVIDERS, get_job as _oauth_get_job
    from oauth_jobs import (
        start_job as _oauth_start_job, start_sms_job as _oauth_start_sms_job,
        submit_code as _oauth_submit_code,
    )
    from oauth_zcode import start_zcode_sms_job as _oauth_start_zcode
    from oauth_dumate import start_dumate_web_job as _oauth_start_dumate
    from oauth_lingxi import start_lingxi_sms_job as _oauth_start_lingxi
    from oauth_trae import start_trae_sms_job as _oauth_start_trae
    from oauth_codearts import start_codearts_sms_job as _oauth_start_codearts
    from oauth_qwenwork import start_qwenwork_sms_job as _oauth_start_qwenwork
    from oauth_officeace import (
        start_officeace_sms_job as _oauth_start_officeace,
        _officeace_autostart, _officeace_probe, _officeace_exe_path,
    )
    OAUTH_OK = True
except Exception as _e:
    OAUTH_OK = False
    print("⚠ 未加载 oauth 模块，网页授权（手机号）登录将不可用：%s" % _e)


def _allowed_hosts():
    return ("127.0.0.1:%d" % PORT, "localhost:%d" % PORT)


def _check_host_origin(headers):
    """本地 API 的跨站防护（防 DNS rebinding + 防浏览器 CSRF）。

    背景：服务只监听 127.0.0.1，但**你浏览器里打开的任意网页**都可以向
    http://127.0.0.1:8799 发跨域请求——读状态是因 CORS 被浏览器拦住，
    但「发 POST 触发任务/改凭据」拦不住（简单请求不预检），DNS rebinding
    还能让恶意域名整体接管本端口。两层校验：
      ① Host 头必须为本机（DNS rebinding 时 Host=恶意域名 → 直接拒）
      ② POST 的 Origin/Referer（浏览器必带其一）必须为本机；
         都不带 = 非浏览器客户端（curl / 脚本），放行，不影响命令行用法。
    """
    host = str(headers.get("Host") or "").strip().lower()
    if host not in _allowed_hosts():
        return False
    if headers.get("Origin"):
        origin = str(headers.get("Origin")).strip().lower()
        ok = origin in ("http://127.0.0.1:%d" % PORT, "http://localhost:%d" % PORT)
        return ok
    if headers.get("Referer"):
        ref = str(headers.get("Referer")).strip().lower()
        # 只认带「/」的前缀：不带斜杠会让 http://127.0.0.1:PORT.evil.com/ 绕过
        ok = ref.startswith(("http://127.0.0.1:%d/" % PORT,
                             "http://localhost:%d/" % PORT))
        return ok
    return True


class Handler(http.server.BaseHTTPRequestHandler):
    def _guard(self):
        if _check_host_origin(self.headers):
            return True
        try:
            self._send(403, {"error": "已拒绝非本机来源的请求（防 DNS rebinding / CSRF）"})
        except Exception:
            pass
        return False

    def _send(self, code, body, ctype="application/json; charset=utf-8"):
        if isinstance(body, (dict, list)):
            body = json.dumps(body, ensure_ascii=False)
        raw = body.encode("utf-8") if isinstance(body, str) else body
        try:
            self.send_response(code)
            self.send_header("Content-Type", ctype)
            self.send_header("Content-Length", str(len(raw)))
            self.send_header("Cache-Control", "no-store")
            self.end_headers()
            self.wfile.write(raw)
        except (BrokenPipeError, ConnectionAbortedError, ConnectionResetError):
            # 客户端（浏览器/iframe）提前断开：正常现象，不刷堆栈
            pass

    def _begin_stream(self, status=200, ctype="text/event-stream; charset=utf-8"):
        """SSE 响应头（openai_proxy 用）。ThreadingTCPServer 每请求一线程，
        长流式不阻塞看板其它请求。

        ⚠ 本服务是 HTTP/1.0，且 SSE 没有 Content-Length/chunked 分帧：
        不能声明 keep-alive，否则客户端在 [DONE] 之后等不到 EOF——curl 实测
        60s 超时、部分客户端直接报「网络连接失败」。必须由服务端关连接收尾。
        """
        self.send_response(status)
        self.send_header("Content-Type", ctype)
        self.send_header("Cache-Control", "no-cache")
        self.send_header("Connection", "close")
        self.close_connection = True
        self.end_headers()

    def _write_chunk(self, data):
        try:
            self.wfile.write(data)
            self.wfile.flush()
        except Exception:
            raise

    def log_message(self, fmt, *a):
        pass

    def do_GET(self):
        if not self._guard():
            return
        p = urllib.parse.urlparse(self.path).path
        fn = _GET_ROUTES.get(p)
        if fn is None:
            self._send(404, {"error": "not found"})
            return
        try:
            fn(self)
        except (BrokenPipeError, ConnectionAbortedError, ConnectionResetError):
            return                                   # 客户端提前断开，静默
        except DashboardError as e:
            self._send(e.http_status, e.to_dict())
        except Exception as e:
            self._send(500, {"error": errors.sanitize_client_message(500, str(e))})

    def _r_index(self):
        fp = os.path.join(HERE, "index.html")
        try:
            self._send(200, open(fp, "rb").read(), "text/html; charset=utf-8")
        except Exception as e:
            self._send(500, {"error": errors.sanitize_client_message(500, str(e))})

    # ── 静态前端资源：Token 工作台原生模块（Shadow DOM 挂载用）──
    # 由 docs/build_token_panel.py 从 assets/template.html 编译产出；此处只读固定文件，防路径穿越。
    def _r_assets_token_panel(self):
        fp = os.path.join(HERE, "assets", "token_panel.js")
        try:
            self._send(200, open(fp, "rb").read(), "application/javascript; charset=utf-8")
        except Exception as e:
            self._send(404, {"error": errors.sanitize_client_message(404, str(e))})

    # ── Token 消耗面板（复用 wb-usage-tracker 的 Node 采集内核 + 官方渲染模板）──
    def _r_tokens(self):
        try:
            import token_panel
            token_panel.ensure_started()
            self._send(200, token_panel.render_html(), "text/html; charset=utf-8")
        except Exception as e:
            self._send(500, {"error": errors.sanitize_client_message(500, str(e))})

    def _r_api_tokens(self):
        try:
            import token_panel
            token_panel.ensure_started()
            data = token_panel.collect()
            self._send(200, data or {})
        except Exception as e:
            self._send(500, {"error": errors.sanitize_client_message(500, str(e))})

    def _r_api_stream(self):
        """Token 面板 SSE 实时推送：连接即下发当前快照，之后后台线程每 TTL 刷出
        新快照再推一次。格式与官方 wb-usage-tracker server.js 的 /api/stream 一致
        （`retry:` + `data: <json>`），供内嵌 Token 面板的 EventSource 使用。"""
        try:
            import token_panel
            token_panel.ensure_started()
        except Exception as e:
            self._send(500, {"error": errors.sanitize_client_message(500, str(e))})
            return
        import time
        self._begin_stream()                       # 复用 openai_proxy 的 SSE 头
        try:
            self._write_chunk(b"retry: 5000\n\n")
        except Exception:
            return
        last = None
        while True:
            try:
                data = token_panel.collect()       # 走缓存，不触发重扫
            except Exception:
                data = None
            if data is not None and data is not last:   # collect() 换新对象 = 有新快照
                last = data
                try:
                    payload = json.dumps(data, ensure_ascii=False).replace("</", "<\\/")
                    self._write_chunk(("data: " + payload + "\n\n").encode("utf-8"))
                except Exception:
                    return                         # 客户端已断开
            else:
                try:
                    self._write_chunk(b": keep-alive\n\n")   # 心跳保活
                except Exception:
                    return
            time.sleep(10)

    def _r_api_state(self):
        try:
            q = urllib.parse.parse_qs(urllib.parse.urlparse(self.path).query)
            force = "force" in q
            scope = (q.get("platform") or [""])[0] or None
            self._send(200, collect_state(force=force, scope=scope))
        except DashboardError as e:
            self._send(e.http_status, e.to_dict())
        except Exception as e:
            self._send(500, {"error": errors.sanitize_client_message(500, str(e))})

    def _r_v1_models(self):
        # OpenAI 兼容模型目录。2026-12-01 起统一「两位大写平台前缀」命名：
        #   CA-<model> CodeArts / OA-<model> 果办 / WB-<model> WB国际 /
        #   QW-<model> 千问办公；ds-flash 仍是跨平台聚合池。
        # Tabbit 2026-12-01 起不接入反代池（用户定案），目录里不再出现 TB- 前缀。
        # 旧裸名（deepseek-v4.1-flash、wb:glm-5.2）后端继续接受，但目录不再并列，
        # 免得客户端面对两套名字不知道哪个该用。
        import openai_proxy as ox
        if not ox.gate(self):
            return
        data, seen = [], set()

        def _add(prov, model, owner=None, legacy=None):
            gid = ox.global_name(prov, model)
            if not gid or gid in seen:
                return
            seen.add(gid)
            row = {"id": gid, "object": "model",
                   "owned_by": owner or prov, "provider": prov,
                   "upstream_model": model}
            if legacy:
                row["aliases"] = legacy
            data.append(row)

        try:
            _, ent = ox._load_ent()
            builtin, benefit = ox.catalog(ent)
            ids = list(dict.fromkeys((builtin or []) + sorted(benefit)))
            for i in ids:
                _add("codearts", i, "codearts-benefit" if i in benefit else "codearts")
        except ox.UpstreamError:
            pass          # CodeArts 不可用不阻塞其余模型列出
        except Exception as e:
            self._send(502, {"error": {"message": errors.sanitize_client_message(502, str(e))}})
            return
        try:
            ox._oa_ent()
            for m in sorted(ox.oa_model_ids()):
                _add("officeace", m)
        except Exception:
            pass    # OfficeACE 不可用不阻塞其余模型列出
        try:
            # 全集按池内所有号取并集：单个号的目录看不见别的号才有的行
            for m in ox.wai.gw_models_all():
                if m.get("id"):
                    _add("wbai", m["id"], "workbuddy-intl")
            # auto 是反代侧的合成入口（在池里挑当下没被限的那一号那一模型）：
            # 上游目录里没有它，但默认模型就是它——不列出来客户端照目录选就选不到。
            _add("wbai", "auto", "workbuddy-intl")
        except Exception:
            pass    # 国际版不可用不阻塞其余模型列出
        try:
            if ox.qwk.load_accounts():
                for m in getattr(ox.qwk, "TIER_MODELS", ()) or ():
                    _add("qwenwork", m)
        except Exception:
            pass
        try:
            # 商汤小浣熊：按首个账号的 model_catalog 列（目录名带快照日期后缀，
            # 运行时解析而非硬编码）。无账号时不列，避免客户端选到必然失败的档位。
            _rcs = ox.rcn.load_accounts() or {}
            if _rcs:
                _rfirst = next(iter(_rcs.values()))
                for _m in ox.rcn._fetch_catalog(_rfirst)[0]:
                    _add("raccoon", _m["id"])
        except Exception:
            pass    # 小浣熊不可用不阻塞其余模型列出
        try:
            # WPS 灵犀（2026-12-21）：按首个账号取真实模型目录（key 即上游名）。
            _lxs = ox.lxn.load_accounts() or {}
            if _lxs:
                _lfirst = next(iter(_lxs.items()))
                for _m in ox.lxn.model_ids(_lfirst[1], _lfirst[0]):
                    _add("lingxi", _m)
        except Exception:
            pass    # 灵犀不可用不阻塞其余模型列出
        # 跨平台聚合入口（不属于任何单一上游）
        data.append({"id": "ds-flash", "object": "model", "owned_by": "dsflash-pool",
                     "provider": "dsflash", "upstream_model": "ds-flash",
                     "aliases": ["ds4.1-flash", "ds4.1flash", "deepseek-v4.1-flash"]})
        self._send(200, {"object": "list", "data": data})

    def _r_api_proxy_usage(self):
        # 反代用量聚合（openai_proxy._record_usage 写入，按日/按模型）
        uf = data_dir.path("proxy_usage.json")
        d = _read_json(uf, {})
        self._send(200, d)

    def _r_api_proxy_info(self):
        # OpenAI 兼容反代「接入信息」（前端「🔌 API 接入」弹窗数据源）：
        # URL / API Key / 双上游模型目录 / 限流 / 在用账号。
        # 模型目录优先读 openai_proxy 缓存（10min TTL）；缓存冷时才打上游（秒级）。
        import openai_proxy as ox
        # Host 头取访问地址：用户用 localhost 还是 127.0.0.1 打开的看板，示例 URL 跟着一致
        host = str(self.headers.get("Host") or "127.0.0.1:8799")
        base = "http://%s/v1" % host
        out = {"base_url": base,
               "chat_url": base + "/chat/completions",
               "models_url": base + "/models",
               "api_key": ox.PROXY_API_KEY,
               "auth_required": bool(ox.PROXY_API_KEY),
               "rate_limit": {"per_min": int(ox.RATE_PER_MIN), "burst": int(ox.BURST)},
               "default_model": "ds-flash"}

        # 上游一：CodeArts（2026-10-22 起积分制；免费 token 福利已撤）
        ca = {"id": "codearts", "label": "CodeArts（华为云 · 积分制）",
              "default_model": "deepseek-v4.1-flash",
              "benefit": sorted(ox._SEED_BENEFIT), "builtin": [],
              "account": None, "error": ""}
        try:
            name, ent = ox._load_ent()
            ca["account"] = name
            builtin, benefit = ox.catalog(ent)
            if builtin:
                ca["builtin"] = builtin
            if benefit:
                ca["benefit"] = sorted(benefit)
        except ox.UpstreamError as e:
            ca["error"] = e.message
        except Exception as e:
            ca["error"] = str(e)[:200]
        ca["models"] = list(dict.fromkeys(ca["builtin"] + ca["benefit"]))

        # 上游二：OfficeACE（华为云果办，模型网关 Basic 对）
        oa = {"id": "officeace", "label": "OfficeACE（华为云果办）",
              "default_model": "", "models": [], "account": None, "error": ""}
        try:
            on, _ = ox._oa_ent()
            oa["account"] = on
            oa_ids = sorted(ox.oa_model_ids())
            # 去重：交集名（deepseek-v4.1-flash 等 5 个）路由固定走 CodeArts
            # （见 openai_proxy.relay 的判定），下拉/目录如实反映——本组只列 OA 真正
            # 独有的模型，避免「两处可选、实则一路」的误导。
            ca_ids = set(ca["models"])
            oa["models"] = [m for m in oa_ids if m not in ca_ids]
            exclusive = oa["models"]
            # 默认模型选一个「OA 独有」的（交集名走 CodeArts，选它不会路由到本上游）
            for pref in ("glm-5.3", "kimi-k2.6", "qwen3-32b", "openpangu-2.0-pro"):
                if pref in exclusive:
                    oa["default_model"] = pref
                    break
            if not oa["default_model"] and exclusive:
                oa["default_model"] = exclusive[0]
        except Exception as e:
            oa["error"] = getattr(e, "message", None) or str(e)[:160]

        # 上游三：WorkBuddy 国际版（workbuddy.ai，WB- 前缀路由）
        wb = {"id": "workbuddy_intl", "label": "WorkBuddy 国际版",
              "default_model": "auto", "models": [], "account": None, "error": ""}
        try:
            wname, went = ox._wbai_ent()
            wb["account"] = wname
            wms = ox.wai.gw_models_all()      # 并集：四个免费行一个都不能少
            # 这里先存上游真实名，函数末尾统一加平台前缀（避免拼出 WB-wb:xxx）
            # auto 是反代合成入口（池内自动挑号挑模型），排首位＝默认走它
            wb["models"] = ["auto"] + [m["id"] for m in wms if m.get("id")]
            wb["credit"] = {m["id"]: m.get("credit") or "" for m in wms if m.get("id")}
        except Exception as e:
            wb["error"] = getattr(e, "message", None) or str(e)[:160]

        # 上游四：千问办公（QwenWorkCN · 办公积分制 · COSY 签名侧车）
        # 2026-12-01 补：此前 providers 只有前三段硬编码，导致账号池里明明有两个号、
        # 反代面板却完全不显示本上游（前端只遍历 providers 建卡片）。
        qw = {"id": "qwenwork", "label": "千问办公（QwenWorkCN · 积分制）",
              "default_model": getattr(ox.qwk, "DEFAULT_MODEL", "deepseek-flash"),
              "models": list(getattr(ox.qwk, "TIER_MODELS", ())),
              "account": None, "error": ""}
        try:
            qaccs = ox.qwk.load_accounts() or {}
            if isinstance(qaccs, dict) and qaccs:
                qw["account"] = next(iter(qaccs))
            else:
                qw["models"] = []      # 无号时不把模型列出来，避免选到必然失败的档位
        except Exception as e:
            qw["error"] = getattr(e, "message", None) or str(e)[:160]

        # Tabbit 2026-12-01 起不接入反代池（用户定案）：不再作为 providers 之一出现，
        # 因此反代面板不生成它的上游卡片/模型目录，左栏也不会列它。
        # 账号登录、额度、签到仍走「平台看板 → Tabbit」（/api/pool_quota 保留 tabbit）。

        # 上游五：商汤小浣熊（xiaohuanxiong.com · SenseNova 积分制）
        # 2026-12-19 接入：手机号+密码登录换网页会话 JWT，model_catalog 拉模型目录。
        rx = {"id": "raccoon", "label": "商汤小浣熊（SenseNova · 积分制）",
              "default_model": "sn-sensenova-6-8-flash", "models": [],
              "account": None, "error": ""}
        try:
            raccs = ox.rcn.load_accounts() or {}
            if isinstance(raccs, dict) and raccs:
                _rn = next(iter(raccs))
                rx["account"] = _rn
                rx["models"] = [m["id"] for m in ox.rcn.list_models(raccs[_rn])]
            else:
                rx["models"] = []      # 无号时不列模型，避免选到必然失败的档位
        except Exception as e:
            rx["error"] = getattr(e, "message", None) or str(e)[:160]

        # 上游六：WPS 灵犀（lingxi.wps.cn · 智点制 · agent-runtime 三步握手）
        # 2026-12-21 接入：wps_sid Cookie，模型目录 /sessions/plans，DS 行名带快照日期。
        lx = {"id": "lingxi", "label": "WPS 灵犀（智点制 · agent-runtime）",
              "default_model": "deepseek-v4.1-flash-1214", "models": [],
              "account": None, "error": ""}
        try:
            laccs = ox.lxn.load_accounts() or {}
            if isinstance(laccs, dict) and laccs:
                _ln = next(iter(laccs))
                lx["account"] = _ln
                lx["default_model"] = ox.lxn.pick_default_model(laccs[_ln], _ln)
                lx["models"] = ox.lxn.model_ids(laccs[_ln], _ln)
                lx["credits"] = ox.lxn.read_account(_ln, laccs[_ln]).get("credits")
            else:
                lx["models"] = []      # 无号时不列模型
        except Exception as e:
            lx["error"] = getattr(e, "message", None) or str(e)[:160]

        out["benefit_models"] = ca["benefit"]     # 旧字段保留（向后兼容）
        out["builtin_models"] = ca["builtin"]
        out["models"] = ca["models"]
        out["account"] = ca["account"]
        out["error"] = ca["error"]

        # 统一账号池概况：每个上游的账号数/冷却中（2026-10-19 池化后前端要能看见）
        _POOL_ID = {"workbuddy_intl": "wbai"}     # providers id → 池键
        for p in (ca, oa, qw, wb, rx, lx):
            try:
                st = ox._pool_status(_POOL_ID.get(p["id"], p["id"]))
                p["pool"] = {"n": st["n"], "names": st["names"], "cool": st["cool"],
                             "disabled": st.get("disabled") or []}
            except Exception:
                p["pool"] = {"n": 0, "names": [], "cool": {}, "disabled": []}
        # wb 补充：每账号额度健康度（0=还有免费包 1=仅积分 2=无）+ auto 链顺序
        wb["auto_chain"] = [ox.global_name("wbai", m) for m in ox.WBAI_AUTO_CHAIN] + \
            [ox.global_name("wbai", "default-model")]
        try:
            wb["quota"] = {}
            for n, e in ox.wai.load_accounts().items():
                r = ox._wbai_quota_rank(n, e)
                wb["quota"][n] = ("免费包" if r == 0 else "仅积分" if r == 1 else "无额度")
        except Exception:
            pass

        # 全局命名收口（2026-12-01）：所有上游的模型统一成 `<2字大写前缀>-<上游真名>`，
        # 面板目录、/v1/models、客户端调用名三处一致；上游真名留在 models_upstream
        # 供详情页展示与排障，转发前由 openai_proxy.split_global() 剥回真名。
        for p in (ca, oa, qw, wb, rx, lx):
            _pk = "wbai" if p["id"] == "workbuddy_intl" else p["id"]
            p["prefix"] = ox.MODEL_PREFIX.get(_pk, "")
            # 能力位：目前所有在池上游都支持 tools；字段保留给未来「仅聊天」通道，
            # 前端据此标「仅聊天」并解释 agent 里为何不通（2026-12-01 Tabbit 案例，
            # 该上游已移出反代，此位暂无人置 false）。
            p["tools"] = True
            p["models_upstream"] = list(p.get("models") or [])
            p["models"] = [ox.global_name(_pk, m) for m in p["models_upstream"]]
            if p.get("credit"):
                p["credit"] = {ox.global_name(_pk, k): v for k, v in p["credit"].items()}
            # 默认模型也跟着改名，否则前端下拉选不中；改名后不在目录里就退第一个
            _dm = p.get("default_model") or ""
            if _dm:
                p["default_model"] = ox.global_name(_pk, ox.bare_model(_dm))
            if p["models"] and p["default_model"] not in p["models"]:
                p["default_model"] = p["models"][0]

        out["providers"] = [ca, oa, qw, wb, rx, lx]
        # DS-Flash 统一池概况（多平台 DS4.1-Flash 聚合：通道/在途/冷却/策略）
        try:
            out["dsflash"] = ox.dsflash_status()
        except Exception:
            pass
        self._send(200, out)

    # 每上游每账号额度：60s 模块级缓存（read_account 会打上游，防前端狂点狂打）
    _PQ_CACHE = {}
    _PQ_TTL = 60
    _PQ_TTL_SOFT = 600      # 过期后仍可先回旧值（stale-while-revalidate），后台再刷新

    def _r_api_pool_quota(self):
        """每上游每账号额度详情（百分比 + 包明细）。前端展开/刷新时按上游拉取，
        read_account 打上游秒级返回；无额度接口的平台如实返回 pct=null。"""
        q = urllib.parse.parse_qs(urllib.parse.urlparse(self.path).query)
        pid = (q.get("provider") or [""])[0]
        force = (q.get("force") or [""])[0] == "1"
        key = {"workbuddy_intl": "wbai"}.get(pid, pid)
        # 未知/缺省 provider 必须显式拒绝（2026-10-20 自检发现）：`_pool_spec` 对未知
        # provider 会**兜底返回 wbai 账号**，而下面 `mod` 映射取不到就是 None →
        # 每个号都返回 `ok:false, "无额度查询能力"` 且 HTTP 200，调用方拿到的是
        # 「有账号但全都查不了额度」的误导性结果，而不是「provider 名写错了」。
        _VALID_POOL = ("codearts", "officeace", "wbai", "qwenwork", "tabbit",
                       "raccoon", "lingxi")
        if key not in _VALID_POOL:
            self._send(400, {"provider": pid, "accounts": [], "error":
                             "未知上游 provider=%r（可选：%s；国际版别名 workbuddy_intl）"
                             % (pid, " / ".join(_VALID_POOL))})
            return
        now = time.time()
        c = Handler._PQ_CACHE.get(pid)
        if not force and c and now - c[0] < Handler._PQ_TTL:
            self._send(200, c[1])
            return
        # 2026-12-21：缓存过期但仍在「软窗口」内 → 先回旧值，后台线程重读
        # （stale-while-revalidate）。旧实现一过期就同步等全部号读上游，前端每次
        # 进面板都卡 4–5 秒。现在首屏秒开，新值后台补上。
        if not force and c and now - c[0] < Handler._PQ_TTL_SOFT:
            self._send(200, c[1])
            Handler._pool_quota_bg(pid, key)
            return
        try:
            import openai_proxy as ox
            load = ox._pool_spec(key)[0]
            mod = {"codearts": ox.cap, "officeace": ox.oac,
                   "wbai": ox.wai, "qwenwork": ox.qwk,
                   "tabbit": ox.tbb, "raccoon": ox.rcn,
                   "lingxi": ox.lxn}.get(key)
            accs = load() or {}
        except Exception as e:
            self._send(200, {"provider": pid, "accounts": [],
                             "error": str(e)[:120]})
            return
        resp = Handler._pool_quota_compute(pid, key, mod, accs)
        Handler._PQ_CACHE[pid] = (now, resp)
        self._send(200, resp)

    @staticmethod
    def _pool_quota_bg(pid, key):
        """后台重读某上游额度并写缓存（stale-while-revalidate 的 revalidate 半边）。"""
        def _go():
            try:
                import openai_proxy as ox
                load = ox._pool_spec(key)[0]
                mod = {"codearts": ox.cap, "officeace": ox.oac,
                       "wbai": ox.wai, "qwenwork": ox.qwk,
                       "tabbit": ox.tbb, "raccoon": ox.rcn,
                       "lingxi": ox.lxn}.get(key)
                accs = load() or {}
                resp = Handler._pool_quota_compute(pid, key, mod, accs)
                Handler._PQ_CACHE[pid] = (time.time(), resp)
            except Exception:
                pass
        try:
            threading.Thread(target=_go, daemon=True, name="pq-bg").start()
        except Exception:
            pass

    @staticmethod
    def _pool_quota_compute(pid, key, mod, accs):
        """计算某上游每账号额度行（并发读上游）。返回 {"provider","accounts"}。"""
        out = []
        items = list(accs.items())
        # 2026-12-21：旧实现 for 串行逐号 read_account —— codearts 3 号串行 7.9s、
        # qwenwork 3 号串行 11.5s（每号要打 2 个上游接口），反代面板「读取慢」就出在这。
        # 改成按账号并发：墙钟时间从「N 号之和」降到「最慢一号」。纯网络等待，线程零成本。
        import concurrent.futures as _cf
        _raw = {}
        if items and mod is not None:
            def _rd(kv):
                nm, ent = kv
                try:
                    if not isinstance(ent, dict):
                        raise RuntimeError("无额度查询能力")
                    return nm, mod.read_account(nm, ent) or {}, None
                except Exception as e:
                    return nm, None, e
            try:
                _ex2 = _cf.ThreadPoolExecutor(max_workers=min(8, len(items)))
                try:
                    for nm, r, err in _ex2.map(_rd, items):
                        _raw[nm] = (r, err)
                finally:
                    _ex2.shutdown(wait=False)
            except Exception:
                _raw = {}
        for name, ent in items:
            row = {"name": name, "ok": False, "error": None, "pct": None,
                   "remain": None, "total": None, "packages": [],
                   "daily_free": None, "long_term": None, "free_models": [],
                   "signed_today": False, "level": "", "extra": {}}
            try:
                if mod is None or not isinstance(ent, dict):
                    raise RuntimeError("无额度查询能力")
                _r, _err = _raw.get(name, (None, None))
                if _err is not None:
                    raise _err
                r = _r or {}
                row["ok"] = bool(r.get("ok"))
                row["error"] = r.get("error")
                row["signed_today"] = bool(r.get("signed_today"))
                row["level"] = str(r.get("level") or "")
                _ex = r.get("extra") or {}
                row["extra"] = {k: _ex.get(k) for k in
                                ("token_expire", "token_remain_days", "plan",
                                 "streak_days", "total_signed_days",
                                 "credits_error",
                                 # 2026-12-21 分母口径：ledger=历史发放累加 /
                                 # fallback=上游无历史接口、分母退化为余额
                                 "total_src", "granted",
                                 # 千问办公逐笔钱包到期（DS 池「先到期先用」排序用）
                                 "wallet_batches")
                                if _ex.get(k) is not None}
                # 统一身份字段（与 tasks._decorate_identity 同口径）
                row["nickname"] = str(_ex.get("nickname") or (ent or {}).get("nickname") or "")[:40]
                row["phone"] = str(_ex.get("phone") or (ent or {}).get("phone") or "")[:20]
                # 2026-12-21：订阅状态透传给反代面板（OfficeACE 未订购套餐的号要在卡片上
                # 如实标「未订购」，而不是拿「冷却」或「可用」误导）；DS 池排序也用它。
                for _k in ("subscribe_status", "not_subscribed"):
                    if _ex.get(_k) is not None:
                        row["extra"][_k] = _ex.get(_k)
                cr = r.get("credits") or {}
                tot = float(cr.get("total") or 0)
                rem = float(cr.get("remain") or 0)
                row["total"], row["remain"] = tot, rem
                # 分母口径：total_src=fallback 表示「上游只给余额、拿不到历史累计获得」，
                # 此时 rem/total 恒为 1 ⇒ 不能当真实占比。pct 置 None，前端显示「—」
                # 而不是假的 100%（2026-12-21 用户实测：额度始终 100%，弄不干净）。
                _src = str(cr.get("total_src") or _ex.get("total_src") or "")
                row["total_src"] = _src or None
                row["pct"] = (round(rem * 100.0 / tot)
                              if (tot > 0 and _src != "fallback") else None)
                row["packages"] = r.get("packages") or []
                # 2026-10-20 拆分口径：OfficeAce 每日签到积分 vs 长期积分；
                # wbai 每号免费模型（限免目录 + 自记账用量）。
                # 2026-10-22：CodeArts 每日免费 token 福利已撤（改积分制），
                # 其 daily_free/free_token_* 字段前后端均已移除。
                for k in ("daily_free", "long_term"):
                    if r.get(k) is not None:
                        row[k] = r[k]
                if r.get("free_models"):
                    row["free_models"] = r["free_models"]
                # wbai 行级限流（6004）：反代记录的 (账号,模型)→重置时刻 合入展示
                if pid == "workbuddy_intl":
                    try:
                        import openai_proxy as _op
                        lim = (_op.wbai_model_limits() or {}).get(name) or {}
                        for fmrow in row["free_models"]:
                            ts = lim.get(str(fmrow.get("model") or "").lower())
                            if ts:
                                fmrow["limited_until"] = ts
                    except Exception:
                        pass
            except Exception as e:
                row["error"] = str(e)[:100]
            # 反代开关状态（2026-12-21）：该账号是否被用户停用于反代
            try:
                import openai_proxy as _op2
                row["enabled"] = not _op2.account_disabled(key, name)
            except Exception:
                row["enabled"] = True
            out.append(row)
        # 2026-12-21：把算好的额度行（含 packages/free_models/daily_free）回灌 DS-Flash
        # 池的调度缓存，避免「面板读一遍、选通道又读一遍」的重复上游请求。
        try:
            import openai_proxy as _op3
            if _op3 and hasattr(_op3, "_dsflash_quota_put"):
                keyprov = {"workbuddy_intl": "wbai"}.get(key, key)
                for row in out:
                    _op3._dsflash_quota_put(keyprov, row.get("name"), row)
        except Exception:
            pass
        return {"provider": pid, "accounts": out}

    def _r_api_proxy_account_toggle(self, body):
        """账号级反代开关（2026-12-21）：勾选/取消勾选某账号是否参与反代。
        body: {provider, name, enabled(bool)} → {provider, name, enabled}"""
        pid = str(body.get("provider") or "").strip()
        name = str(body.get("name") or "").strip()
        if not pid or not name:
            self._send(400, {"error": "缺少 provider 或 name"})
            return
        key = {"workbuddy_intl": "wbai"}.get(pid, pid)
        enabled = bool(body.get("enabled", True))
        try:
            import openai_proxy as ox
            # 合法性校验：只允许已知上游，且账号必须真实存在（防误写脏键）
            load, _ok, _exp, _label = ox._pool_spec(key)
            accs = load() or {}
            if name not in accs:
                self._send(404, {"error": "账号不存在：%s/%s" % (pid, name)})
                return
            ox.set_account_disabled(key, name, not enabled)
            self._send(200, {"provider": pid, "name": name, "enabled": enabled})
        except Exception as e:
            self._send(500, {"error": str(e)[:160]})

    def _r_api_wbai_limits(self):
        """国际版限流实时态（面板用，2026-10-20）：
        此刻仍在冷却的 (账号×模型) 行、正在替客户端等待的请求、最近 15 次限流事件。
        数据全来自反代内存，不打上游。"""
        try:
            import openai_proxy as ox
            st = ox.wbai_limit_state()
        except Exception as e:
            self._send(200, {"rows": {}, "waiting": [], "events": [],
                             "error": str(e)[:120]})
            return
        self._send(200, {"rows": st["rows"], "waiting": st["waiting"],
                         "events": st["events"], "now": time.time()})

    def _r_api_progress(self):
        q = urllib.parse.parse_qs(urllib.parse.urlparse(self.path).query)
        # 聚合模式 ?jobs=a,b,c：一键执行有 10+ 个 job，前端每 450ms 各发一次
        # 就是 N+1 串行请求（实测一轮 17s 打 160 次）。一次取回全部，省往返也省渲染抖动。
        multi = (q.get("jobs") or [""])[0]
        if multi:
            out = []
            for jid in [x for x in multi.split(",") if x][:40]:
                job = JOBS.get(jid)
                out.append(self._job_view(jid, job) if job else {"job": jid, "missing": True})
            self._send(200, {"jobs": out})
            return
        jid = (q.get("job") or [""])[0]
        job = JOBS.get(jid)
        if not job:
            self._send(404, {"error": "job not found"})
        else:
            self._send(200, self._job_view(jid, job))

    @staticmethod
    def _job_view(jid, job):
        return {"job": jid, "total": job["total"], "done": job["done"],
                "current_name": job["current_name"], "current_task": job["current_task"],
                "steps": job["steps"][-12:], "finished": job["finished"],
                "error": job["error"], "results": job["results"] if job["finished"] else []}

    def _r_api_log(self):
        self._send(200, {"log": LOG[-120:]})

    def _r_api_account_browser_login_status(self):
        q = urllib.parse.parse_qs(urllib.parse.urlparse(self.path).query)
        jid = (q.get("job") or [""])[0]
        job = BLOGINS.get(jid)
        if not job:
            self._send(404, {"error": "job not found"})
        else:
            self._send(200, {"job": jid, "status": job["status"], "text": job["text"],
                             "finished": job["finished"], "ok": job["ok"],
                             "result": job["result"], "name": job["name"],
                             "platform": job["platform"]})

    def _r_api_account_oauth_status(self):
        # 网页授权（手机号登录）任务状态：前端每 1.5 秒轮询一次
        q = urllib.parse.parse_qs(urllib.parse.urlparse(self.path).query)
        jid = (q.get("job") or [""])[0]
        if not OAUTH_OK:
            self._send(200, {"finished": True, "ok": False, "text": "后端未加载 oauth 模块"})
        else:
            v = _oauth_get_job(jid)
            if not v:
                self._send(404, {"error": "job not found"})
            else:
                self._send(200, v)

    def _r_api_officeace_status(self):
        # OfficeACE 桌面端本地 API 探活（端口从 runtime-state.json 实时解析）
        if not OAUTH_OK:
            self._send(200, {"ok": False, "msg": "后端未加载 oauth 模块"})
        else:
            try:
                ok, base, info = _officeace_probe(timeout=5)
            except Exception as e:
                ok, base, info = False, "", {"error": str(e)[:120]}
            try:
                exe = _officeace_exe_path()
            except Exception:
                exe = None
            self._send(200, {"ok": bool(ok), "api": base, "exe": exe, "info": info})

    def _r_api_ping(self):
        self._send(200, {"ok": True, "port": PORT})

    def do_POST(self):
        if not self._guard():
            return
        p = urllib.parse.urlparse(self.path).path
        try:
            ln = int(self.headers.get("Content-Length") or 0)   # 畸形头不能冲出 do_POST（连接会无响应中断）
        except (TypeError, ValueError):
            ln = 0
        try:
            body = json.loads(self.rfile.read(ln) or b"{}")
        except Exception:
            body = {}
        fn = _POST_ROUTES.get(p)
        if fn is None:
            self._send(404, {"error": "not found"})
            return
        try:
            fn(self, body)
        except (BrokenPipeError, ConnectionAbortedError, ConnectionResetError):
            return                                   # 客户端提前断开，静默
        except DashboardError as e:
            self._send(e.http_status, e.to_dict())
        except Exception as e:
            self._send(500, {"error": errors.sanitize_client_message(500, str(e))})

    def _r_v1_chat_completions(self, body):
        # OpenAI 兼容反代：CodeArts 免费额度模型（详见 openai_proxy.py）
        import openai_proxy as ox
        if not ox.gate(self):
            return
        try:
            ox.relay(self, body)
        except ox.UpstreamError as e:
            # 防御性兜底：relay 内部已自行处理并净化，此处仅在异常冒泡时
            # 确保仍不把原始上游 JSON/额度码透传给客户端
            self._send(e.status, {"error": {"message": ox._client_err_msg(e.status, e.message)}})
        except Exception as e:
            self._send(502, {"error": {"message": ox._client_err_msg(502, str(e))[:200]}})

    def _r_v1_messages(self, body):
        # Anthropic Messages 兼容层（Claude Code / Anthropic SDK）→ 复用 chat 管道
        import compat_api as ca
        ca.messages(self, body)

    def _r_v1_count_tokens(self, body):
        import compat_api as ca
        ca.count_tokens(self, body)

    def _r_v1_responses(self, body):
        # OpenAI Responses 兼容层（Codex CLI）→ 复用 chat 管道
        import compat_api as ca
        ca.responses(self, body)

    def _r_api_run(self, body):
        platform = body.get("platform")
        names = body.get("names")
        tasks = tuple(body.get("tasks") or ["checkin"])
        if body.get("async"):
            jid, n_acc, n_step = start_job(platform, names, tasks, body.get("chat_text"))
            if not jid:
                self._send(200, {"ok": False,
                                 "error": "未找到该平台凭据或无可执行账号/任务"})
            else:
                self._send(200, {"ok": True, "job": jid, "accounts": n_acc, "total": n_step})
        else:
            self._send(200, run_tasks(platform, names, tasks, body.get("chat_text")))

    def _r_api_refresh(self, body):
        self._send(200, collect_state(force=True, scope=body.get("platform") or None))


    # ── 网页端「添加账号」：WorkBuddy 短信两步登录 ──
    def _r_api_account_wb_send(self, body):
        if not wblogin:
            self._send(200, {"ok": False, "msg": "后端未加载 workbuddy_login"})
        else:
            phone = (body.get("phone") or "").strip()
            if not phone:
                self._send(200, {"ok": False, "msg": "手机号不能为空"})
            else:
                try:
                    ok, msg = wblogin.send_sms(phone)
                    self._send(200, {"ok": ok, "msg": msg})
                except Exception as e:
                    self._send(200, {"ok": False, "msg": errors.sanitize_client_message(400, str(e))[:120]})

    def _r_api_account_wb_login(self, body):
        if not wblogin:
            self._send(200, {"ok": False, "msg": "后端未加载 workbuddy_login"})
        else:
            phone = (body.get("phone") or "").strip()
            code = (body.get("code") or "").strip()
            if not phone or not code:
                self._send(200, {"ok": False, "msg": "手机号与验证码都不能为空"})
            else:
                try:
                    res = wblogin.login(phone, code)
                except Exception as e:
                    res = None
                if not res:
                    self._send(200, {"ok": False, "msg": "登录失败，请检查验证码或重新发送"})
                else:
                    _wb_store_append(phone, res["accessToken"], res["refreshToken"])
                    _invalidate_state()
                    self._send(200, {"ok": True, "msg": "已保存账号 %s" % phone})


    # ── 批量：多个 WorkBuddy 账号一起发码 / 登录 ──
    def _r_api_account_wb_batch_send(self, body):
        if not wblogin:
            self._send(200, {"ok": False, "msg": "后端未加载 workbuddy_login"})
        else:
            phones = [str(x).strip() for x in (body.get("phones") or []) if str(x).strip()]
            if not phones:
                self._send(200, {"ok": False, "msg": "手机号列表为空"})
            else:
                details = []
                for ph in phones:
                    try:
                        ok, msg = wblogin.send_sms(ph)
                        details.append({"phone": ph, "ok": ok, "msg": msg})
                    except Exception as e:
                        details.append({"phone": ph, "ok": False, "msg": str(e)[:80]})
                self._send(200, {"ok": True, "details": details})

    def _r_api_account_wb_batch_login(self, body):
        if not wblogin:
            self._send(200, {"ok": False, "msg": "后端未加载 workbuddy_login"})
        else:
            phones = [str(x).strip() for x in (body.get("phones") or []) if str(x).strip()]
            codes = [str(x).strip() for x in (body.get("codes") or []) if str(x).strip()]
            res_list = []
            for ph, code in zip(phones, codes):
                if not code:
                    res_list.append({"phone": ph, "ok": False, "msg": "验证码为空"})
                    continue
                try:
                    r = wblogin.login(ph, code)
                except Exception as e:
                    r = None
                if r:
                    _wb_store_append(ph, r["accessToken"], r["refreshToken"])
                    res_list.append({"phone": ph, "ok": True, "msg": "已保存"})
                else:
                    res_list.append({"phone": ph, "ok": False, "msg": "登录失败"})
            _invalidate_state()
            self._send(200, {"ok": True, "results": res_list})


    # ── MiniMax / DuMate：粘贴 token / cookie 直接落盘 ──
    def _r_api_account_add(self, body):
        platform = body.get("platform")
        name = (body.get("name") or "").strip()
        if platform == "minimax":
            token = (body.get("token") or "").strip()
            if not token:
                self._send(200, {"ok": False, "msg": "MINIMAX_TOKEN 不能为空"})
            else:
                use = _save_cred("minimax",
                                 {"access_token": token,
                                  "user_id": (body.get("user_id") or "").strip()}, name)
                _invalidate_state()
                self._send(200, {"ok": True, "msg": "已保存 %s" % use, "name": use})
        elif platform == "baidu_dumate":
            cookie = (body.get("cookie") or "").strip()
            if not cookie:
                self._send(200, {"ok": False, "msg": "DuMate Cookie 不能为空"})
            else:
                rec = {"cookie": cookie}
                ensure_identity("baidu_dumate", rec)   # 回填稳定身份，重复粘贴不另开新卡
                use = _save_cred("baidu_dumate", rec, name)
                _invalidate_state()
                self._send(200, {"ok": True, "msg": "已保存 %s" % use, "name": use})
        elif platform == "lingxi":
            sid = (body.get("wps_sid") or "").strip()
            if not sid:
                self._send(200, {"ok": False, "msg": "wps_sid 不能为空"})
            else:
                rec = {"wps_sid": sid}
                ensure_identity("lingxi", rec)
                use = _save_cred("lingxi", rec, name)
                _invalidate_state()
                self._send(200, {"ok": True, "msg": "已保存 %s" % use, "name": use})
        elif platform == "trae":
            tok = (body.get("token") or "").strip()
            if not tok:
                self._send(200, {"ok": False, "msg": "Trae token 不能为空"})
            else:
                use = _save_cred("trae",
                                 {"token": tok,
                                  "device_id": (body.get("device_id") or "").strip(),
                                  "user_id": (body.get("user_id") or "").strip(),
                                  "region": (body.get("region") or "CN").strip()}, name)
                _invalidate_state()
                self._send(200, {"ok": True, "msg": "已保存 %s" % use, "name": use})
        elif platform == "qoder":
            tok = (body.get("token") or "").strip()
            if not tok:
                self._send(200, {"ok": False, "msg": "Qoder token 不能为空"})
            else:
                use = _save_cred("qoder",
                                 {"token": tok,
                                  "refresh_token": (body.get("refresh_token") or "").strip(),
                                  "expires_at": (body.get("expires_at") or "").strip(),
                                  "user_id": (body.get("user_id") or "").strip(),
                                  "phone": (body.get("phone") or "").strip()}, name)
                _invalidate_state()
                self._send(200, {"ok": True, "msg": "已保存 %s" % use, "name": use})
        elif platform == "zcode":
            tok = (body.get("token") or "").strip()
            if not tok:
                self._send(200, {"ok": False, "msg": "ZCode token 不能为空"})
            else:
                use = _save_cred("zcode",
                                 {"token": tok,
                                  "secret": (body.get("secret") or "").strip(),
                                  "user_id": (body.get("user_id") or "").strip(),
                                  "phone": (body.get("phone") or "").strip()}, name)
                _invalidate_state()
                self._send(200, {"ok": True, "msg": "已保存 %s" % use, "name": use})
        elif platform == "qwenwork":
            tok = (body.get("token") or "").strip()
            if not tok:
                self._send(200, {"ok": False, "msg": "千问办公 token 不能为空"})
            else:
                # 从 JWT 里补齐身份与到期时间，避免手填遗漏导致额度页显示不全
                uid = (body.get("user_id") or "").strip()
                email = (body.get("email") or "").strip()
                exp_iso = (body.get("expires_at") or "").strip()
                try:
                    import base64 as _b64
                    import datetime as _dt
                    p = tok.split(".")[1]
                    p += "=" * (-len(p) % 4)
                    pay = json.loads(_b64.urlsafe_b64decode(p.encode("ascii")).decode("utf-8"))
                    uid = uid or str(pay.get("user_id") or pay.get("sub") or "")
                    email = email or str(pay.get("email") or "")
                    if not exp_iso and pay.get("exp"):
                        exp_iso = _dt.datetime.fromtimestamp(
                            int(pay["exp"]), _dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
                except Exception:
                    pass
                use = _save_cred("qwenwork",
                                 {"token": tok,
                                  "refresh_token": (body.get("refresh_token") or "").strip(),
                                  "expires_at": exp_iso,
                                  "user_id": uid,
                                  "email": email,
                                  # 手填的 RT 家族未知：默认按客户端（device）排首选链，
                                  # 续期时另一条链会自动兜底
                                  "refresh_kind": (body.get("refresh_kind") or "device")}, name)
                _invalidate_state()
                self._send(200, {"ok": True, "msg": "已保存 %s" % use, "name": use})
        elif platform == "tabbit":
            ck = (body.get("cookie") or "").strip()
            if not ck:
                self._send(200, {"ok": False, "msg": "Tabbit Cookie 不能为空"})
            else:
                # 身份取 JWT 的 sub（登录态主键，跨登录会话稳定）。取不到会让
                # cred_store 退化为整串 cookie 指纹，而 cookie 每次登录都变 →
                # 每次重新导入都多一张重复卡，所以正常路径必须拿到 sub。
                base = (body.get("base") or "").strip() or "https://web.tabbit.com"
                uid = (body.get("user_id") or "").strip()
                if not uid:
                    try:
                        import platforms.tabbit as _tbb
                        uid = _tbb.stable_uid(ck)
                    except Exception:
                        uid = ""
                rec = {"cookie": ck, "base": base}
                if uid:
                    rec["user_id"] = uid
                use = _save_cred("tabbit", rec, name)
                _invalidate_state()
                self._send(200, {"ok": True, "msg": "已保存 %s" % use, "name": use})
        elif platform == "officeace":
            ak = (body.get("ak") or "").strip()
            sk = (body.get("sk") or "").strip()
            sts = (body.get("sts_token") or "").strip()
            if not (ak and sk and sts):
                self._send(200, {"ok": False, "msg": "OfficeACE 需要 AK / SK / STS 三项都填"})
            else:
                use = _save_cred("officeace",
                                 {"ak": ak, "sk": sk, "sts_token": sts,
                                  "project_id": (body.get("project_id") or "").strip(),
                                  "expires_at": (body.get("expires_at") or "").strip()}, name)
                _invalidate_state()
                self._send(200, {"ok": True, "msg": "已保存 %s" % use, "name": use})
        elif platform == "codearts":
            cookie = (body.get("cookie") or "").strip()
            tok = (body.get("token") or "").strip()
            if not (cookie or tok):
                self._send(200, {"ok": False, "msg": "CodeArts 需要 Cookie 或 token"})
            else:
                use = _save_cred("codearts",
                                 {"cookie": cookie, "token": tok,
                                  "device_id": (body.get("device_id") or "").strip()}, name)
                _invalidate_state()
                self._send(200, {"ok": True, "msg": "已保存 %s" % use, "name": use})

        elif platform == "raccoon":
            # 商汤小浣熊：手机号+密码登录换网页会话 JWT（也兼容直接粘贴 token）。
            tok = (body.get("token") or "").strip()
            phone = (body.get("phone") or "").strip()
            password = (body.get("password") or "").strip()
            rec = {"phone": phone, "password": password,
                   "nation_code": (body.get("nation_code") or "86").strip() or "86"}
            if tok:
                rec["token"] = tok
                rec["refresh_token"] = (body.get("refresh_token") or "").strip()
                import platforms.raccoon as _rcn
                _uid = _rcn._jwt_uid(tok)
                if _uid:
                    rec["user_id"] = _uid
                _exp = _rcn._jwt_exp(tok)
                if _exp:
                    import datetime as _dt
                    rec["expires_at"] = _dt.datetime.fromtimestamp(
                        _exp, _dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
            elif phone and password:
                try:
                    import platforms.raccoon as _rcn
                    access, refresh = _rcn.login_password(phone, password)
                    rec["token"] = access
                    rec["refresh_token"] = refresh
                    _uid = _rcn._jwt_uid(access)
                    if _uid:
                        rec["user_id"] = _uid
                    _exp = _rcn._jwt_exp(access)
                    if _exp:
                        import datetime as _dt
                        rec["expires_at"] = _dt.datetime.fromtimestamp(
                            _exp, _dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
                except Exception as e:
                    self._send(200, {"ok": False, "msg": "小浣熊登录失败：%s" % str(e)[:160]})
                    return
            else:
                self._send(200, {"ok": False, "msg": "小浣熊需要手机号+密码（或直接粘贴 token）"})
                return
            use = _save_cred("raccoon", rec, name or ("小浣熊·" + (phone or "账号")))
            _invalidate_state()
            self._send(200, {"ok": True,
                             "msg": "已登录并保存 %s" % use, "name": use})

        elif platform == "doubao":
            cookie = (body.get("cookie") or "").strip()
            if not cookie:
                self._send(200, {"ok": False, "msg": "豆包 Cookie 不能为空"})
            else:
                from platforms import doubao as dbt
                if not dbt.has_login(cookie):
                    self._send(200, {"ok": False,
                                     "msg": "Cookie 中未找到 sessionid 登录态，"
                                           "请粘贴豆包网页版（www.doubao.com）登录后的完整 Cookie"})
                else:
                    rec = {"cookie": cookie,
                           "campaign_group_code": (body.get("campaign_group_code") or "").strip()}
                    # 稳定身份回填：uid_tt/odin_tt 进 user_id，否则身份退化为整串
                    # cookie，换登录态再粘一次就重复建卡
                    ensure_identity("doubao", rec)
                    use = _save_cred("doubao", rec, name)
                    _invalidate_state()
                    self._send(200, {"ok": True, "msg": "已保存 %s" % use, "name": use})
        else:
            self._send(200, {"ok": False, "msg": "不支持的平台 %s" % platform})


    # ── 删除账号凭据 ──
    def _r_api_account_remove(self, body):
        platform = body.get("platform")
        name = (body.get("name") or "").strip()
        _del_msg = ""
        if platform == "workbuddy":
            # 与 save_cred 写侧共用文件锁：无锁读改写会覆盖并发保存的新凭据
            with cred_store.locked(WB_LOGIN_FILE):
                results = _read_json(WB_LOGIN_FILE, [])
                if isinstance(results, list):
                    new = [it for it in results if not _wb_match(it, name)]
                    removed = len(new) != len(results)
                    _write_json(WB_LOGIN_FILE, new)
                else:
                    removed = False
        elif platform == "codearts":
            # 墓碑删除：凭据文件条目 + 客户端 vscdb 复活一并抑制（2026-10-09）
            key = (body.get("key") or "").strip()
            import importlib as _il
            try:
                _ca = _il.import_module("platforms.codearts")
                removed, _del_msg = _ca.remove_account(key or name)
            except Exception as _e:
                removed, _del_msg = False, "删除异常：%s" % str(_e)[:80]
        elif platform == "officeace":
            # 墓碑删除：凭据文件条目 + 客户端会话复活一并抑制（客户端 SQLite 每次
            # load 都会合并进来，不记墓碑＝删了又回来）
            key = (body.get("key") or "").strip()
            import importlib as _il
            try:
                _oa = _il.import_module("platforms.officeace")
                removed, _del_msg = _oa.remove_account(key or name)
            except Exception as _e:
                removed, _del_msg = False, "删除异常：%s" % str(_e)[:80]
        elif platform in CRED_FILES:
            key = (body.get("key") or "").strip()
            removed = _cred_store_remove(CRED_FILES[platform], key) if key else False
            if not removed:
                removed = _cred_store_remove(CRED_FILES[platform], name)
            if not removed and platform == "minimax":
                # 客户端会话卡（v2 auth store，凭据文件里没有条目）：
                # 删除 = 移除该本地登录记录（带备份），否则永远「未找到该账号」
                import importlib as _il
                try:
                    _mm = _il.import_module("platforms.minimax")
                    _ok, _msg = _mm.remove_local_session(name)
                    removed = bool(_ok)
                    _del_msg = _msg
                except Exception as _e:
                    _del_msg = "移除客户端会话失败：%s" % str(_e)[:80]
        else:
            removed = False
        _invalidate_state()
        _msg = "已删除" if removed else (
            _del_msg if _del_msg else "未找到该账号")
        self._send(200, {"ok": removed, "msg": _msg})


    # ── 修改账号备注名（只改本机显示名，不动凭据内容/平台账号） ──
    def _r_api_account_rename(self, body):
        platform = body.get("platform")
        name = (body.get("name") or "").strip()
        new_name = (body.get("new_name") or "").strip()
        if not new_name:
            self._send(200, {"ok": False, "msg": "备注名不能为空"})
        elif "\n" in new_name or len(new_name) > 40:
            self._send(200, {"ok": False, "msg": "备注名过长或含非法字符"})
        elif platform == "workbuddy":
            # 读-查-写全程持文件锁，判定结果在锁内定案、锁外发送
            with cred_store.locked(WB_LOGIN_FILE):
                results = _read_json(WB_LOGIN_FILE, [])
                hit, dup = None, False
                if isinstance(results, list):
                    for it in results:
                        if _wb_match(it, name):
                            hit = it
                        elif _wb_match(it, new_name):
                            dup = True
                if hit is None:
                    done = (False, "未找到该账号")
                elif dup and new_name != name:
                    done = (False, "已有同名账号，请换一个备注名")
                else:
                    hit["alias"] = new_name
                    _write_json(WB_LOGIN_FILE, results)
                    done = (True, "已改名为「%s」" % new_name)
            if done[0]:
                _invalidate_state()
            self._send(200, {"ok": done[0], "msg": done[1]})
        elif platform in CRED_FILES:
            path = CRED_FILES[platform]
            old_key = (body.get("key") or "").strip() or name
            with cred_store.locked(path):
                data = _read_json(path, {})
                if not isinstance(data, dict) or old_key not in data:
                    done = (False, "未找到该账号")
                elif new_name != old_key and new_name in data:
                    done = (False, "已有同名账号，请换一个备注名")
                elif new_name == old_key:
                    done = (True, "名称未变化")
                else:
                    # 直接改键名：load_accounts() 以键名作为展示名，各适配器无需改动
                    rec = data.pop(old_key)
                    data[new_name] = rec
                    _write_json(path, data)
                    done = (True, "已改名为「%s」" % new_name)
            if done[0]:
                _invalidate_state()
            self._send(200, {"ok": done[0], "msg": done[1]})
        else:
            self._send(200, {"ok": False, "msg": "该平台不支持改名"})


    # ── 本地客户端导入：直接读取已登录的桌面端凭据（推荐路径） ──
    def _r_api_account_import_local(self, body):
        platform = body.get("platform")
        name = (body.get("name") or "").strip()
        if platform not in LOCAL_IMPORT_PLATFORMS:
            self._send(200, {"ok": False, "msg": "该平台暂不支持本地导入"})
        else:
            try:
                import local_import
                ok, msg, accs = local_import.read_local(platform)
                if ok and accs:
                    target = CRED_FILES[platform]
                    saved, merged, skipped = [], [], []
                    for i, (nm, ent) in enumerate(accs.items(), 1):
                        rec = {k: v for k, v in dict(ent).items() if k != "name"}
                        # 客户端会话常没有身份字段（CodeArts 只给展示名 + account_id）：
                        # 不回填的话 ident 退化成 AK，而 AK 每续一次就换 ⇒ 多点一次「本地导入」
                        # 就多一张分身卡（2026-10-20 实测：hid_837ylp2ucgnyoxz 长出 ·2a56）。
                        # 库里同名那条的身份就是同一个号，拿它回填。
                        if not str(rec.get("user_id") or "").strip():
                            same_named = (_read_json(target, {}) or {}).get(nm)
                            if isinstance(same_named, dict) and same_named.get("user_id"):
                                for idf in ("user_id", "user_name"):
                                    if not rec.get(idf) and same_named.get(idf):
                                        rec[idf] = same_named[idf]
                        # 稳定身份回填（幂等）：本地导入记录只有 cookie/wps_sid，
                        # 不回填 user_id 的话身份退化为轮换令牌 → 重复导入另开新卡
                        ensure_identity(platform, rec)
                        # 理想名：用户填了备注名就优先用它，否则用客户端里的展示名
                        if name and len(accs) == 1:
                            ideal = name
                        elif name:
                            ideal = "%s·%d" % (name, i)
                        else:
                            ideal = nm
                        rec["via_local"] = True
                        # _alloc_account_name：同身份沿用旧名；名字被别的账号占了就加尾号，
                        # 绝不覆盖 → 这样客户端顶掉槽位后，看板里的老账号依旧在
                        use = _alloc_account_name(target, platform, ideal, rec)
                        # 客户端那条更旧时不许覆盖库里刚续好的凭据（与两平台 load_accounts
                        # 里 exp_epoch 闸同一条规矩，2026-10-20）：桌面端只刷新当前登录的号，
                        # 点一次「本地导入」就把自动续期的结果退回过期那一版太容易了
                        old = (_read_json(target, {}) or {}).get(use) or {}
                        if isinstance(old, dict) and old.get("ak") and rec.get("ak") and \
                                _exp_epoch(rec.get("expires_at")) < _exp_epoch(old.get("expires_at")):
                            skipped.append(use)
                            continue
                        merged += _dedupe_store(target, platform, use, rec)
                        _cred_store_set(target, use, rec)
                        saved.append(use)
                    after = _read_json(target, {})
                    total = len(after) if isinstance(after, dict) else 0
                    _invalidate_state()
                    note = ""
                    if skipped:
                        note = ("；%d 个账号看板里的凭据更新鲜，已保留（没被客户端的旧会话覆盖）：%s"
                                % (len(skipped), "、".join(skipped)))
                    self._send(200, {"ok": True,
                                     "msg": msg + note,
                                     "names": saved,
                                     "merged_from": merged, "total": total,
                                     "skipped_stale": skipped,
                                     "client_count": len(accs),
                                     # 看板里保留、但本地客户端本次已不再暴露的账号数
                                     # （MiniMax 只有 2 个登录槽位，登第 3 个号就会顶掉一个）
                                     "kept": max(0, total - len(accs))})
                else:
                    self._send(200, {"ok": False, "msg": msg})
            except Exception as e:
                self._send(200, {"ok": False, "msg": "本地导入异常：" + errors.sanitize_client_message(500, str(e))[:150]})


    # ── 手机号登录（OAuth 设备码）：弹网页 → 手机号+验证码 → 自动回填 ──
    # 与 WorkBuddy 的「手机号+验证码」等价，只是那家给了本地短信接口，
    # 这家走标准 OAuth 设备码：后端拿授权码 → 浏览器打开授权页 → 轮询取令牌。
    def _r_api_account_oauth_start(self, body):
        platform = body.get("platform")
        name = (body.get("name") or "").strip()
        sub = (body.get("sub") or "").strip() or None
        if not OAUTH_OK:
            self._send(200, {"ok": False, "msg": "后端未加载 oauth 模块"})
        elif platform not in _OAUTH_PROVIDERS:
            self._send(200, {"ok": False, "msg": "该平台暂不支持网页授权登录"})
        else:
            try:
                ok, msg, view = _oauth_start_job(
                    platform, lambda grant: _oauth_save(platform, name, grant),
                    sub=sub)
            except Exception as e:
                ok, msg, view = False, "发起网页授权登录失败：%s" % str(e)[:150], None
            out = dict(view or {})
            out["ok"] = ok            # view 里也有 ok（任务结果），必须最后覆盖为「发起是否成功」
            out["msg"] = msg
            self._send(200, out)


    # ── 手机号 + 短信验证码直登：看板输手机号 → 收码 → 看板输验证码 ──
    # 后端拉起可见 Chromium 打开 MiniMax 授权页，代用户填手机号 / 填验证码 /
    # 点「获取验证码」/ 点「立即登录」/ 点「授权」，用户只做两步输入。
    # （网页的「获取验证码」有腾讯滑块风控，所以发码动作放在真人可见的窗口里完成）
    def _r_api_account_sms_start(self, body):
        platform = body.get("platform")
        name = (body.get("name") or "").strip()
        phone = (body.get("phone") or "").strip()
        if not OAUTH_OK:
            self._send(200, {"ok": False, "msg": "后端未加载 oauth 模块"})
        elif platform in ("baidu_dumate", "dumate"):
            # DuMate 网页直登：无设备码流程，成功判定 = 百度 cookie 落地
            try:
                ok, msg, view = _oauth_start_dumate(
                    phone, name, lambda g: _dumate_web_save(name, g))
            except Exception as e:
                ok, msg, view = False, "发起 DuMate 登录失败：%s" % str(e)[:150], None
            out = dict(view or {})
            out["ok"] = ok
            out["msg"] = msg
            self._send(200, out)
        elif platform == "lingxi":
            # 灵犀网页短信直登：account.wps.cn 弹窗代点，抓 wps_sid
            try:
                ok, msg, view = _oauth_start_lingxi(
                    phone, name, lambda g: _lingxi_web_save(name, g))
            except Exception as e:
                ok, msg, view = False, "发起灵犀登录失败：%s" % str(e)[:150], None
            out = dict(view or {})
            out["ok"] = ok
            out["msg"] = msg
            self._send(200, out)
        elif platform == "zcode":
            # ZCode 短信直登：cli/init 流 + 弹窗代点（zai / bigmodel 双通道）
            sub = (body.get("sub") or "zai").strip()
            try:
                ok, msg, view = _oauth_start_zcode(
                    phone, sub, lambda g: _oauth_save("zcode", name, g), name)
            except Exception as e:
                ok, msg, view = False, "发起 ZCode 登录失败：%s" % str(e)[:150], None
            out = dict(view or {})
            out["ok"] = ok
            out["msg"] = msg
            self._send(200, out)
        elif platform == "trae":
            # Trae 短信直登：OAuth PKCE + 本地随机回调端口 + 三段兑换链
            # （身份/版本按线取真值：IDE→Trae CN，见 oauth_trae._trae_line_dirs）
            try:
                ok, msg, view = _oauth_start_trae(
                    phone, name, lambda g: _trae_oauth_save(name, g))
            except Exception as e:
                ok, msg, view = False, "发起 Trae 登录失败：%s" % str(e)[:150], None
            out = dict(view or {})
            out["ok"] = ok
            out["msg"] = msg
            self._send(200, out)
        elif platform == "codearts":
            # CodeArts 短信直登：自建 OAuth 会话（DPoP），refresh 归看板独享
            try:
                ok, msg, view = _oauth_start_codearts(
                    phone, name, lambda g: _codearts_oauth_save(name, g))
            except Exception as e:
                ok, msg, view = False, "发起 CodeArts 登录失败：%s" % str(e)[:150], None
            out = dict(view or {})
            out["ok"] = ok
            out["msg"] = msg
            self._send(200, out)

        elif platform == "officeace":
            # OfficeACE 短信直登：驱动桌面端本地 API（127.0.0.1:3004）完成华为云登录
            try:
                ok, msg, view = _oauth_start_officeace(
                    phone, name, lambda g: _officeace_login_save(name, g))
            except Exception as e:
                ok, msg, view = False, "发起 OfficeACE 登录失败：%s" % str(e)[:150], None
            out = dict(view or {})
            out["ok"] = ok
            out["msg"] = msg
            self._send(200, out)
        elif platform == "qwenwork":
            # 千问办公短信直登：OAuth 授权码 + PKCE + 本地随机回调端口
            # （授权页 https://qwenwork.cn/oauth2/auth → /signin，实测 #login-phone/#login-code）
            try:
                ok, msg, view = _oauth_start_qwenwork(
                    phone, name, lambda g: _qwenwork_oauth_save(name, g))
            except Exception as e:
                ok, msg, view = False, "发起千问办公登录失败：%s" % str(e)[:150], None
            out = dict(view or {})
            out["ok"] = ok
            out["msg"] = msg
            self._send(200, out)
        elif platform not in _OAUTH_PROVIDERS:
            self._send(200, {"ok": False, "msg": "该平台暂不支持短信验证码登录"})
        elif not _has_playwright():
            self._send(200, {"ok": False, "msg": "缺少依赖 playwright，无法拉起登录窗口。"})
        else:
            try:
                ok, msg, view = _oauth_start_sms_job(
                    platform, phone, lambda grant: _oauth_save(platform, name, grant))
            except Exception as e:
                ok, msg, view = False, "发起短信登录失败：%s" % str(e)[:150], None
            out = dict(view or {})
            out["ok"] = ok
            out["msg"] = msg
            self._send(200, out)

    def _r_api_account_sms_code(self, body):
        jid = (body.get("job") or "").strip()
        code = (body.get("code") or "").strip()
        if not OAUTH_OK:
            self._send(200, {"ok": False, "msg": "后端未加载 oauth 模块"})
        else:
            try:
                ok, msg = _oauth_submit_code(jid, code)
            except Exception as e:
                ok, msg = False, "提交验证码失败：%s" % str(e)[:150]
            self._send(200, {"ok": ok, "msg": msg})


    # ── OfficeACE：一键启动桌面端客户端（本地 API 未就绪时的兜底手段）──
    def _r_api_officeace_launch(self, body):
        if not OAUTH_OK:
            self._send(200, {"ok": False, "msg": "后端未加载 oauth 模块"})
        else:
            try:
                ok, base, note = _officeace_autostart(wait=45, need_gui=True)
            except Exception as e:
                ok, base, note = False, "", "启动失败：%s" % str(e)[:150]
            self._send(200, {"ok": bool(ok),
                             "msg": note or ("客户端已就绪（%s）" % base if ok
                                             else "未能启动客户端"),
                             "api": base})

    def _r_api_officeace_status_post(self, body):
        # 见 do_GET（此处保留兜底，允许 POST 形式调用）
        if not OAUTH_OK:
            self._send(200, {"ok": False, "msg": "后端未加载 oauth 模块"})
        else:
            try:
                ok, base, info = _officeace_probe(timeout=5)
            except Exception as e:
                ok, base, info = False, "", {"error": str(e)[:120]}
            self._send(200, {"ok": bool(ok), "api": base,
                             "exe": _officeace_exe_path(),
                             "info": info})


    # ── 浏览器辅助登录（备用）：未安装桌面客户端时，用受控 Chromium 登录后抓凭据 ──
    def _r_api_account_browser_login(self, body):
        platform = body.get("platform")
        name = (body.get("name") or "").strip()
        if platform not in ("lingxi", "workbuddy_ai", "doubao"):
            self._send(200, {"ok": False, "msg": "该平台暂不支持浏览器登录"})
        elif not _has_playwright():
            self._send(200, {"ok": False, "msg": "缺少依赖 playwright，浏览器登录不可用。"
                                                 "请在本看板所用的 Python 下执行： pip install playwright "
                                                 "然后 playwright install chromium；"
                                                 "也可改用「粘贴 token / Cookie」直接添加账号。"})
        else:
            jid = _new_blogin(platform, name)
            threading.Thread(target=_run_blogin, args=(jid, platform, name), daemon=True).start()
            self._send(200, {"ok": True, "job": jid})

    def _r_api_account_browser_login_status_post(self, body):
        q = urllib.parse.parse_qs(urllib.parse.urlparse(self.path).query)
        jid = (q.get("job") or [""])[0]
        job = BLOGINS.get(jid)
        if not job:
            self._send(404, {"error": "job not found"})
        else:
            self._send(200, {"job": jid, "status": job["status"], "text": job["text"],
                             "finished": job["finished"], "ok": job["ok"],
                             "result": job["result"], "name": job["name"],
                             "platform": job["platform"]})

    # ── 商汤小浣熊：手动签到（用已存登录态打开领取页，用户自己拖滑块）──
    # 领取最后一步是阿里云滑块，纯后端过不了；此处只注入 xhx_token 打开首页，
    # 首页顶部有「领取积分」入口，用户手动完成即可。token 由适配器负责续期。
    # auto=true：打开页面后自动点「领取积分」+ 拟人拖滑块（失败安静退回手动）。
    def _r_api_raccoon_open_claim(self, body):
        name = (body.get("name") or "").strip()
        auto = bool(body.get("auto"))
        if not _has_playwright():
            self._send(200, {"ok": False, "msg": "缺少依赖 playwright，无法拉起浏览器。"
                                                 "请在看板所用 Python 下执行： pip install playwright "
                                                 "然后 playwright install chromium。"})
            return
        try:
            import platforms.raccoon as _rcn
            accs = _rcn.load_accounts() or {}
            if not accs:
                self._send(200, {"ok": False, "msg": "未配置小浣熊账号"})
                return
            if name and name in accs:
                ent = accs[name]
            elif len(accs) == 1:
                name, ent = next(iter(accs.items()))
            else:
                self._send(200, {"ok": False, "msg": "请指定要签到的账号名"})
                return
            # 先确保 access 有效（过期则用 refresh/密码自动续期），拿最新 token 注入 cookie
            try:
                _rcn.ensure_token(ent, name=name)
            except Exception:
                pass
            tok = str(ent.get("token") or "").strip()
            if not tok:
                self._send(200, {"ok": False, "msg": "该账号无可用登录态，请先重新登录后再试"})
                return
        except Exception as e:
            self._send(200, {"ok": False, "msg": "读取账号失败：%s" % str(e)[:120]})
            return
        # 浏览器窗口需保持打开，放到后台线程，避免阻塞本次 HTTP 请求
        if auto:
            jid = _new_claim_job("raccoon", name)
            threading.Thread(target=_run_claim_job, args=(jid, "raccoon", name, {"xhx_token": tok}),
                             daemon=True).start()
            self._send(200, {"ok": True, "job": jid,
                             "msg": "已启动小浣熊一键签到（账户：%s）：自动点「领取积分」→ 拟人拖滑块 → 校验；浏览器窗口保持打开，失败可在窗口里手动拖。" % name})
            return
        def _bg():
            try:
                import browser_login as blmod
                blmod.manual_browser_claim("raccoon", {"xhx_token": tok},
                                           progress=lambda s, t: log("[raccoon] %s: %s" % (s, t)))
            except Exception as e:
                log("[raccoon] 手动签到拉浏览器异常：%s" % str(e)[:160])
        threading.Thread(target=_bg, daemon=True).start()
        self._send(200, {"ok": True,
                         "msg": "已拉起浏览器打开小浣熊领取页（账户：%s）。首页顶部点「领取积分」→ 拖动滑块 → 完成；签到窗口保持打开，签完关闭即可。" % name})

    def _r_api_raccoon_claim_status(self):
        """小浣熊一键签到作业状态：?job=claimN。与 browser_login_status 同构。"""
        q = urllib.parse.parse_qs(urllib.parse.urlparse(self.path).query)
        jid = (q.get("job") or [""])[0]
        job = CLAIM_JOBS.get(jid)
        if not job:
            self._send(404, {"error": "job not found"})
        else:
            self._send(200, {"job": jid, "status": job["status"], "text": job["text"],
                             "finished": job["finished"], "ok": job["ok"],
                             "result": job["result"], "name": job["name"],
                             "platform": job["platform"]})


# ── 路由表（2026-10-13 路由表化：elif 巨链 → 显式分发表）─────────────────
# 新增路由 = 写一个 Handler._r_* 方法 + 在下表注册一行；do_GET/do_POST 不再改动。
_GET_ROUTES = {
    "/": Handler._r_index,
    "/index.html": Handler._r_index,
    "/dashboard": Handler._r_index,
    "/assets/token_panel.js": Handler._r_assets_token_panel,
    "/tokens": Handler._r_tokens,
    "/api/tokens": Handler._r_api_tokens,
    "/api/stream": Handler._r_api_stream,
    "/api/state": Handler._r_api_state,
    "/v1/models": Handler._r_v1_models,
    "/api/proxy_usage": Handler._r_api_proxy_usage,
    "/api/proxy_info": Handler._r_api_proxy_info,
    "/api/pool_quota": Handler._r_api_pool_quota,
    "/api/wbai_limits": Handler._r_api_wbai_limits,
    "/api/progress": Handler._r_api_progress,
    "/api/log": Handler._r_api_log,
    "/api/account/browser_login_status": Handler._r_api_account_browser_login_status,
    "/api/raccoon/claim_status": Handler._r_api_raccoon_claim_status,
    "/api/account/oauth_status": Handler._r_api_account_oauth_status,
    "/api/officeace/status": Handler._r_api_officeace_status,
    "/api/ping": Handler._r_api_ping,
}

_POST_ROUTES = {
    "/v1/chat/completions": Handler._r_v1_chat_completions,
    "/v1/messages": Handler._r_v1_messages,
    "/v1/messages/count_tokens": Handler._r_v1_count_tokens,
    "/v1/responses": Handler._r_v1_responses,
    "/api/run": Handler._r_api_run,
    "/api/refresh": Handler._r_api_refresh,
    "/api/account/wb_send": Handler._r_api_account_wb_send,
    "/api/account/wb_login": Handler._r_api_account_wb_login,
    "/api/account/wb_batch_send": Handler._r_api_account_wb_batch_send,
    "/api/account/wb_batch_login": Handler._r_api_account_wb_batch_login,
    "/api/account/add": Handler._r_api_account_add,
    "/api/account/remove": Handler._r_api_account_remove,
    "/api/account/rename": Handler._r_api_account_rename,
    "/api/account/import_local": Handler._r_api_account_import_local,
    "/api/account/oauth_start": Handler._r_api_account_oauth_start,
    "/api/account/sms_start": Handler._r_api_account_sms_start,
    "/api/account/sms_code": Handler._r_api_account_sms_code,
    "/api/officeace/launch": Handler._r_api_officeace_launch,
    "/api/officeace/status": Handler._r_api_officeace_status_post,
    "/api/account/browser_login": Handler._r_api_account_browser_login,
    "/api/account/browser_login_status": Handler._r_api_account_browser_login_status_post,
    "/api/raccoon/open_claim": Handler._r_api_raccoon_open_claim,
    "/api/proxy_account_toggle": Handler._r_api_proxy_account_toggle,
}