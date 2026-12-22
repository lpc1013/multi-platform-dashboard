# -*- coding: utf-8 -*-
"""
多平台账号看板 · 本地后端（启动入口）
═════════════════════════════════════════════════════════════════════════
给 index.html 提供真实数据与操作能力：
  GET  /            → 看板页面（index.html）
  GET  /api/state   → 所有平台 / 所有账号状态
  POST /api/run     → 执行操作：按 platform + 账号 + 任务（可异步）
  POST /api/refresh → 强制刷新，忽略缓存

只监听 127.0.0.1，凭据与 token 不出本机。

分层（2026-10-13 起，God Object 拆分完成）：
  registry.py         平台注册表 + 端口
  logstore.py         运行日志（内存 + backend_run.log）
  cred_store.py       凭据存储层（原子写 + 双重锁 + DPAPI 加密 + 身份指纹键名）
  tasks.py            状态汇总（collect_state）+ 任务/浏览器登录调度（JOBS/BLOGINS）
  account_service.py  各登录通道的凭据落盘编排
  webapi.py           HTTP 路由（Handler）+ 本机来源防护
  server.py           本文件：只负责启动（Server / 单实例探测 / main）

平台适配器约定（platforms/<id>.py）：
  PLATFORM / LABEL / TASKS
  load_accounts() -> {name: cred}
  read_account(name, ent) -> 归一化状态 dict
  run_task(name, ent, task_key) -> {ok, msg, ...}

启动：
  python server.py            # 默认 http://127.0.0.1:8799
  python server.py 9000       # 指定端口
"""
import os
import sys
import json
import time
import threading

# 无控制台运行（pythonw.exe，开机自启计划任务）时 sys.stdout/stderr 为 None，
# 直接 print 会 AttributeError 导致起不来；统一指向 devnull（日志仍写 logstore 文件）。
if sys.stdout is None:
    sys.stdout = open(os.devnull, "w", encoding="utf-8", errors="replace")
if sys.stderr is None:
    sys.stderr = open(os.devnull, "w", encoding="utf-8", errors="replace")

# ⚠ 启动看板.bat 显式 chcp 936：stdout/stderr 被重定向到文件/管道时用 cp936 编码，
# 而代码里多处直接 print("⚠ …"/"✓ …")——GBK 编不出这些字符会 UnicodeEncodeError，
# 最重的一处（registry.py 适配器加载失败分支）会让后端直接起不来。
# 保留控制台原编码，只把编不出的字符换成 \uXXXX 转义：不崩溃、不乱码。
for _s in (sys.stdout, sys.stderr):
    try:
        _s.reconfigure(errors="backslashreplace")
    except Exception:
        pass

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)

import data_dir   # 凭据/运行产物外移到 %LOCALAPPDATA%\dashboard_analysis（import 即自动迁移）

try:
    import requests
except ImportError:
    sys.exit("缺少依赖 requests，请先：pip install requests")

# ── 兼容 re-export（薄壳模式，与 oauth 一期同款）──
# tests/test_core.py 与 openai_proxy.py 经 server.<name> 访问这些符号，保持零改动。
import cred_store
from cred_store import (
    CRED_FILES, IDENT_FIELDS, DEFAULT_LABEL, WB_LOGIN_FILE,
    read_json as _read_json, write_json as _write_json,
    cred_store_set as _cred_store_set, cred_store_remove as _cred_store_remove,
    ident_of as _ident_of, wb_match as _wb_match,
    dedupe_store as _dedupe_store, name_tail as _name_tail,
    alloc_account_name as _alloc_account_name, save_cred as _save_cred,
    locked as _cred_locked,
)
from logstore import log, LOG, LOG_FILE
from registry import PORT, PLATFORMS, PLATFORM_IDS, LOCAL_IMPORT_PLATFORMS
from tasks import (
    collect_state, run_tasks, run_job, start_job, JOBS, BLOGINS,
    _invalidate_state, _new_job, _new_blogin, _blogin_progress,
    _has_playwright, _run_blogin,
    CACHE_TTL, _state_cache, _lock, _blank_acct, _safe_read,
)
from account_service import (
    _wb_store_append, _oauth_save, _dumate_web_save, _lingxi_web_save,
    _codearts_identity, _codearts_oauth_save, _trae_oauth_save,
    _officeace_login_save,
)
from webapi import Handler, _allowed_hosts, _check_host_origin

import socketserver
import urllib.request


class Server(socketserver.ThreadingTCPServer):
    allow_reuse_address = True
    daemon_threads = True
    # 2026-12-21：socketserver 默认 request_queue_size=5（listen backlog），
    # 实测 50 并发起大量 WinError 10061 连接被拒（请求根本没进调度）。
    # 提到 256 与 ds-flash 池容量（约 467）匹配，允许突发连接排队进入。
    request_queue_size = 256

    def handle_error(self, request, client_address):
        """客户端（浏览器/iframe/curl）提前断开连接时，stdlib 会在读取请求阶段
        抛 ConnectionAbortedError/BrokenPipeError 并由 socketserver 打印堆栈——
        属正常现象，静默处理，避免控制台被刷屏。"""
        exc = sys.exc_info()[1]
        if isinstance(exc, (BrokenPipeError, ConnectionAbortedError, ConnectionResetError)):
            return
        super().handle_error(request, client_address)


def _already_running():
    """探测端口上是否已有看板实例在跑。

    必须主动探测：Server.allow_reuse_address=True 在 Windows 下允许多进程
    同时 bind 同一端口（与 Linux 不同），不探测就会出现两个后端并存、
    跨进程刷新竞争的诡异状态。"""
    try:
        with urllib.request.urlopen("http://127.0.0.1:%d/api/ping" % PORT, timeout=1.5) as r:
            data = json.loads(r.read().decode("utf-8") or "{}")
            return bool(data.get("ok")) and int(data.get("port") or 0) == PORT
    except Exception:
        return False


def _keepalive_loop():
    """凭证保活巡检（借閉 TraeWorkAssistant「定时保活续期」思路 + 华为云官方
    「缓存 + 临期前刷新」最佳实践）：每隔几小时做一次全量状态采集——
    各适配器的读取路径本身就会临期续期（CodeArts refresh_token 轮换 / 浏览器静默续登、
    OfficeACE 经客户端服务刷新 STS）。没有这一拍的话，续期只发生在「有人打开看板」时，
    几天不开面板凭证照样过期，用户只能天天手动登录。
    说明：collect_state(force=True) 的采集在锁外进行、完成后带 gen 校验回写，
    与 SWR/签到后的零散刷新天然互斥，不需要额外的去重锁。"""
    interval_s = 4 * 3600
    time.sleep(90)   # 等首轮启动采集完成，别和启动窗口的全量读叠在一起
    while True:
        try:
            t0 = time.time()
            collect_state(force=True)
            print("[keepalive] 凭证保活巡检完成，用时 %.1fs，%d 小时后再次巡检"
                  % (time.time() - t0, interval_s // 3600))
        except Exception as e:
            print("[keepalive] 巡检异常（下个周期继续）：%s" % str(e)[:160])
        time.sleep(interval_s)


def _fast_keepalive_loop():
    """短命凭证保活（2026-12-21）：CodeArts STS 仅 1 小时，4 小时巡检来不及。
    每 5 分钟只检查 CodeArts 临期账号并续期（有 refresh_token 走 DPoP，无则走
    存档 SSO 会话静默续登），让账号真正持续有效，不再出现「放半天就失效」。"""
    time.sleep(45)
    while True:
        try:
            try:
                import platforms.codearts as _ca
            except Exception:
                _ca = None
            if _ca is not None and hasattr(_ca, "keepalive_tick"):
                res = _ca.keepalive_tick()
                for nm, ok, msg in res or []:
                    if ok:
                        print("[keepalive-ca] %s 续期成功 %s" % (nm, msg or ""))
                    else:
                        print("[keepalive-ca] %s 续期未成功：%s" % (nm, (msg or "")[:100]))
        except Exception as e:
            print("[keepalive-ca] 巡检异常：%s" % str(e)[:120])
        time.sleep(300)


def _pool_quota_warm():
    """启动预热反代面板额度缓存（2026-12-21）。每个上游并发读一遍塞进
    webapi.Handler._PQ_CACHE，首次进面板即命中。失败静默（下次请求现算）。"""
    import time as _t
    _t.sleep(2)          # 等 serve_forever 起来，别和启动窗口抢资源
    try:
        import webapi as _wa
    except Exception:
        return
    pids = ("codearts", "officeace", "workbuddy_intl", "qwenwork",
            "raccoon", "lingxi", "tabbit")
    for pid in pids:
        try:
            key = {"workbuddy_intl": "wbai"}.get(pid, pid)
            accs = None
            import openai_proxy as ox
            load = ox._pool_spec(key)[0]
            mod = {"codearts": ox.cap, "officeace": ox.oac,
                   "wbai": ox.wai, "qwenwork": ox.qwk,
                   "tabbit": ox.tbb, "raccoon": ox.rcn,
                   "lingxi": ox.lxn}.get(key)
            accs = load() or {}
            if not accs:
                continue
            resp = _wa.Handler._pool_quota_compute(pid, key, mod, accs)
            _wa.Handler._PQ_CACHE[pid] = (_t.time(), resp)
        except Exception:
            pass


def main():
    os.chdir(HERE)
    url = "http://127.0.0.1:%d" % PORT
    if _already_running():
        print("=" * 62)
        print(" 端口 %d 已有看板后端在运行，不再启动第二个实例。" % PORT)
        print(" 直接打开浏览器即可：%s" % url)
        print("=" * 62)
        try:
            import webbrowser
            webbrowser.open(url)
        except Exception:
            pass
        return
    print("=" * 62)
    print(" 多平台账号看板后端已启动：%s" % url)
    print(" 平台：%s" % "、".join(PLATFORMS.keys()))
    print(" 数据目录：%s" % data_dir.DATA_DIR)
    if data_dir.MIGRATED:
        print(" 已自动外移：%s" % "、".join(data_dir.MIGRATED))
    print(" 仅监听本机回环，凭据不出本机。关闭此窗口即停止。")
    print("=" * 62)
    for pid, mod in PLATFORMS.items():
        try:
            n = len(mod.load_accounts())
        except Exception:
            n = 0
        print("  · %s：%s 个凭据" % (getattr(mod, "LABEL", pid), n))
    if not PLATFORMS:
        print("⚠ 没有任何平台适配器加载成功，请检查 platforms/ 目录。")
    print("浏览器打开：%s\n" % url)
    # 凭证保活巡检：临期自动续期（CodeArts/OfficeACE 等长期驻留的关键一拍）
    # 预热 Token 面板缓存：采集内核冷启动 12–15s，别让用户第一次点进面板才等。
    try:
        import token_panel as _tp
        _tp.ensure_started()
        print("  · Token 面板：后台预热中（首扫完成后缓存常驻）")
    except Exception as _te:
        print("  · Token 面板：⚠ 预热失败（%s）" % str(_te)[:100])
    threading.Thread(target=_keepalive_loop, daemon=True, name="cred-keepalive").start()
    # CodeArts 短命凭据快速保活（STS 1h，5 分钟粒度）
    threading.Thread(target=_fast_keepalive_loop, daemon=True, name="cred-keepalive-fast").start()
    # 千问办公 COSY 签名 sidecar：上游推理网关必须由客户端 wasm 签名，Python 侧
    # 无法直接调用，故以本地回环小进程承担。启动失败只降级该通道，不影响其它平台。
    try:
        import platforms.qwenwork as _qwk
        _sok, _smsg = _qwk.ensure_sidecar()
        print("  · 千问办公签名：%s%s" % ("✅ " if _sok else "⚠ ", _smsg))
    except Exception as _se:
        print("  · 千问办公签名：⚠ 未启动（%s）" % str(_se)[:100])
    # 反代面板额度预热（2026-12-21）：各上游每号额度读一次要 1–5s（并发后取最慢一号），
    # 页面一打开反代面板若缓存为空就得现场等。启动即在后台把 7 个上游额度灌进缓存，
    # 首次进面板直接命中。失败无害（下次请求现算），不阻塞启动。
    try:
        threading.Thread(target=_pool_quota_warm, daemon=True, name="pq-warm").start()
    except Exception:
        pass
    try:
        Server(("127.0.0.1", PORT), Handler).serve_forever()
    except KeyboardInterrupt:
        print("\n已停止。")
    except OSError as e:
        print("\n⚠ 端口 %d 绑定失败：%s" % (PORT, e))
        print("  可能是另一进程占用了端口（netstat -ano | findstr :%d 查看 PID）。" % PORT)
    finally:
        try:
            import platforms.qwenwork as _qwk2
            _qwk2.stop_sidecar()
        except Exception:
            pass


if __name__ == "__main__":
    main()
