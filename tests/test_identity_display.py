# -*- coding: utf-8 -*-
"""账号身份展示（2026-12-01 全局改版）

规则：卡片第一行昵称、第二行浅灰手机号、第三行等级/版本，最多三行且单行省略。
- 后端 tasks._decorate_identity 负责把 nickname/phone 注入每个账号 payload；
- 前端 dispName/dispPhone 只决定「显示什么」，a.name（凭据键名）永远是身份键，
  改名/删号/跑任务都用它 —— 这层解耦是本改版不破坏现有链路的关键。
"""
import os
import re
import shutil
import subprocess
import sys

import pytest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
HAS_NODE = bool(shutil.which("node"))
sys.path.insert(0, os.path.join(ROOT, "src"))
# registry.py 会把 sys.argv[1] 当端口解析（pytest 的参数会把它喂成文件路径）
sys.argv = [sys.argv[0]]

import tasks                      # noqa: E402
from doubao_nick import clean_nick, _cookies   # noqa: E402


class TestDecorateIdentity:
    def test_extra_nickname_wins(self):
        """适配器实时读到的昵称优先于凭据里的旧值。"""
        v = {"name": "豆包·43b271", "extra": {"nickname": "恬静", "phone": "13800001111"}}
        tasks._decorate_identity(v, "豆包·43b271", {"nickname": "歪歪"})
        assert v["nickname"] == "恬静"
        assert v["phone"] == "13800001111"

    def test_cred_nickname_fallback(self):
        """适配器没给昵称时用凭据里导入时抓存的那份。"""
        v = {"name": "x", "extra": {}}
        tasks._decorate_identity(v, "x", {"nickname": "恬静", "phone": "13900002222"})
        assert v["nickname"] == "恬静"
        assert v["phone"] == "13900002222"

    def test_phone_from_remark_name(self):
        """备注名本身就是 11 位手机号（WorkBuddy 批量登录）→ 第二行直接用它。"""
        v = {"name": "13800138000", "extra": {}}
        tasks._decorate_identity(v, "13800138000", {})
        assert v["phone"] == "13800138000"
        assert v["nickname"] == ""

    def test_missing_everything(self):
        """无 extra / 无凭据元数据：留空，前端回退备注名，不能让卡片炸。"""
        v = {"name": "x"}
        tasks._decorate_identity(v, "x", None)
        assert v["nickname"] == "" and v["phone"] == ""

    def test_idempotent_and_does_not_touch_extra(self):
        v = {"name": "x", "extra": {"nickname": "a"}}
        tasks._decorate_identity(v, "x", {})
        tasks._decorate_identity(v, "x", {})
        assert v["nickname"] == "a"
        assert v["extra"] == {"nickname": "a"}    # 只加顶层字段，不改 extra

    def test_truncated(self):
        v = {"name": "x", "extra": {"nickname": "名" * 60, "phone": "1" * 40}}
        tasks._decorate_identity(v, "x", {})
        assert len(v["nickname"]) <= 40 and len(v["phone"]) <= 20


class TestDoubaoNickHelpers:
    def test_clean_single_line(self):
        assert clean_nick(" 恬\n静 ") == "恬 静"
        assert clean_nick(None) == ""

    def test_clean_length(self):
        assert len(clean_nick("名" * 50)) == 20

    def test_cookies_parse(self):
        ck = _cookies("sessionid=abc; uid_tt=123; bad; empty=")
        names = [c["name"] for c in ck]
        assert names == ["sessionid", "uid_tt", "empty"]
        assert ck[0]["domain"] == ".doubao.com"


_FRONT_JS_RE = re.compile(r"(function _isPhoneLike.*?)(?=function miniTagHTML)", re.S)


@pytest.mark.skipif(not HAS_NODE, reason="需要 node 校验前端函数")
class TestFrontendDisplay:
    """直接跑页面里的真实函数（不是复刻），防止改了 JS 逻辑但没测到。"""

    def _run(self, body):
        html = open(os.path.join(ROOT, "src", "index.html"), encoding="utf-8").read()
        m = _FRONT_JS_RE.search(html)
        assert m, "index.html 里找不到 dispName/dispPhone"
        js = m.group(1) + "\n" + body
        r = subprocess.run(["node", "-e", js], capture_output=True, text=True, timeout=30)
        assert r.returncode == 0, r.stderr[:400]
        return r.stdout.strip()

    def test_nickname_first(self):
        out = self._run(
            "const a={name:'豆包·43b271',nickname:'恬静',phone:'13800001111'};"
            "console.log(dispName(a)+'|'+dispPhone(a));")
        assert out == "恬静|13800001111"

    def test_fallback_to_name(self):
        out = self._run(
            "const a={name:'豆包·43b271',extra:{phone:'13800001111'}};"
            "console.log(dispName(a)+'|'+dispPhone(a));")
        assert out == "豆包·43b271|13800001111"

    def test_no_duplicate_when_name_is_phone(self):
        out = self._run(
            "const a={name:'13800138000',extra:{}};"
            "console.log(dispName(a)+'|'+dispPhone(a)+'|');")
        assert out == "13800138000||"

    def test_extra_nickname_used(self):
        out = self._run(
            "const a={name:'x',extra:{nickname:'一只总柴'}};"
            "console.log(dispName(a));")
        assert out == "一只总柴"

    def test_empty_name_safe(self):
        out = self._run("console.log(dispName(null)+'|'+dispPhone({}));")
        assert out == "?|"

    def test_level_strips_platform_prefix(self):
        """第三行不重复平台名：Qoder CN · personal_standard 在 174px 里必被截断。"""
        out = self._run(
            "const a={level:'Qoder CN · personal_standard'};"
            "console.log(dispLevel(a,'qoder')+'|'+dispLevel(a,'miniTag'));")
        assert out == "personal_standard|Qoder CN · personal_standard"

    def test_level_codearts(self):
        out = self._run(
            "const a={level:'CodeArts Agent · 华为云'};"
            "console.log(dispLevel(a,'codearts'));")
        assert out == "华为云"

    def test_level_empty_safe(self):
        out = self._run("console.log('['+dispLevel(null,'qoder')+']');")
        assert out == "[]"
