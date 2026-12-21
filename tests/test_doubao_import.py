# -*- coding: utf-8 -*-
"""豆包客户端凭据导入（local_import.read_doubao）单元测试。

锁定 2026-11-25 实测通过的解密协议（勿回退）：
  - 主密钥：Local State os_crypt.encrypted_key → DPAPI → AES-256（32 字节）
  - Cookie 值：v10/v11 = AES-256-GCM(nonce12 + ct + tag16)
  - 明文可能有 32 字节校验头（豆包定制，有/无两种变体并存）
    → 严格 UTF-8 双候选判定：先原文、后去头；全失败返回 None
  - 多账号 = 多 Profile，命名 豆包·{uid 尾 6 位}，重复加 -2/-3 尾号
离线测试：不读真实客户端数据、不联网、不落盘。
"""
import base64
import os
import sys

import pytest
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

sys.path.insert(0, os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "src"))

from local_import import _doubao_cookie_value, _doubao_name  # noqa: E402

_KEY = os.urandom(32)


def _enc(value: str, with_header: bool) -> bytes:
    """构造 v10 blob：nonce12 + ct+tag16；明文可带 32 字节二进制校验头。"""
    raw = value.encode("utf-8")
    if with_header:
        raw = os.urandom(32) + raw   # 摘要二进制 → 严格 UTF-8 解码必失败
    nonce = os.urandom(12)
    ct = AESGCM(_KEY).encrypt(nonce, raw, None)
    return b"v10" + nonce + ct


# ── _doubao_cookie_value ──────────────────────────
def test_decrypt_plain_variant():
    """无校验头变体：明文直接可读。"""
    blob = _enc("sessionid_value_123", with_header=False)
    assert _doubao_cookie_value(_KEY, blob) == "sessionid_value_123"


def test_decrypt_header_variant():
    """32 字节校验头变体（豆包定制，tututashu/doubao-auto-checkin 同款）：去头取值。"""
    blob = _enc("sid-abcdef", with_header=True)
    assert _doubao_cookie_value(_KEY, blob) == "sid-abcdef"


def test_decrypt_short_blob_none():
    assert _doubao_cookie_value(_KEY, b"v10") is None
    assert _doubao_cookie_value(_KEY, b"v10" + os.urandom(10)) is None


def test_decrypt_bad_prefix_none():
    blob = _enc("x", with_header=False)
    assert _doubao_cookie_value(_KEY, b"v20" + blob[3:]) is None


def test_decrypt_tampered_none():
    """密文被篡改 → GCM 校验失败 → None，绝不返回密文残渣。"""
    blob = bytearray(_enc("hello", with_header=False))
    blob[20] ^= 0xFF
    assert _doubao_cookie_value(_KEY, bytes(blob)) is None


def test_decrypt_empty_value_none():
    """空值（两个候选都为空）→ None。"""
    nonce = os.urandom(12)
    blob = b"v10" + nonce + AESGCM(_KEY).encrypt(nonce, b"", None)
    assert _doubao_cookie_value(_KEY, blob) is None


# ── _doubao_name（2026-12-01 改版：昵称 > Profile 名 > uid 尾号）──────────
def test_name_from_uid_tail():
    """机器默认 Profile 名（Default / Profile N / 用户xxxxxx）无意义 → 退 uid 尾号。"""
    assert _doubao_name("1234567890abcdef", "Default", set()) == "豆包·abcdef"
    assert _doubao_name("1234567890abcdef", "Profile 8", set()) == "豆包·abcdef"
    assert _doubao_name("1234567890abcdef", "用户016017", set()) == "豆包·abcdef"


def test_name_nickname_first():
    """抓到昵称就用昵称：用户能一眼认出是哪个号。"""
    assert _doubao_name("1234567890abcdef", "Default", set(), "恬静") == "恬静"
    assert _doubao_name("1234567890abcdef", "Profile 10", set(), "歪歪") == "歪歪"


def test_name_fallback_to_profile():
    """昵称抓不到时用用户自己起的 Profile 名（Default/Profile N 不算）。"""
    assert _doubao_name("", "工作", set()) == "工作"
    assert _doubao_name("", "Profile 8", set()) == "豆包·账号"


def test_name_dedupe_suffix():
    """重名加 ·2/·3（同昵称多账号：靠卡片第二行手机号区分）。"""
    existing = {"豆包·abcdef"}
    assert _doubao_name("1234567890abcdef", "Default", existing) == "豆包·abcdef·2"
    existing.add("豆包·abcdef·2")
    assert _doubao_name("1234567890abcdef", "Default", existing) == "豆包·abcdef·3"
    assert _doubao_name("1", "Default", {"恬静"}, "恬静") == "恬静·2"


def test_name_short_uid_full():
    """uid 不足 6 位时全量使用（尾 6 位=自身）。"""
    assert _doubao_name("abc", "Default", set()) == "豆包·abc"


# ── read_doubao 结构（无客户端环境） ──────────────────────────
def test_read_doubao_no_client(monkeypatch, tmp_path):
    """客户端数据目录不存在 → 明确报错文案，不抛异常。"""
    import local_import
    monkeypatch.setattr(local_import, "DOUBAO_CLIENT_ROOTS", [str(tmp_path)])
    ok, msg, accs = local_import.read_doubao()
    assert ok is False and accs == {}
    assert "未找到豆包电脑版客户端数据" in msg


def test_read_doubao_registered():
    """read_doubao 必须注册进 READERS（webapi import_local 链路依赖）。"""
    import local_import
    assert local_import.READERS.get("doubao") is local_import.read_doubao


def test_registry_includes_doubao(monkeypatch):
    """registry.LOCAL_IMPORT_PLATFORMS 必须含 doubao（webapi 白名单）。"""
    monkeypatch.setattr(sys, "argv", ["registry.py"])   # registry 会解析 sys.argv[1] 为端口
    import registry
    assert "doubao" in registry.LOCAL_IMPORT_PLATFORMS


def test_platform_adapter_uses_cookie():
    """适配器凭据读取：导入记录 {"cookie": ...} 必须被 load_accounts 识别。"""
    from platforms import doubao as dbt
    ent = {"cookie": "sessionid=abc; uid_tt=1234567890abcdef"}
    assert dbt.cookie_of(ent)
    assert dbt.has_login(ent["cookie"])
    assert dbt.stable_uid(ent["cookie"]) == "1234567890abcdef"
