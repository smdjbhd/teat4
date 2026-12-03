#!/usr/bin/env python3
"""初始化演示数据：角色、权限、组织单位、用户、数据字典。

可重复执行：已存在（按唯一键判断）的记录会跳过，不会重复插入。
用法：python3 scripts/seed.py [--reset]
"""
import os
import sqlite3
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import config
import db
from crypto import service as crypto

# ---------------- 权限点 ----------------
PERMS = [
    ("doc:create", "起草公文", "发文"),
    ("doc:view_org", "查看本单位公文", "发文"),
    ("doc:audit", "审核公文", "发文"),
    ("doc:send", "发送公文", "发文"),
    ("inbox:view", "查看收文", "收文"),
    ("inbox:sign", "签收公文", "收文"),
    ("inbox:handle", "处理公文", "收文"),
    ("sys:org", "组织单位管理", "系统管理"),
    ("sys:user", "用户管理", "系统管理"),
    ("sys:role", "权限设置", "系统管理"),
    ("key:manage", "密钥管理", "密码管理"),
    ("audit:view", "审计日志查询", "安全审计"),
    ("dict:manage", "数据字典维护", "系统管理"),
]

# ---------------- 角色 ----------------
ROLES = [
    ("operator", "操作员（科员）", "起草、发送、签收、处理公文", 1),
    ("auditor", "审核员（科长/处长）", "审核本单位公文并数字签名", 1),
    ("admin", "系统管理员", "管理账号与组织单位", 1),
    ("secadmin", "安全保密管理员", "管理权限与密钥", 1),
    ("secaudit", "安全审计员", "查看审计日志", 1),
]

ROLE_PERMS = {
    "operator": ["doc:create", "doc:view_org", "doc:send", "inbox:view", "inbox:sign", "inbox:handle"],
    "auditor": ["doc:view_org", "doc:audit", "inbox:view"],
    "admin": ["sys:org", "sys:user", "dict:manage"],
    "secadmin": ["sys:role", "key:manage"],
    "secaudit": ["audit:view"],
}

# ---------------- 组织单位 ----------------
ORGS = [
    ("000", "市政府", None, 1),
    ("001", "市政府办公室", "000", 1),
    ("002", "市财政局", "000", 2),
    ("003", "市教育局", "000", 3),
]

INIT_PASSWORD = "Edoc@2024"

# username, 姓名, 组织代码, 角色, 说明
USERS = [
    ("zhangwei", "张伟", "001", "operator", "市政府办公室 科员"),
    ("lina", "李娜", "001", "auditor", "市政府办公室 科长"),
    ("zhaomin", "赵敏", "002", "operator", "市财政局 科员"),
    ("sunhao", "孙浩", "002", "auditor", "市财政局 科长"),
    ("wangqiang", "王强", "001", "admin", "系统管理员"),
    ("liuyang", "刘洋", "001", "secadmin", "安全保密管理员"),
    ("chenjing", "陈静", "001", "secaudit", "安全审计员"),
]

DICTS = [
    ("secret_level", "公开", "公开", 1),
    ("secret_level", "内部", "内部", 2),
    ("secret_level", "秘密", "秘密", 3),
    ("secret_level", "机密", "机密", 4),
    ("urgency", "普通", "普通", 1),
    ("urgency", "急件", "急件", 2),
    ("urgency", "特急", "特急", 3),
    ("doc_type", "通知", "通知", 1),
    ("doc_type", "请示", "请示", 2),
    ("doc_type", "报告", "报告", 3),
    ("doc_type", "函", "函", 4),
]


def _conn(path=None):
    conn = sqlite3.connect(path or config.DB_PATH)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON")
    return conn


def seed_roles(conn):
    for code, name, remark, builtin in ROLES:
        conn.execute(
            "INSERT OR IGNORE INTO t_role (code, name, remark, builtin) VALUES (?,?,?,?)",
            (code, name, remark, builtin),
        )
    for code, name, module in PERMS:
        conn.execute(
            "INSERT OR IGNORE INTO t_perm (code, name, module) VALUES (?,?,?)", (code, name, module)
        )
    for role_code, perm_codes in ROLE_PERMS.items():
        role_id = conn.execute("SELECT id FROM t_role WHERE code=?", (role_code,)).fetchone()["id"]
        for perm_code in perm_codes:
            perm_id = conn.execute("SELECT id FROM t_perm WHERE code=?", (perm_code,)).fetchone()["id"]
            conn.execute(
                "INSERT OR IGNORE INTO t_role_perm (role_id, perm_id) VALUES (?,?)",
                (role_id, perm_id),
            )


def seed_orgs(conn):
    code_to_id = {}
    for code, name, parent_code, sort in ORGS:
        row = conn.execute("SELECT id FROM t_org WHERE code=?", (code,)).fetchone()
        if row:
            code_to_id[code] = row["id"]
            continue
        parent_id = code_to_id.get(parent_code) if parent_code else None
        cur = conn.execute(
            "INSERT INTO t_org (code, name, parent_id, sort) VALUES (?,?,?,?)",
            (code, name, parent_id, sort),
        )
        code_to_id[code] = cur.lastrowid
    return code_to_id


def seed_users(conn, org_ids):
    for username, real_name, org_code, role_code, _remark in USERS:
        if conn.execute("SELECT id FROM t_user WHERE username=?", (username,)).fetchone():
            continue
        salt, digest, iters = crypto.hash_password(INIT_PASSWORD)
        cur = conn.execute(
            "INSERT INTO t_user (username, real_name, org_id, pwd_salt, pwd_hash, pwd_iter)"
            " VALUES (?,?,?,?,?,?)",
            (username, real_name, org_ids.get(org_code), salt, digest, iters),
        )
        ruff = conn.execute("SELECT id FROM t_role WHERE code=?", (role_code,)).fetchone()
        conn.execute(
            "INSERT OR IGNORE INTO t_user_role (user_id, role_id) VALUES (?,?)",
            (cur.lastrowid, ruff["id"]),
        )


def seed_dicts(conn):
    for dict_type, key, value, sort in DICTS:
        conn.execute(
            "INSERT OR IGNORE INTO t_dict (dict_type, dict_key, dict_value, sort) VALUES (?,?,?,?)",
            (dict_type, key, value, sort),
        )


def seed_keys():
    """初始化密码材料：主密钥、KEK、内容密钥、用户签名密钥对。

    主密钥口令取自 config.MK_PASSPHRASE（可用环境变量 EDOC_MK_PASSPHRASE 覆盖），
    只在「首次初始化」时使用，之后服务重启必须由安全保密管理员在页面上解锁。
    """
    from service import key_service

    try:
        has_kek = db.query("SELECT id FROM t_key WHERE usage='kek' AND state='active'", one=True)
        if not has_kek:
            if not key_service.master_exists():
                key_service.init_master(config.MK_PASSPHRASE)
                print("已初始化主密钥，包裹口令见 config.MK_PASSPHRASE")
            if not key_service.is_unlocked():
                key_service.unlock(config.MK_PASSPHRASE)
            key_service.ensure_kek()
            key_service.ensure_content_key()
            n = key_service.ensure_user_keys()
            print("密码材料就绪：KEK 1 个、内容密钥 1 个、用户 SM2 密钥对 %d 个" % n)
        elif key_service.is_unlocked():
            key_service.ensure_content_key()
            key_service.ensure_user_keys()
    except key_service.KeyServiceError as e:
        print("密码材料初始化跳过：%s（请在「密钥管理」页面解锁后点击「补齐用户签名密钥」）" % e)


def ensure_seed(path=None, verbose=True):
    """幂等初始化。app.py 启动时调用。"""
    path = path or config.DB_PATH
    if not os.path.exists(path):
        db.init_db(path)
    conn = _conn(path)
    try:
        seed_roles(conn)
        org_ids = seed_orgs(conn)
        seed_users(conn, org_ids)
        seed_dicts(conn)
        conn.commit()
    finally:
        conn.close()
    seed_keys()
    if verbose:
        print("演示数据就绪：初始口令 %s（演示环境，报告中将说明应强制首次修改）" % INIT_PASSWORD)


def main():
    if "--reset" in sys.argv and os.path.exists(config.DB_PATH):
        os.remove(config.DB_PATH)
        print("已删除旧数据库：%s" % config.DB_PATH)
    if not os.path.exists(config.DB_PATH):
        db.init_db()
    ensure_seed()


if __name__ == "__main__":
    main()