"""SQLite 访问层：连接管理 + 建表 + 事务助手。"""
import os
import sqlite3

from flask import g, has_app_context

import config

_standalone = None      # 命令行脚本（seed/selftest 等）在应用上下文之外的连接


def connect():
    conn = sqlite3.connect(config.DB_PATH)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON")
    return conn


def get_db():
    global _standalone
    if has_app_context():
        if "db" not in g:
            g.db = connect()
        return g.db
    if _standalone is None:
        _standalone = connect()
    return _standalone


def close_standalone():
    global _standalone
    if _standalone is not None:
        _standalone.close()
        _standalone = None


def close_db(exc=None):
    db = g.pop("db", None)
    if db is not None:
        db.close()


def init_db(path=None):
    """建库建表（幂等）。"""
    config.ensure_dirs()
    path = path or config.DB_PATH
    schema_path = os.path.join(config.BASE_DIR, "models", "schema.sql")
    with open(schema_path, encoding="utf-8") as f:
        schema = f.read()
    conn = sqlite3.connect(path)
    try:
        conn.executescript(schema)
        conn.commit()
    finally:
        conn.close()
    return path


def query(sql, args=(), one=False):
    cur = get_db().execute(sql, args)
    rows = cur.fetchall()
    cur.close()
    return (rows[0] if rows else None) if one else rows


def execute(sql, args=()):
    db = get_db()
    cur = db.execute(sql, args)
    db.commit()
    last = cur.lastrowid
    cur.close()
    return last


def init_app(app):
    app.teardown_appcontext(close_db)