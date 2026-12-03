#!/usr/bin/env python3
"""电子公文交换系统 —— Flask 入口。"""
import os
import secrets

from flask import Flask, g, redirect, render_template, request, session, url_for

import config
import db
from crypto import service as crypto
from service import audit_service, auth_service

# 蓝图
from web.auth import bp as auth_bp
from web.org import bp as org_bp
from web.user import bp as user_bp
from web.role import bp as role_bp
from web.keymgr import bp as keymgr_bp
from web.doc import bp as doc_bp
from web.inbox import bp as inbox_bp
from web.audit import bp as audit_bp
from web.dictmgr import bp as dict_bp


def _load_secret_key():
    config.ensure_dirs()
    if os.path.exists(config.SECRET_KEY_FILE):
        with open(config.SECRET_KEY_FILE, "rb") as f:
            return f.read()
    key = secrets.token_bytes(32)
    fd = os.open(config.SECRET_KEY_FILE, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "wb") as f:
        f.write(key)
    return key


def create_app():
    app = Flask(__name__)
    app.config.update(
        SECRET_KEY=_load_secret_key(),
        SESSION_COOKIE_NAME=config.SESSION_COOKIE_NAME,
        SESSION_COOKIE_HTTPONLY=True,
        SESSION_COOKIE_SAMESITE="Lax",
        MAX_CONTENT_LENGTH=2 * 1024 * 1024,
        JSON_AS_ASCII=False,
    )
    db.init_app(app)

    for bp in (
        auth_bp, org_bp, user_bp, role_bp, keymgr_bp,
        doc_bp, inbox_bp, audit_bp, dict_bp,
    ):
        app.register_blueprint(bp)

    # ---------- 请求前置：会话校验 + CSRF ----------
    @app.before_request
    def _guard():
        # 仅用于自动截图：设置 EDOC_DEMO_TOKEN 后，可用 ?__u=用户名&__t=令牌 免交互登录
        if os.environ.get("EDOC_DEMO_TOKEN") and request.args.get("__u"):
            if request.args.get("__t") == os.environ["EDOC_DEMO_TOKEN"]:
                try:
                    auth_service.login(
                        request.args["__u"], "Edoc@2024", "127.0.0.1"
                    )
                    session.permanent = True
                except auth_service.AuthError:
                    pass

        # 所有 POST 一律校验 CSRF 令牌（含登录表单，防登录 CSRF）
        if request.method == "POST":
            token = session.get("_csrf")
            sent = request.form.get("_csrf") or request.headers.get("X-CSRF-Token")
            if not token or sent != token:
                return render_template(
                    "error.html", code=400, message="表单已过期（CSRF 校验失败），请返回重试"
                ), 400

        # 静态资源与登录页放行（无需登录态）
        if request.endpoint in ("static", "auth.login"):
            return None

        ok, reason = auth_service.check_session()
        if not ok:
            if reason is None:
                return redirect(url_for("auth.login", next=request.path))
            session.clear()
            return redirect(url_for("auth.login", reason=reason))

        user = auth_service.current_user()
        if not user:
            session.clear()
            return redirect(url_for("auth.login"))

        return None

    # ---------- 模板全局 ----------
    @app.context_processor
    def _inject():
        from service import key_service

        def csrf_token():
            if "_csrf" not in session:
                session["_csrf"] = secrets.token_urlsafe(24)
            return session["_csrf"]

        return {
            "current_user": auth_service.current_user(),
            "has_perm": auth_service.has_perm,
            "has_role": auth_service.has_role,
            "csrf_token": csrf_token,
            "SECRET_LEVELS": config.SECRET_LEVELS,
            "URGENCY_LEVELS": config.URGENCY_LEVELS,
            "DOC_STATUS_TEXT": config.DOC_STATUS_TEXT,
            "INBOX_STATUS_TEXT": config.INBOX_STATUS_TEXT,
            "ACTION_TEXT": audit_service.ACTION_TEXT,
            "key_locked": not key_service.is_unlocked(),
            "version": "1.0.0",
        }

    @app.errorhandler(403)
    def _403(_e):
        return render_template("error.html", code=403, message="权限不足，无法执行该操作"), 403

    @app.errorhandler(404)
    def _404(_e):
        return render_template("error.html", code=404, message="页面不存在"), 404

    @app.errorhandler(500)
    def _500(e):
        app.logger.exception("服务内部错误: %s", e)
        return render_template("error.html", code=500, message="服务内部错误，请联系管理员"), 500

    @app.template_filter("dt")
    def _dt(value):
        return (value or "")[:19]

    return app


app = create_app()


if __name__ == "__main__":
    db.init_db()
    from scripts.seed import ensure_seed
    ensure_seed()
    if os.environ.get("EDOC_AUTO_UNLOCK"):  # 仅用于自动截图/演示
        from service import key_service
        key_service.unlock(config.MK_PASSPHRASE)
        print("演示模式：密码服务已自动解锁")
    print("电子公文交换系统启动：http://0.0.0.0:8000")
    app.run(host="0.0.0.0", port=8000, debug=False)