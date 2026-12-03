"""认证与授权：登录、锁定、会话、权限判定。"""
import datetime

from flask import g, session

import config
import db
from crypto import service as crypto
from service import audit_service


class AuthError(Exception):
    pass


def now_str():
    return datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")


def parse_time(value):
    if not value:
        return None
    try:
        return datetime.datetime.strptime(value, "%Y-%m-%d %H:%M:%S")
    except ValueError:
        return None


# ---------------- 用户与权限 ----------------
def get_user(uid):
    return db.query("SELECT * FROM t_user WHERE id=?", (uid,), one=True)


def get_user_by_name(username):
    return db.query("SELECT * FROM t_user WHERE username=?", (username,), one=True)


def roles_of(uid):
    return db.query(
        "SELECT r.id, r.code, r.name FROM t_role r"
        " JOIN t_user_role ur ON ur.role_id = r.id WHERE ur.user_id=? ORDER BY r.id",
        (uid,),
    )


def role_codes(uid):
    return [r["code"] for r in roles_of(uid)]


def perms_of(uid):
    rows = db.query(
        "SELECT DISTINCT p.code FROM t_perm p"
        " JOIN t_role_perm rp ON rp.perm_id = p.id"
        " JOIN t_user_role ur ON ur.role_id = rp.role_id WHERE ur.user_id=?",
        (uid,),
    )
    return {r["code"] for r in rows}


def current_user():
    if "user" in g:
        return g.user
    uid = session.get("uid")
    g.user = get_user(uid) if uid else None
    return g.user


def has_perm(code):
    user = current_user()
    if not user:
        return False
    if "perms" not in g:
        g.perms = perms_of(user["id"])
    return code in g.perms


def has_role(code):
    user = current_user()
    if not user:
        return False
    if "role_codes" not in g:
        g.role_codes = role_codes(user["id"])
    return code in g.role_codes


# ---------------- 登录 / 登出 ----------------
def login(username, password, ip):
    """成功返回用户行；失败抛 AuthError（消息可直接展示给用户）。"""
    user = get_user_by_name((username or "").strip())
    if not user:
        audit_service.log("login_fail", "user", username, "fail", "账号不存在")
        raise AuthError("用户名或口令不正确")

    locked_until = parse_time(user["locked_until"])
    if locked_until and locked_until > datetime.datetime.now():
        audit_service.log("login_fail", "user", user["id"], "fail", "账号锁定中")
        raise AuthError("账号已被锁定，请 %s 后再试" % user["locked_until"])

    if user["status"] != 1:
        audit_service.log("login_fail", "user", user["id"], "fail", "账号已停用")
        raise AuthError("账号已停用，请联系系统管理员")

    if not crypto.verify_password(
        password or "", user["pwd_salt"], user["pwd_hash"], user["pwd_iter"]
    ):
        fail = user["fail_count"] + 1
        locked_until_new = None
        if fail >= config.LOGIN_MAX_FAIL:
            locked_until_new = (
                datetime.datetime.now()
                + datetime.timedelta(minutes=config.LOGIN_LOCK_MINUTES)
            ).strftime("%Y-%m-%d %H:%M:%S")
            fail = 0
        db.execute(
            "UPDATE t_user SET fail_count=?, locked_until=? WHERE id=?",
            (fail, locked_until_new, user["id"]),
        )
        audit_service.log(
            "login_fail", "user", user["id"], "fail",
            "口令错误，累计 %d 次%s" % (fail, "，账号已锁定" if locked_until_new else ""),
        )
        if locked_until_new:
            raise AuthError("口令错误次数过多，账号已锁定 %d 分钟" % config.LOGIN_LOCK_MINUTES)
        raise AuthError("用户名或口令不正确")

    db.execute(
        "UPDATE t_user SET fail_count=0, locked_until=NULL, last_login_at=? WHERE id=?",
        (now_str(), user["id"]),
    )
    password_hash_short = crypto.sm3_hex(user["pwd_hash"] + user["pwd_salt"])[:16]
    session.clear()
    session["uid"] = user["id"]
    session["username"] = user["username"]
    session["real_name"] = user["real_name"]
    session["pwd_mark"] = password_hash_short   # 口令变更后强制重新登录
    session["login_at"] = now_str()
    session["last_active"] = now_str()
    audit_service.log("login", "user", user["id"], "success", "登录成功")
    return user


def logout():
    if session.get("uid"):
        audit_service.log("logout", "user", session.get("uid"), "success", "退出登录")
    session.clear()


def check_session():
    """会话有效性：用户仍存在/启用、口令未变更、未超时。返回 (ok, 原因)。"""
    uid = session.get("uid")
    if not uid:
        return False, None
    user = get_user(uid)
    if not user or user["status"] != 1:
        return False, "账号状态已变更，请重新登录"
    mark = crypto.sm3_hex(user["pwd_hash"] + user["pwd_salt"])[:16]
    if session.get("pwd_mark") != mark:
        return False, "口令已变更，请重新登录"
    last = parse_time(session.get("last_active"))
    if last and (datetime.datetime.now() - last).total_seconds() > config.SESSION_TIMEOUT_SECONDS:
        return False, "会话已超时，请重新登录"
    session["last_active"] = now_str()
    return True, None


def touch():
    session["last_active"] = now_str()


# ---------------- 三员分立 ----------------
def check_separation(uid, new_role_codes):
    """同一账号不得同时具备系统管理员/安全保密管理员/安全审计员中的两个。"""
    hit = [c for c in config.SEPARATION_ROLES if c in new_role_codes]
    if len(hit) > 1:
        raise AuthError(
            "违反三员分立要求：系统管理员、安全保密管理员、安全审计员三者不得兼任"
        )


# ---------------- 路由装饰器 ----------------
def perm_required(code):
    """要求当前用户具备某个权限点，否则 403。"""
    from functools import wraps

    from flask import abort

    def decorator(fn):
        @wraps(fn)
        def wrapper(*args, **kwargs):
            if not has_perm(code):
                abort(403)
            return fn(*args, **kwargs)

        return wrapper

    return decorator