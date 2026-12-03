"""用户管理：账号维护、角色分配、口令重置（系统管理员）。"""
from flask import Blueprint, abort, flash, redirect, render_template, request, url_for

import db
from crypto import service as crypto
from service import audit_service, auth_service
from service.auth_service import AuthError, perm_required
from web.org import build_tree

bp = Blueprint("user", __name__, url_prefix="/sys/user")


def _org_options():
    return [
        (row["id"], "　" * depth + row["name"])
        for row, depth in build_tree()
        if row["status"] == 1
    ]


def _all_roles():
    return db.query("SELECT * FROM t_role ORDER BY id")


def _check_password(password):
    if len(password or "") < 8:
        raise AuthError("口令长度至少 8 位")
    if password.isdigit() or password.isalpha():
        raise AuthError("口令需同时包含字母和数字")


@bp.route("/")
@perm_required("sys:user")
def list_user():
    keyword = (request.args.get("q") or "").strip()
    org_id = request.args.get("org") or ""
    sql = (
        "SELECT u.*, o.name AS org_name,"
        " (SELECT group_concat(r.name, '、') FROM t_role r"
        "  JOIN t_user_role ur ON ur.role_id=r.id WHERE ur.user_id=u.id) AS role_names"
        " FROM t_user u LEFT JOIN t_org o ON o.id=u.org_id WHERE 1=1"
    )
    args = []
    if keyword:
        sql += " AND (u.username LIKE ? OR u.real_name LIKE ?)"
        args += ["%%%s%%" % keyword, "%%%s%%" % keyword]
    if org_id:
        sql += " AND u.org_id=?"
        args.append(org_id)
    sql += " ORDER BY u.id"
    return render_template(
        "user_list.html",
        users=db.query(sql, args),
        orgs=_org_options(),
        keyword=keyword,
        org_id=org_id,
    )


@bp.route("/create", methods=["GET", "POST"])
@perm_required("sys:user")
def create_user():
    roles = _all_roles()
    if request.method == "POST":
        form = request.form
        username = (form.get("username") or "").strip()
        real_name = (form.get("real_name") or "").strip()
        org_id = form.get("org_id") or None
        password = form.get("password") or ""
        role_ids = [int(x) for x in form.getlist("role_ids")]
        try:
            if not username or not real_name:
                raise AuthError("用户名和姓名不能为空")
            if not username.replace("_", "").isalnum():
                raise AuthError("用户名只能包含字母、数字和下划线")
            if db.query("SELECT id FROM t_user WHERE username=?", (username,), one=True):
                raise AuthError("用户名已存在：%s" % username)
            _check_password(password)
            codes = [r["code"] for r in roles if r["id"] in role_ids]
            auth_service.check_separation(None, codes)
            salt, digest, iters = crypto.hash_password(password)
            uid = db.execute(
                "INSERT INTO t_user (username, real_name, org_id, pwd_salt, pwd_hash, pwd_iter)"
                " VALUES (?,?,?,?,?,?)",
                (username, real_name, org_id, salt, digest, iters),
            )
            for rid in role_ids:
                db.execute(
                    "INSERT INTO t_user_role (user_id, role_id) VALUES (?,?)", (uid, rid)
                )
            audit_service.log(
                "user_create", "user", uid, "success",
                "新增用户 %s（%s），角色 %s" % (username, real_name, ",".join(codes)),
            )
            flash("用户已创建", "ok")
            return redirect(url_for("user.list_user"))
        except AuthError as e:
            flash(str(e), "error")
            return render_template(
                "user_form.html", user=None, roles=roles, orgs=_org_options(),
                form=form, checked=role_ids,
            )
    return render_template(
        "user_form.html", user=None, roles=roles, orgs=_org_options(),
        form={"username": "", "real_name": "", "org_id": ""}, checked=[],
    )


@bp.route("/<int:uid>/edit", methods=["GET", "POST"])
@perm_required("sys:user")
def edit_user(uid):
    user = db.query("SELECT * FROM t_user WHERE id=?", (uid,), one=True)
    if not user:
        abort(404)
    roles = _all_roles()
    current_role_ids = [
        r["role_id"] for r in db.query("SELECT role_id FROM t_user_role WHERE user_id=?", (uid,))
    ]
    if request.method == "POST":
        form = request.form
        real_name = (form.get("real_name") or "").strip()
        org_id = form.get("org_id") or None
        role_ids = [int(x) for x in form.getlist("role_ids")]
        try:
            if not real_name:
                raise AuthError("姓名不能为空")
            codes = [r["code"] for r in roles if r["id"] in role_ids]
            auth_service.check_separation(uid, codes)
            if uid == auth_service.current_user()["id"] and not codes:
                raise AuthError("不能清空自己的全部角色")
            db.execute(
                "UPDATE t_user SET real_name=?, org_id=? WHERE id=?", (real_name, org_id, uid)
            )
            db.execute("DELETE FROM t_user_role WHERE user_id=?", (uid,))
            for rid in role_ids:
                db.execute(
                    "INSERT INTO t_user_role (user_id, role_id) VALUES (?,?)", (uid, rid)
                )
            audit_service.log(
                "user_update", "user", uid, "success",
                "修改用户 %s，角色 %s" % (user["username"], ",".join(codes) or "（无）"),
            )
            flash("用户信息已保存", "ok")
            return redirect(url_for("user.list_user"))
        except AuthError as e:
            flash(str(e), "error")
            return render_template(
                "user_form.html", user=user, roles=roles, orgs=_org_options(),
                form=form, checked=role_ids,
            )
    return render_template(
        "user_form.html", user=user, roles=roles, orgs=_org_options(),
        form={"username": user["username"], "real_name": user["real_name"],
              "org_id": user["org_id"]},
        checked=current_role_ids,
    )


@bp.route("/<int:uid>/reset", methods=["GET", "POST"])
@perm_required("sys:user")
def reset_password(uid):
    user = db.query("SELECT * FROM t_user WHERE id=?", (uid,), one=True)
    if not user:
        abort(404)
    if request.method == "GET":
        return render_template("user_reset.html", user=user)
    password = request.form.get("password") or ""
    try:
        _check_password(password)
    except AuthError as e:
        flash(str(e), "error")
        return render_template("user_reset.html", user=user), 200
    salt, digest, iters = crypto.hash_password(password)
    db.execute(
        "UPDATE t_user SET pwd_salt=?, pwd_hash=?, pwd_iter=?, fail_count=0, locked_until=NULL"
        " WHERE id=?",
        (salt, digest, iters, uid),
    )
    audit_service.log(
        "user_reset_pwd", "user", uid, "success", "重置用户 %s 的口令" % user["username"]
    )
    flash("口令已重置，该用户需要重新登录", "ok")
    return redirect(url_for("user.list_user"))


@bp.route("/<int:uid>/status", methods=["POST"])
@perm_required("sys:user")
def toggle_status(uid):
    user = db.query("SELECT * FROM t_user WHERE id=?", (uid,), one=True)
    if not user:
        abort(404)
    if uid == auth_service.current_user()["id"]:
        flash("不能停用当前登录的账号", "error")
        return redirect(url_for("user.list_user"))
    new_status = 0 if user["status"] == 1 else 1
    db.execute("UPDATE t_user SET status=? WHERE id=?", (new_status, uid))
    audit_service.log(
        "user_update", "user", uid, "success",
        "%s用户 %s" % ("启用" if new_status else "停用", user["username"]),
    )
    flash("账号已%s" % ("启用" if new_status else "停用"), "ok")
    return redirect(url_for("user.list_user"))