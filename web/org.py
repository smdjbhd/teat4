"""组织单位管理：树形结构维护（系统管理员）。"""
from flask import Blueprint, abort, flash, redirect, render_template, request, url_for

import db
from service import audit_service
from service.auth_service import perm_required

bp = Blueprint("org", __name__, url_prefix="/org")


def build_tree():
    """返回 [(org_row, depth), ...]，按 sort、id 排序。"""
    rows = db.query("SELECT * FROM t_org ORDER BY sort, id")
    by_parent = {}
    for row in rows:
        by_parent.setdefault(row["parent_id"], []).append(row)
    result = []

    def walk(parent_id, depth):
        for row in by_parent.get(parent_id, []):
            result.append((row, depth))
            walk(row["id"], depth + 1)

    walk(None, 0)
    return result


def org_options(exclude_id=None):
    """下拉框选项：排除自身及其子孙，避免形成环。"""
    tree = build_tree()
    if not exclude_id:
        return [(row["id"], "　" * depth + row["name"], row["code"]) for row, depth in tree]
    banned = {exclude_id}
    changed = True
    while changed:
        changed = False
        for row in db.query("SELECT id, parent_id FROM t_org"):
            if row["parent_id"] in banned and row["id"] not in banned:
                banned.add(row["id"])
                changed = True
    return [
        (row["id"], "　" * depth + row["name"], row["code"])
        for row, depth in tree
        if row["id"] not in banned
    ]


@bp.route("/")
@perm_required("sys:org")
def list_org():
    return render_template("org_list.html", tree=build_tree())


@bp.route("/create", methods=["GET", "POST"])
@perm_required("sys:org")
def create_org():
    if request.method == "POST":
        code = (request.form.get("code") or "").strip()
        name = (request.form.get("name") or "").strip()
        parent_id = request.form.get("parent_id") or None
        sort = request.form.get("sort") or 0
        if not code or not name:
            flash("组织代码和名称不能为空", "error")
            return render_template("org_form.html", org=None, options=org_options(), form=request.form)
        if db.query("SELECT id FROM t_org WHERE code=?", (code,), one=True):
            flash("组织代码已存在：%s" % code, "error")
            return render_template("org_form.html", org=None, options=org_options(), form=request.form)
        oid = db.execute(
            "INSERT INTO t_org (code, name, parent_id, sort) VALUES (?,?,?,?)",
            (code, name, parent_id, sort),
        )
        audit_service.log("org_create", "org", oid, "success", "新增组织 %s %s" % (code, name))
        flash("组织单位已创建", "ok")
        return redirect(url_for("org.list_org"))
    return render_template("org_form.html", org=None, options=org_options(), form={})


@bp.route("/<int:oid>/edit", methods=["GET", "POST"])
@perm_required("sys:org")
def edit_org(oid):
    org = db.query("SELECT * FROM t_org WHERE id=?", (oid,), one=True)
    if not org:
        abort(404)
    if request.method == "POST":
        code = (request.form.get("code") or "").strip()
        name = (request.form.get("name") or "").strip()
        parent_id = request.form.get("parent_id") or None
        sort = request.form.get("sort") or 0
        if not code or not name:
            flash("组织代码和名称不能为空", "error")
            return render_template(
                "org_form.html", org=org, options=org_options(oid), form=request.form
            )
        dup = db.query("SELECT id FROM t_org WHERE code=? AND id<>?", (code, oid), one=True)
        if dup:
            flash("组织代码已被占用：%s" % code, "error")
            return render_template(
                "org_form.html", org=org, options=org_options(oid), form=request.form
            )
        db.execute(
            "UPDATE t_org SET code=?, name=?, parent_id=?, sort=? WHERE id=?",
            (code, name, parent_id, sort, oid),
        )
        audit_service.log("org_update", "org", oid, "success", "修改组织 %s %s" % (code, name))
        flash("组织单位已保存", "ok")
        return redirect(url_for("org.list_org"))
    return render_template("org_form.html", org=org, options=org_options(oid), form=org)


@bp.route("/<int:oid>/status", methods=["POST"])
@perm_required("sys:org")
def toggle_status(oid):
    org = db.query("SELECT * FROM t_org WHERE id=?", (oid,), one=True)
    if not org:
        abort(404)
    new_status = 0 if org["status"] == 1 else 1
    db.execute("UPDATE t_org SET status=? WHERE id=?", (new_status, oid))
    audit_service.log(
        "org_update", "org", oid, "success",
        "%s组织 %s" % ("启用" if new_status else "停用", org["name"]),
    )
    flash("组织已%s" % ("启用" if new_status else "停用"), "ok")
    return redirect(url_for("org.list_org"))