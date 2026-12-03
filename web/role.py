"""角色与权限设置（安全保密管理员）。

三员分立要求：系统管理员、安全保密管理员、安全审计员三者不得兼任。
因此本页不允许把三员角色的权限互相"打通"（例如把 key:manage 赋给系统管理员），
并且角色本身只允许修改权限集合，不允许改名或删除（内置角色）。
"""
from flask import Blueprint, abort, flash, redirect, render_template, request, url_for

import db
from service import audit_service
from service.auth_service import perm_required

bp = Blueprint("role", __name__, url_prefix="/sys/role")

# 各角色必须保留的最低权限（防止自我降权导致系统无法治理）
MUST_HAVE = {
    "admin": {"sys:org", "sys:user"},
    "secadmin": {"sys:role", "key:manage"},
    "secaudit": {"audit:view"},
}

# 三员专属权限：不得授予其他角色，避免出现事实上的兼任
EXCLUSIVE = {
    "sys:org": "admin",
    "sys:user": "admin",
    "sys:role": "secadmin",
    "key:manage": "secadmin",
    "audit:view": "secaudit",
}


def _all_perms():
    rows = db.query("SELECT * FROM t_perm ORDER BY module, id")
    grouped = {}
    for row in rows:
        grouped.setdefault(row["module"], []).append(row)
    return grouped


def _role_perms(role_id):
    return {
        r["perm_id"] for r in db.query("SELECT perm_id FROM t_role_perm WHERE role_id=?", (role_id,))
    }


@bp.route("/")
@perm_required("sys:role")
def list_role():
    roles = db.query(
        "SELECT r.*, (SELECT COUNT(*) FROM t_role_perm rp WHERE rp.role_id=r.id) AS perm_count,"
        " (SELECT COUNT(*) FROM t_user_role ur WHERE ur.role_id=r.id) AS user_count"
        " FROM t_role r ORDER BY r.id"
    )
    return render_template("role_list.html", roles=roles)


@bp.route("/<int:rid>/perms", methods=["GET", "POST"])
@perm_required("sys:role")
def edit_perms(rid):
    role = db.query("SELECT * FROM t_role WHERE id=?", (rid,), one=True)
    if not role:
        abort(404)
    perms = _all_perms()
    checked = _role_perms(rid)
    if request.method == "POST":
        perm_ids = {int(x) for x in request.form.getlist("perm_ids")}
        chosen_codes = {
            p["code"] for module in perms.values() for p in module if p["id"] in perm_ids
        }
        try:
            missing = MUST_HAVE.get(role["code"], set()) - chosen_codes
            if missing:
                raise ValueError(
                    "角色「%s」必须保留以下权限：%s" % (role["name"], "、".join(sorted(missing)))
                )
            for code, owner in EXCLUSIVE.items():
                if code in chosen_codes and owner != role["code"]:
                    owner_name = db.query(
                        "SELECT name FROM t_role WHERE code=?", (owner,), one=True
                    )["name"]
                    raise ValueError(
                        "权限 %s 属于「%s」专属，按三员分立要求不得授予「%s」"
                        % (code, owner_name, role["name"])
                    )
        except ValueError as e:
            flash(str(e), "error")
            return render_template(
                "role_perm.html", role=role, perms=perms, checked=perm_ids
            )
        db.execute("DELETE FROM t_role_perm WHERE role_id=?", (rid,))
        for pid in perm_ids:
            db.execute(
                "INSERT OR IGNORE INTO t_role_perm (role_id, perm_id) VALUES (?,?)", (rid, pid)
            )
        audit_service.log(
            "role_perm_update", "role", rid, "success",
            "角色 %s 权限变更为 %d 项：%s"
            % (role["name"], len(perm_ids), ",".join(sorted(chosen_codes))),
        )
        flash("权限已保存", "ok")
        return redirect(url_for("role.list_role"))
    return render_template("role_perm.html", role=role, perms=perms, checked=checked)