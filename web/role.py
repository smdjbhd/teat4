"""角色与权限设置（M2 里程碑实现）。"""
from flask import Blueprint, render_template

bp = Blueprint("role", __name__, url_prefix="/sys/role")


@bp.route("/")
def list_role():
    return render_template("error.html", code=501, message="权限设置正在实现（M2）")