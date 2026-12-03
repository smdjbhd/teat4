"""用户管理（M2 里程碑实现）。"""
from flask import Blueprint, render_template

bp = Blueprint("user", __name__, url_prefix="/sys/user")


@bp.route("/")
def list_user():
    return render_template("error.html", code=501, message="用户管理正在实现（M2）")