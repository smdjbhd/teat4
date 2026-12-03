"""密钥管理（M3 里程碑实现）。"""
from flask import Blueprint, render_template

from service.auth_service import perm_required

bp = Blueprint("keymgr", __name__, url_prefix="/key")


@bp.route("/")
@perm_required("key:manage")
def list_keys():
    return render_template("error.html", code=501, message="密钥管理正在实现（M3）")


@bp.route("/unlock", methods=["GET", "POST"])
@perm_required("key:manage")
def unlock():
    return render_template("error.html", code=501, message="密钥服务解锁正在实现（M3）")