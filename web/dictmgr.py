"""数据字典维护（M6 里程碑实现）。"""
from flask import Blueprint, render_template

from service.auth_service import perm_required

bp = Blueprint("dictmgr", __name__, url_prefix="/dict")


@bp.route("/")
@perm_required("dict:manage")
def list_dict():
    return render_template("error.html", code=501, message="数据字典正在实现（M6）")