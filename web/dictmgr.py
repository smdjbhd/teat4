"""数据字典维护（M6 里程碑实现）。"""
from flask import Blueprint, render_template

bp = Blueprint("dictmgr", __name__, url_prefix="/dict")


@bp.route("/")
def list_dict():
    return render_template("error.html", code=501, message="数据字典正在实现（M6）")