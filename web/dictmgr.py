"""数据字典维护（系统管理员）。"""
from flask import Blueprint, redirect, render_template, request, url_for

import db
from service import audit_service
from service.auth_service import perm_required

bp = Blueprint("dictmgr", __name__, url_prefix="/dict")

DICT_TYPES = [
    ("secret_level", "密级"),
    ("urgency", "紧急程度"),
    ("doc_type", "公文种类"),
]


@bp.route("/")
@perm_required("dict:manage")
def list_dict():
    dict_type = (request.args.get("type") or "secret_level").strip()
    if dict_type not in [t for t, _ in DICT_TYPES]:
        dict_type = "secret_level"
    items = db.query(
        "SELECT * FROM t_dict WHERE dict_type=? ORDER BY sort, id", (dict_type,)
    )
    counts = {row["dict_type"]: row["c"] for row in db.query(
        "SELECT dict_type, COUNT(*) c FROM t_dict GROUP BY dict_type"
    )}
    return render_template(
        "dict_list.html", items=items, dict_type=dict_type,
        type_name=dict(DICT_TYPES)[dict_type], dict_types=DICT_TYPES, counts=counts,
    )


@bp.route("/save", methods=["POST"])
@perm_required("dict:manage")
def save():
    dict_type = (request.form.get("dict_type") or "").strip()
    dict_key = (request.form.get("dict_key") or "").strip()
    dict_value = (request.form.get("dict_value") or "").strip()
    sort = (request.form.get("sort") or "0").strip()
    item_id = (request.form.get("id") or "").strip()
    if dict_type not in [t for t, _ in DICT_TYPES] or not dict_key or not dict_value:
        return render_template("error.html", code=400, message="字典类型、字典键、字典值均不能为空"), 400
    try:
        sort = int(sort)
    except ValueError:
        sort = 0
    if item_id.isdigit():
        db.execute(
            "UPDATE t_dict SET dict_key=?, dict_value=?, sort=? WHERE id=? AND dict_type=?",
            (dict_key, dict_value, sort, int(item_id), dict_type),
        )
        detail = "修改字典项 %s:%s=%s" % (dict_type, dict_key, dict_value)
    else:
        try:
            db.execute(
                "INSERT INTO t_dict (dict_type, dict_key, dict_value, sort, status)"
                " VALUES (?,?,?,?,1)",
                (dict_type, dict_key, dict_value, sort),
            )
        except Exception as e:  # noqa: BLE001 - UNIQUE 冲突
            return render_template(
                "error.html", code=400,
                message="该字典类型下已存在相同的字典键：%s" % dict_key), 400
        detail = "新增字典项 %s:%s=%s" % (dict_type, dict_key, dict_value)
    audit_service.log("dict_update", "t_dict", None, detail=detail)
    return redirect(url_for("dictmgr.list_dict", type=dict_type))


@bp.route("/<int:item_id>/toggle", methods=["POST"])
@perm_required("dict:manage")
def toggle(item_id):
    row = db.query("SELECT * FROM t_dict WHERE id=?", (item_id,), one=True)
    if not row:
        return render_template("error.html", code=404, message="字典项不存在"), 404
    new_status = 0 if row["status"] else 1
    db.execute("UPDATE t_dict SET status=? WHERE id=?", (new_status, item_id))
    audit_service.log(
        "dict_update", "t_dict", item_id,
        detail="%s 字典项 %s:%s" % ("启用" if new_status else "停用", row["dict_type"], row["dict_key"]),
    )
    return redirect(url_for("dictmgr.list_dict", type=row["dict_type"]))