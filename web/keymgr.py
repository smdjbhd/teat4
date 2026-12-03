"""密钥管理：解锁、密钥清单、轮换、停用、销毁、主密钥口令变更。"""
from flask import (Blueprint, flash, redirect, render_template, request,
                   url_for)

from service import audit_service
from service import key_service
from service.auth_service import perm_required

bp = Blueprint("keymgr", __name__, url_prefix="/key")

USAGE_TEXT = {
    "master": "主密钥",
    "kek": "密钥加密密钥(KEK)",
    "content": "公文内容密钥(DEK)",
    "sign": "SM2 签名密钥",
    "encrypt": "SM2 加密密钥",
}
STATE_TEXT = {"active": "启用", "retired": "已停用", "destroyed": "已销毁"}


@bp.route("/")
@perm_required("key:manage")
def list_keys():
    return render_template(
        "key_list.html",
        keys=key_service.list_keys(),
        unlocked=key_service.is_unlocked(),
        usage_text=USAGE_TEXT,
        state_text=STATE_TEXT,
        mk_init=key_service.master_exists(),
    )


@bp.route("/unlock", methods=["GET", "POST"])
@perm_required("key:manage")
def unlock():
    if request.method == "POST":
        try:
            key_service.unlock(request.form.get("passphrase") or "")
            flash("密码服务已解锁", "ok")
            return redirect(url_for("keymgr.list_keys"))
        except key_service.KeyServiceError as e:
            flash(str(e), "error")
    return render_template("key_unlock.html", unlocked=key_service.is_unlocked(),
                           mk_init=key_service.master_exists())


@bp.route("/lock", methods=["POST"])
@perm_required("key:manage")
def lock():
    key_service.lock()
    audit_service.log("key_lock", "key", "mk", "success", "锁定密码服务")
    flash("密码服务已锁定，内存中的主密钥已清除", "ok")
    return redirect(url_for("keymgr.list_keys"))


@bp.route("/rotate", methods=["POST"])
@perm_required("key:manage")
def rotate():
    try:
        key_service.rotate_content_key()
        flash("公文内容密钥已轮换：旧版本由「启用」转为「已停用」，历史公文仍可解密", "ok")
    except key_service.KeyServiceError as e:
        flash(str(e), "error")
    return redirect(url_for("keymgr.list_keys"))


@bp.route("/ensure-users", methods=["POST"])
@perm_required("key:manage")
def ensure_users():
    try:
        created = key_service.ensure_user_keys()
        flash("已为 %d 个用户补齐 SM2 密钥对" % created, "ok")
    except key_service.KeyServiceError as e:
        flash(str(e), "error")
    return redirect(url_for("keymgr.list_keys"))


@bp.route("/<int:kid>/retire", methods=["POST"])
@perm_required("key:manage")
def retire(kid):
    try:
        key_service.retire_key(kid)
        flash("密钥已停用", "ok")
    except key_service.KeyServiceError as e:
        flash(str(e), "error")
    return redirect(url_for("keymgr.list_keys"))


@bp.route("/<int:kid>/destroy", methods=["POST"])
@perm_required("key:manage")
def destroy(kid):
    try:
        key_service.destroy_key(kid)
        flash("密钥已销毁：密文被清除，无法再解密", "ok")
    except key_service.KeyServiceError as e:
        flash(str(e), "error")
    return redirect(url_for("keymgr.list_keys"))


@bp.route("/passphrase", methods=["GET", "POST"])
@perm_required("key:manage")
def passphrase():
    if request.method == "POST":
        try:
            key_service.change_passphrase(
                request.form.get("old") or "", request.form.get("new") or "")
            flash("主密钥口令已更换：主密钥已用新口令重新包裹", "ok")
            return redirect(url_for("keymgr.list_keys"))
        except key_service.KeyServiceError as e:
            flash(str(e), "error")
        except Exception as e:  # noqa: BLE001 - SM4 解密失败等
            flash("原口令错误或数据损坏：%s" % e, "error")
    return render_template("key_passwd.html")