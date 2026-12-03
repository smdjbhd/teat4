"""发文业务：起草、提交审核、审核签名、加密发送（数字信封）。"""
import time

import db
from crypto import service as cs
from service import audit_service, key_service


class DocError(Exception):
    """发文业务规则错误。"""


def _now():
    return time.strftime("%Y-%m-%d %H:%M:%S")


def next_doc_no(org_id):
    org = db.query("SELECT name FROM t_org WHERE id=?", (org_id,), one=True)
    prefix = "%s〔%d〕" % ((org["name"] if org else "机关"), time.localtime().tm_year)
    n = db.query("SELECT COUNT(*) AS c FROM t_doc WHERE doc_no LIKE ?",
                 (prefix + "%",), one=True)["c"]
    return "%s%03d号" % (prefix, n + 1)


def create(drafter, title, content, secret_level, urgency, doc_no=None):
    if not title.strip() or not content.strip():
        raise DocError("标题与正文不能为空")
    if not key_service.is_unlocked():
        raise key_service.KeyServiceError("密码服务未解锁，无法加密公文正文")
    doc_no = (doc_no or "").strip() or next_doc_no(drafter["org_id"])
    if db.query("SELECT id FROM t_doc WHERE doc_no=?", (doc_no,), one=True):
        raise DocError("文号已存在：%s" % doc_no)
    cipher_hex, iv_hex, kid, digest_hex = key_service.encrypt_content(content)
    did = db.execute(
        "INSERT INTO t_doc (doc_no,title,secret_level,urgency,drafter_id,org_id,"
        "content_cipher,content_iv,key_id,digest_hex,status) VALUES (?,?,?,?,?,?,?,?,?,?,'draft')",
        (doc_no, title.strip()[:120], secret_level, urgency, drafter["id"], drafter["org_id"],
         cipher_hex, iv_hex, kid, digest_hex),
    )
    _flow(did, drafter["id"], "create", "起草公文，正文以 SM4-CBC 加密入库")
    audit_service.log("doc_create", "doc", did, "success", "起草公文 %s" % doc_no)
    return did


def _flow(did, actor_id, action, detail=None):
    db.execute(
        "INSERT INTO t_doc_flow (doc_id,actor_id,action,detail) VALUES (?,?,?,?)",
        (did, actor_id, action, detail),
    )


def get(did):
    return db.query("SELECT * FROM t_doc WHERE id=?", (did,), one=True)


def is_owner(user, doc):
    return doc["drafter_id"] == user["id"]


def can_view(user, doc):
    from service import auth_service
    return is_owner(user, doc) or (
        doc["org_id"] == user["org_id"] and auth_service.has_perm("doc:view_org"))


def list_docs(user, scope="mine", status=None):
    sql = (
        "SELECT d.*, u.real_name AS drafter_name, o.name AS org_name FROM t_doc d"
        " JOIN t_user u ON u.id=d.drafter_id JOIN t_org o ON o.id=d.org_id WHERE 1=1"
    )
    args = []
    if scope == "mine":
        sql += " AND d.drafter_id=?"
        args.append(user["id"])
    elif scope == "org":
        sql += " AND d.org_id=?"
        args.append(user["org_id"])
    elif scope == "audit":
        sql += " AND d.org_id=? AND d.status IN ('pending','audited','rejected','sent')"
        args.append(user["org_id"])
    if status:
        sql += " AND d.status=?"
        args.append(status)
    sql += " ORDER BY d.id DESC LIMIT 200"
    return db.query(sql, args)


def submit(did, user):
    doc = get(did)
    if not doc:
        raise DocError("公文不存在")
    if not is_owner(user, doc):
        raise DocError("只有拟稿人本人可以提交审核")
    if doc["status"] in ("pending", "audited", "sent"):
        raise DocError("公文当前状态为「%s」，不能重复提交" % doc["status"])
    db.execute("UPDATE t_doc SET status='pending', updated_at=? WHERE id=?", (_now(), did))
    _flow(did, user["id"], "submit", "提交审核")
    audit_service.log("doc_submit", "doc", did, "success", "提交审核 %s" % doc["doc_no"])


def audit(did, auditor, passed, opinion):
    """审核：通过/退回时都用审核员 SM2 私钥对「文号+摘要+意见」签名。"""
    doc = get(did)
    if not doc:
        raise DocError("公文不存在")
    if doc["status"] != "pending":
        raise DocError("只有「待审核」的公文可以审核")
    if doc["org_id"] != auditor["org_id"]:
        raise DocError("只能审核本单位的公文")
    opinion = (opinion or "").strip()[:200]
    payload = "%s|%s|%s" % (doc["doc_no"], doc["digest_hex"], opinion)
    dgst = cs.sm3(payload.encode("utf-8"))
    sig, pub_hex = key_service.sign_as_user(auditor["id"], dgst)
    db.execute(
        "INSERT INTO t_doc_review (doc_id,reviewer_id,passed,opinion,dgst_hex,sig_hex,pub_hex)"
        " VALUES (?,?,?,?,?,?,?)",
        (did, auditor["id"], 1 if passed else 0, opinion, dgst.hex(), sig.hex(), pub_hex),
    )
    db.execute("UPDATE t_doc SET status=?, updated_at=? WHERE id=?",
               ("audited" if passed else "rejected", _now(), did))
    _flow(did, auditor["id"], "audit", ("审核通过" if passed else "审核退回") + "：" + opinion)
    audit_service.log("doc_audit", "doc", did, "success",
                      ("通过" if passed else "退回") + " " + doc["doc_no"])


def latest_review(did):
    return db.query(
        "SELECT r.*, u.real_name AS reviewer_name FROM t_doc_review r"
        " JOIN t_user u ON u.id=r.reviewer_id WHERE r.doc_id=? ORDER BY r.id DESC",
        (did,), one=True)


def verify_review(review, doc):
    """校验审核签名：用签名时的公钥快照重算摘要并验签。"""
    if not review:
        return None
    dgst = cs.sm3(("%s|%s|%s" % (doc["doc_no"], doc["digest_hex"], review["opinion"] or ""))
                  .encode("utf-8"))
    return cs.sm2_verify(bytes.fromhex(review["pub_hex"]), dgst, bytes.fromhex(review["sig_hex"]))


def send(did, sender, receiver_ids):
    """发送：正文已用内容密钥加密，再为每个接收人生成 SM2 数字信封。"""
    doc = get(did)
    if not doc:
        raise DocError("公文不存在")
    if doc["status"] != "audited":
        raise DocError("只有「已审核」的公文可以发送")
    if not is_owner(sender, doc):
        raise DocError("只有拟稿人可以发送该公文")
    receiver_ids = [rid for rid in dict.fromkeys(receiver_ids) if rid]
    if not receiver_ids:
        raise DocError("请至少选择一个接收人")
    if not key_service.is_unlocked():
        raise key_service.KeyServiceError("密钥服务未解锁，无法生成数字信封")

    envelope_dek = key_service.content_key_bytes(doc["key_id"])
    sent = 0
    for rid in receiver_ids:
        recv = db.query("SELECT * FROM t_user WHERE id=? AND status=1", (rid,), one=True)
        if not recv:
            continue
        if db.query("SELECT id FROM t_inbox WHERE doc_id=? AND receiver_id=?",
                    (did, rid), one=True):
            continue
        pub = key_service.user_public(rid)
        env = cs.sm2_encrypt(pub, envelope_dek)
        db.execute(
            "INSERT INTO t_inbox (doc_id,receiver_id,org_id,status,env_cipher_hex,env_pub_hex)"
            " VALUES (?,?,?,'pending',?,?)",
            (did, rid, recv["org_id"], env.hex(), pub.hex()),
        )
        sent += 1
    if not sent:
        raise DocError("所选接收人均已收到该公文")

    # 发送人签名：对「文号|正文摘要|接收人数」签名，证明发送行为不可抵赖
    payload = "%s|%s|%d" % (doc["doc_no"], doc["digest_hex"], sent)
    dgst = cs.sm3(payload.encode("utf-8"))
    sig, pub_hex = key_service.sign_as_user(sender["id"], dgst)
    db.execute(
        "UPDATE t_doc SET status='sent', sent_at=?, send_dgst_hex=?, send_sig_hex=?,"
        " send_pub_hex=? WHERE id=?",
        (_now(), dgst.hex(), sig.hex(), pub_hex, did),
    )
    _flow(did, sender["id"], "send", "发送给 %d 个接收人（数字信封）" % sent)
    audit_service.log("doc_send", "doc", did, "success", "发送 %s 给 %d 人" % (doc["doc_no"], sent))
    return sent


def verify_send(doc):
    if not doc["send_sig_hex"]:
        return None
    n = db.query("SELECT COUNT(*) AS c FROM t_inbox WHERE doc_id=?", (doc["id"],), one=True)["c"]
    dgst = cs.sm3(("%s|%s|%d" % (doc["doc_no"], doc["digest_hex"], n)).encode("utf-8"))
    return cs.sm2_verify(bytes.fromhex(doc["send_pub_hex"]), dgst,
                         bytes.fromhex(doc["send_sig_hex"]))


def flows(did):
    return db.query(
        "SELECT f.*, u.real_name AS actor_name FROM t_doc_flow f"
        " JOIN t_user u ON u.id=f.actor_id WHERE f.doc_id=? ORDER BY f.id", (did,))


def candidates(user):
    """可接收公文的用户：其他单位（跨单位交换），排除自己与系统类角色申请人。"""
    return db.query(
        "SELECT u.id, u.real_name, u.username, o.name AS org_name FROM t_user u"
        " JOIN t_org o ON o.id=u.org_id"
        " WHERE u.status=1 AND u.org_id<>? ORDER BY o.sort, u.id",
        (user["org_id"],))