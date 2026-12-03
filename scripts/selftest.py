#!/usr/bin/env python3
"""系统自测脚本：通过 HTTP 走真实业务流程，验证功能与安全要求。

用法：
    python3 scripts/selftest.py [http://127.0.0.1:8000]
退出码 0 表示全部通过。
"""
import http.cookiejar
import re
import sys
import time
import urllib.error
import urllib.parse
import urllib.request

BASE = sys.argv[1] if len(sys.argv) > 1 else "http://127.0.0.1:8000"
PASS, FAIL = [], []


def check(name, cond, detail=""):
    (PASS if cond else FAIL).append(name)
    print(("  [PASS] " if cond else "  [FAIL] ") + name + (("  -> %s" % detail) if detail and not cond else ""))


def section(title):
    print("\n== %s ==" % title)


class Client:
    def __init__(self):
        self.jar = http.cookiejar.CookieJar()
        self.opener = urllib.request.build_opener(
            urllib.request.HTTPCookieProcessor(self.jar)
        )
        self.last_html = ""

    def _open(self, req):
        try:
            with self.opener.open(req) as resp:
                self.last_html = resp.read().decode("utf-8", "replace")
                return resp.status, self.last_html
        except urllib.error.HTTPError as e:
            self.last_html = e.read().decode("utf-8", "replace")
            return e.code, self.last_html

    def get(self, path):
        return self._open(urllib.request.Request(BASE + path, method="GET"))

    def post(self, path, data):
        pairs = []
        for k, v in data.items():
            if isinstance(v, (list, tuple)):
                pairs.extend((k, item) for item in v)
            else:
                pairs.append((k, v))
        body = urllib.parse.urlencode(pairs).encode()
        req = urllib.request.Request(BASE + path, data=body, method="POST")
        req.add_header("Content-Type", "application/x-www-form-urlencoded")
        return self._open(req)

    def csrf(self):
        m = re.search(r'name="_csrf" value="([^"]+)"', self.last_html)
        if not m:
            self.get("/")
            m = re.search(r'name="_csrf" value="([^"]+)"', self.last_html)
        return m.group(1) if m else ""

    def login(self, username, password):
        self.get("/login")
        return self.post("/login", {"username": username, "password": password, "_csrf": self.csrf()})


def main():
    section("M1 登录与会话")
    c = Client()
    status, html = c.get("/")
    check("未登录访问首页被重定向到登录页", "请使用" in html, "status=%s" % status)

    status, html = c.post("/login", {"username": "zhangwei", "password": "wrong", "_csrf": c.csrf()})
    check("错误口令被拒绝", "不正确" in html, html[:200])

    c2 = Client()
    c2.login("zhangwei", "Edoc@2024")
    status, html = c2.get("/")
    check("正确口令登录成功并进入工作台", "工作台" in html and "张伟" in html, html[:200])

    c2.post("/logout", {"_csrf": c2.csrf()})
    status, html = c2.get("/")
    check("退出后回到登录页", "请使用" in html, html[:200])

    section("M1 CSRF 防护")
    c3 = Client()
    c3.login("zhangwei", "Edoc@2024")
    status, html = c3.post("/login", {"username": "zhangwei", "password": "Edoc@2024", "_csrf": "bad"})
    check("CSRF 令牌错误时拒绝提交", status == 400 and "CSRF" in html, html[:200])

    # ---------------- M2 ----------------
    section("M2 三员分立与访问控制")
    admin = Client()
    admin.login("wangqiang", "Edoc@2024")
    status, html = admin.get("/org/")
    check("系统管理员可访问组织管理", "组织单位管理" in html, "status=%s" % status)
    status, html = admin.get("/sys/user/")
    check("系统管理员可访问用户管理", "用户管理" in html, "status=%s" % status)
    status, html = admin.get("/sys/role/")
    check("系统管理员不能访问权限设置", status == 403, "status=%s" % status)

    secadmin = Client()
    secadmin.login("liuyang", "Edoc@2024")
    status, html = secadmin.get("/sys/role/")
    check("安全保密管理员可访问权限设置", "权限设置" in html, "status=%s" % status)
    status, html = secadmin.get("/sys/user/")
    check("安全保密管理员不能访问用户管理", status == 403, "status=%s" % status)
    status, html = secadmin.get("/org/")
    check("安全保密管理员不能访问组织管理", status == 403, "status=%s" % status)

    secaudit = Client()
    secaudit.login("chenjing", "Edoc@2024")
    status, html = secaudit.get("/sys/role/")
    check("安全审计员不能访问权限设置", status == 403, "status=%s" % status)
    status, html = secaudit.get("/sys/user/")
    check("安全审计员不能访问用户管理", status == 403, "status=%s" % status)

    operator = Client()
    operator.login("zhangwei", "Edoc@2024")
    for path, name in (("/org/", "组织管理"), ("/sys/user/", "用户管理"), ("/sys/role/", "权限设置"), ("/key/", "密钥管理")):
        status, _html = operator.get(path)
        check("操作员不能访问%s" % name, status == 403, "status=%s" % status)

    section("M2 三员不得兼任")
    suffix = str(int(time.time()))[-5:]
    admin.get("/sys/user/create")
    roles_text = admin.last_html
    role_ids = dict(
        (m.group(2).strip(), int(m.group(1)))
        for m in re.finditer(r'name="role_ids" value="(\d+)"[^>]*>\s*([^<\n]+)', roles_text)
    )
    check("创建用户页能读取角色列表", len(role_ids) >= 5, str(role_ids))
    if len(role_ids) >= 5:
        admin.post("/sys/user/create", {
            "username": "combo" + suffix, "real_name": "测试兼任", "org_id": "2",
            "password": "Test@2024",
            "role_ids": [role_ids.get("系统管理员"), role_ids.get("安全审计员")],
            "_csrf": admin.csrf(),
        })
        check("同账号兼任系统管理员与安全审计员被拒绝",
              "三员分立" in admin.last_html, admin.last_html[:300])

    section("M2 组织与用户维护")
    # 每次运行使用唯一后缀，保证脚本可重复执行
    org_code, org_name = "T" + suffix, "测试审计局" + suffix
    login_name = "op" + suffix
    admin.get("/org/create")
    status, html = admin.post("/org/create", {
        "code": org_code, "name": org_name, "parent_id": "1", "sort": "9",
        "_csrf": admin.csrf(),
    })
    check("新增组织单位成功", org_name in html, html[:200])
    check("组织代码重复时被拒绝",
          admin.post("/org/create", {"code": org_code, "name": "重复单位" + suffix,
                                     "parent_id": "1", "sort": "9",
                                     "_csrf": admin.csrf()})[1].find("已存在") > 0)

    admin.get("/sys/user/create")
    status, html = admin.post("/sys/user/create", {
        "username": login_name, "real_name": "测试科员", "org_id": "2",
        "password": "Test@2024", "role_ids": [role_ids.get("操作员（科员）")],
        "_csrf": admin.csrf(),
    })
    check("新增用户成功", login_name in html, html[:200])

    admin.get("/sys/user/create")
    status, html = admin.post("/sys/user/create", {
        "username": "test_weak", "real_name": "弱口令", "org_id": "2",
        "password": "12345678", "role_ids": [role_ids.get("操作员（科员）")],
        "_csrf": admin.csrf(),
    })
    check("纯数字弱口令被拒绝", "字母和数字" in html, html[:200])

    section("M2 权限篡改防护")
    secadmin.get("/sys/role/")
    m = re.search(r'/sys/role/(\d+)/perms">配置权限', secadmin.last_html)
    check("权限设置页可解析角色链接", bool(m))
    if m:
        # 找到系统管理员角色（第 3 个内置角色）的权限页，尝试勾选 key:manage
        admin_role_id = None
        for rid in re.findall(r'/sys/role/(\d+)/perms', secadmin.last_html):
            secadmin.get("/sys/role/%s/perms" % rid)
            if "系统管理员" in secadmin.last_html:
                admin_role_id = rid
                break
        check("定位系统管理员角色", admin_role_id is not None, secadmin.last_html[:200])
        if admin_role_id:
            secadmin.get("/sys/role/%s/perms" % admin_role_id)
            perm_ids = dict(
                (m.group(2).strip(), int(m.group(1)))
                for m in re.finditer(r'name="perm_ids" value="(\d+)"[^>]*>\s*([^<]+?)\s*<span', secadmin.last_html)
            )
            base_ids = [int(x) for x in re.findall(r'name="perm_ids" value="(\d+)" checked', secadmin.last_html)]
            key_perm_id = perm_ids.get("密钥管理")
            if key_perm_id:
                secadmin.post("/sys/role/%s/perms" % admin_role_id, {
                    "perm_ids": base_ids + [key_perm_id], "_csrf": secadmin.csrf(),
                })
                check("把密钥管理权限授予系统管理员被拒绝",
                      "三员分立" in secadmin.last_html or "专属" in secadmin.last_html,
                      secadmin.last_html[:300])

    # ---------------- M3 ----------------
    section("M3 密码服务解锁与密钥清单")
    secadmin.get("/key/")
    check("密钥管理页展示密钥清单", "密钥清单" in secadmin.last_html, secadmin.last_html[:200])
    check("密钥清单包含 KEK 与内容密钥",
          "密钥加密密钥" in secadmin.last_html and "公文内容密钥" in secadmin.last_html,
          "缺失 KEK/DEK 行")
    check("密钥清单包含用户 SM2 签名密钥", "SM2 签名密钥" in secadmin.last_html)
    check("页面不回显私钥或对称密钥密文",
          not re.search(r"[0-9a-f]{64,}", secadmin.last_html),
          "页面出现长十六进制串")

    section("M3 锁定 / 未解锁保护 / 解锁")
    secadmin.post("/key/lock", {"_csrf": secadmin.csrf()})
    secadmin.get("/key/")
    check("锁定后状态显示未解锁", "未解锁" in secadmin.last_html, secadmin.last_html[:200])
    secadmin.post("/key/rotate", {"_csrf": secadmin.csrf()})
    check("未解锁时轮换密钥被拒绝", "未解锁" in secadmin.last_html, secadmin.last_html[:300])

    secadmin.post("/key/unlock", {"passphrase": "wrong-pass", "_csrf": secadmin.csrf()})
    check("错误主密钥口令被拒绝", "口令错误" in secadmin.last_html, secadmin.last_html[:300])
    secadmin.post("/key/unlock", {"passphrase": "Edoc@Mk2024", "_csrf": secadmin.csrf()})
    check("正确主密钥口令解锁成功", "已解锁" in secadmin.last_html, secadmin.last_html[:300])

    section("M3 密钥轮换与销毁")
    secadmin.post("/key/rotate", {"_csrf": secadmin.csrf()})
    check("轮换内容密钥成功", "已轮换" in secadmin.last_html, secadmin.last_html[:300])
    m = re.search(r'/key/(\d+)/destroy', secadmin.last_html)
    check("停用的旧内容密钥可销毁", bool(m), "未找到销毁按钮")
    if m:
        secadmin.post("/key/%s/destroy" % m.group(1), {"_csrf": secadmin.csrf()})
        check("销毁旧内容密钥成功", "已销毁" in secadmin.last_html, secadmin.last_html[:300])

    section("M3 主密钥口令变更")
    secadmin.post("/key/passphrase", {"old": "bad-old", "new": "NewMk@2024", "_csrf": secadmin.csrf()})
    check("原口令错误时不能更换", "口令错误" in secadmin.last_html or "错误" in secadmin.last_html,
          secadmin.last_html[:300])
    secadmin.post("/key/passphrase", {"old": "Edoc@Mk2024", "new": "NewMk@2024", "_csrf": secadmin.csrf()})
    check("更换主密钥口令成功", "已更换" in secadmin.last_html, secadmin.last_html[:300])
    secadmin.post("/key/passphrase", {"old": "NewMk@2024", "new": "Edoc@Mk2024", "_csrf": secadmin.csrf()})
    check("口令可再改回（主密钥不变）", "已更换" in secadmin.last_html, secadmin.last_html[:300])

    # ---------------- M4 ----------------
    section("M4 起草与加密存储")
    operator.get("/doc/create")
    check("起草页可打开", "起草公文" in operator.last_html, operator.last_html[:200])
    operator.post("/doc/create", {
        "doc_no": "", "title": "关于加强公文交换系统安全管理的通知",
        "secret_level": "内部", "urgency": "急件",
        "content": "各区县、各部门：为进一步做好电子公文交换系统的安全管理工作，现将有关事项通知如下……",
        "_csrf": operator.csrf(),
    })
    m = re.search(r"/doc/(\d+)", operator.last_html)
    check("起草成功后跳转到公文详情", bool(m), operator.last_html[:300])
    doc_id = int(m.group(1)) if m else 0
    if doc_id:
        operator.get("/doc/%d" % doc_id)
        check("详情页能解密显示正文", "安全管理工作" in operator.last_html, "正文未解密")
        check("详情页显示 SM3 摘要与内容密钥编号",
              "正文摘要" in operator.last_html and "#" in operator.last_html)

    zhaomin = Client()
    zhaomin.login("zhaomin", "Edoc@2024")
    if doc_id:
        status, _html = zhaomin.get("/doc/%d" % doc_id)
        check("其他单位科员不能查看该公文", status == 403, "status=%s" % status)

    section("M4 提交与审核签名")
    if doc_id:
        operator.get("/doc/%d" % doc_id)
        operator.post("/doc/%d/submit" % doc_id, {"_csrf": operator.csrf()})
        check("拟稿人提交审核成功", "待审核" in operator.last_html, operator.last_html[:300])

        lina = Client()
        lina.login("lina", "Edoc@2024")
        lina.get("/doc/%d" % doc_id)
        lina.post("/doc/%d/audit" % doc_id, {
            "passed": "1", "opinion": "同意发文，请按规定范围分发", "_csrf": lina.csrf(),
        })
        check("审核员通过并签名", "已审核" in lina.last_html, lina.last_html[:300])
        check("审核记录验签通过", "签名有效" in lina.last_html, "验签失败")
        check("页面显示 SM2 签名值与公钥",
              "签名值" in lina.last_html and "签名公钥" in lina.last_html)

        zhaomin.get("/doc/%d" % doc_id)
        check("非审核员无法审核（无审核表单）", "通过并签名" not in zhaomin.last_html)

    section("M4 加密发送与数字信封")
    receivers = []
    if doc_id:
        operator.get("/doc/%d" % doc_id)
        opts = re.findall(r'<option value="(\d+)">([^<]+)</option>', operator.last_html)
        check("发送页列出跨单位接收人", len(opts) > 0, "无候选接收人")
        if opts:
            receiver_ids = [oid for oid, _label in opts[:2]]
            receivers = re.findall(r"（(\w+)）", "".join(label for _i, label in opts[:2]))
            operator.post("/doc/%d/send" % doc_id, {
                "receiver_ids": receiver_ids, "_csrf": operator.csrf(),
            })
            check("发送成功并显示数字信封提示", "数字信封" in operator.last_html, operator.last_html[:300])
            check("公文状态变为已发送", "已发送" in operator.last_html)

    # ---------------- M5 ----------------
    section("M5 收文签收与办理")
    if receivers:
        recv = Client()
        recv.login(receivers[0], "Edoc@2024")
        recv.get("/inbox/")
        check("接收人收文列表可见", "关于加强公文交换系统安全管理的通知" in recv.last_html,
              recv.last_html[:300])
        check("收文列表显示待签收", "待签收" in recv.last_html)
        m = re.search(r"/inbox/(\d+)", recv.last_html)
        iid = int(m.group(1)) if m else 0
        if iid:
            recv.get("/inbox/%d" % iid)
            check("解除数字信封后可见正文", "安全管理工作" in recv.last_html, "正文未解密")
            check("页面说明数字信封与内容密钥指纹",
                  "数字信封" in recv.last_html and "指纹" in recv.last_html)
            recv.post("/inbox/%d/sign" % iid, {"_csrf": recv.csrf()})
            check("签收成功", "已签收" in recv.last_html, recv.last_html[:300])
            check("签收签名验签有效", "签收签名有效" in recv.last_html, "验签失败")
            recv.post("/inbox/%d/handle" % iid,
                      {"opinion": "已阅，请办公室牵头落实", "_csrf": recv.csrf()})
            check("办理成功", "已办理" in recv.last_html, recv.last_html[:300])
            check("办理意见与签名留存",
                  "已阅，请办公室牵头落实" in recv.last_html and "办理签名有效" in recv.last_html)
            status, _html = operator.get("/inbox/%d" % iid)
            check("非收件人不能查看他人收文", status in (403, 404), "status=%s" % status)

    # ---------------- M6 ----------------
    section("M6 审计日志")
    auditor = Client()
    auditor.login("chenjing", "Edoc@2024")
    auditor.get("/audit/")
    check("审计员可打开审计日志", "审计记录总数" in auditor.last_html, auditor.last_html[:300])
    check("审计列表包含登录记录", "登录" in auditor.last_html)
    check("审计列表包含公文与密钥类操作",
          "起草公文" in auditor.last_html or "解锁密钥服务" in auditor.last_html)
    auditor.get("/audit/?action=login")
    check("可按动作筛选审计日志", "没有符合条件的审计记录" not in auditor.last_html)
    auditor.get("/audit/?keyword=doc")
    check("可按关键字检索审计日志", "没有符合条件的审计记录" not in auditor.last_html)
    m = re.search(r"/audit/(\d+)", auditor.last_html)
    if m:
        auditor.get("/audit/%s" % m.group(1))
        check("审计记录详情页可打开", "发生时间" in auditor.last_html, auditor.last_html[:200])
    admin2 = Client()
    admin2.login("wangqiang", "Edoc@2024")
    status, _html = admin2.get("/audit/")
    check("系统管理员不能查看审计日志", status == 403, "status=%s" % status)
    status, _html = auditor.get("/dict/")
    check("审计员不能维护数据字典", status == 403, "status=%s" % status)

    section("M6 数据字典")
    admin2.get("/dict/")
    check("管理员可打开数据字典", "密级" in admin2.last_html and "内部" in admin2.last_html,
          admin2.last_html[:300])
    dict_key = "纪要" + suffix
    admin2.post("/dict/save", {
        "dict_type": "doc_type", "dict_key": dict_key, "dict_value": "会议纪要" + suffix,
        "sort": "5", "_csrf": admin2.csrf(),
    })
    admin2.get("/dict/?type=doc_type")
    check("可新增字典项", ("会议纪要" + suffix) in admin2.last_html, admin2.last_html[:300])
    status, html = admin2.post("/dict/save", {
        "dict_type": "doc_type", "dict_key": dict_key, "dict_value": "重复", "sort": "6",
        "_csrf": admin2.csrf(),
    })
    check("同一分类字典键唯一", status == 400 and "已存在" in html, "status=%s" % status)
    auditor.get("/audit/?keyword=" + urllib.parse.quote("纪要"))
    check("字典维护行为被审计", "没有符合条件的审计记录" not in auditor.last_html)

    print("\n通过 %d 项，失败 %d 项" % (len(PASS), len(FAIL)))
    if FAIL:
        print("失败项：" + "；".join(FAIL))
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())