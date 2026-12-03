# eDoc —— 基于商密算法的电子公文交换系统

《密码系统设计》实验四。B/S 架构，Flask + SQLite + GmSSL（SM2/SM3/SM4），
实现公文起草、审核签名、数字信封发送、收文解密与签收办理，并配套三员分立、
密钥全生命周期管理与只可追加的安全审计。

## 快速开始

```bash
# 1. 依赖：GmSSL 3.x 运行库（libgmssl.so）+ Python 3.8 以上 + Flask
sudo apt install -y build-essential python3-pip
python3 -m pip install --user flask

# 2. 编译密码服务封装（C 动态库）
make -C crypto

# 3. 启动（首次运行会自动建库并为演示数据生成密钥材料）
mkdir -p logs
python3 app.py            # 访问 http://127.0.0.1:8000

# 4. 自动化验收
python3 scripts/selftest.py http://127.0.0.1:8000
```

演示账号（初始口令均为 `Edoc@2024`，主密钥口令 `Edoc@Mk2024`）：

| 账号 | 姓名 | 角色 | 单位 |
| --- | --- | --- | --- |
| zhangwei | 张伟 | 操作员（科员） | 市政府办公室 |
| lina | 李娜 | 审核员（科长） | 市政府办公室 |
| zhaomin | 赵敏 | 操作员（科员） | 市财政局 |
| sunhao | 孙浩 | 审核员（科长） | 市财政局 |
| wangqiang | 王强 | 系统管理员 | 市政府办公室 |
| liuyang | 刘洋 | 安全保密管理员 | 市政府办公室 |
| chenjing | 陈静 | 安全审计员 | 市政府办公室 |

## 目录

```
app.py                 应用工厂、请求守卫（会话 + CSRF + 演示登录开关）
config.py              全部可调参数
db.py                  SQLite 连接与查询封装
models/schema.sql      建表语句与审计日志防篡改触发器
crypto/                GmSSL 的 C 封装（gmssl_shim.c）与 ctypes 服务层
service/               认证、密钥、公文、收文、审计、字典六类业务逻辑
web/                   各功能模块的 Flask 蓝图与视图
templates/  static/    Jinja 模板与样式
scripts/seed.py        演示数据与密钥材料初始化（幂等）
scripts/selftest.py    74 项黑盒验收用例
doc/                   设计说明、威胁建模与安全性分析、部署手册、测试报告
```

## 文档

- [设计说明](doc/01-设计说明.md)：架构、数据模型、密码方案、权限矩阵
- [威胁建模与安全性分析](doc/02-威胁建模与安全性分析.md)：资产、威胁、对策与量化评估自评
- [部署与运行手册](doc/03-部署与运行手册.md)：环境、初始化、运维操作
- [测试报告](doc/04-测试报告.md)：74 项用例与结果

同名 PDF 位于 `doc/` 下，界面截图位于 `doc/screenshots/`。

## 可选开关（默认关闭，仅演示与截图用）

| 环境变量 | 作用 |
| --- | --- |
| `EDOC_DEMO_TOKEN` | 设为任意口令后，请求带 `?__u=用户名&__t=口令` 可免密登录，用于无头浏览器批量截图 |
| `EDOC_AUTO_UNLOCK` | 启动后自动用 `config.MK_PASSPHRASE` 解锁密码服务，省去人工解锁 |

两个开关都只应在本地演示时临时设置，生产部署不要设置（见部署手册 3.8）。