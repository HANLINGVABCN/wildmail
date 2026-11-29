# 完整环境变量与高级配置说明

平时部署只需填写账号、密码和网页端口，以下全部参数都有内置默认值或自动生成逻辑，按需使用即可。

---

## 一、`wildmail` 面板容器环境变量

| 变量名 | 说明 | 默认值 / 不填时的行为 |
| --- | --- | --- |
| `WILDMAIL_ADMIN_USER` | 网页管理面板管理员账号（至少 2 位） | 留空时首次打开网页进入初始化向导 |
| `WILDMAIL_ADMIN_PASS` | 网页管理面板管理员密码（至少 6 位） | 留空时首次打开网页进入初始化向导 |
| `WILDMAIL_ADMIN_RESET` | 设为 `1` 或 `true` 时，强制用 `WILDMAIL_ADMIN_USER` / `WILDMAIL_ADMIN_PASS` 覆盖已有管理员账号和密码（重置后请改回留空或删除） | 关闭（已有账号时不会覆盖） |
| `WILDMAIL_DISABLE_2FA` | 设为 `1` 或 `true` 时，启动后强制关闭管理员 2FA 二次验证（验证器丢失救命用，用完请删除） | 关闭 |
| `WILDMAIL_SECRET_KEY` | 数据库敏感信息（Cloudflare 密钥、邮箱密码、2FA 密钥）加密主密钥；想在换机迁移时自行掌控密钥可手动填写任意长随机字符串 | 留空时程序自动随机生成并持久化保存在 `/data/.master.key` |
| `PUBLIC_IP` | 手动指定服务器公网 IPv4（多 IP 服务器用来指定发信与 DNS 检测所用的 IP） | 留空时自动探测当前服务器公网 IPv4 |
| `WILDMAIL_DATA_DIR` | 面板 SQLite 数据库与主密钥在容器内的存储目录 | `/data` |
| `STALWART_URL` | 面板连接内部 Stalwart 邮件引擎的 HTTP API 地址 | `http://stalwart:8080` |
| `STALWART_SMTP_HOST` | 面板发信时连接的内部 Stalwart SMTP 主机名 | `stalwart` |
| `STALWART_ADMIN_USER` | 面板连接内部 Stalwart 管理接口所用的内部账号 | `admin` |
| `STALWART_ADMIN_PASS` | 面板连接内部 Stalwart 管理接口所用的内部密码（若修改，必须与 `stalwart` 容器的 `STALWART_RECOVERY_ADMIN` 冒号后面一致） | `wildmail-internal-admin-change-me` |

---

## 二、`stalwart` 邮件引擎容器环境变量

| 变量名 | 说明 | 默认值 |
| --- | --- | --- |
| `STALWART_RECOVERY_ADMIN` | 内部管理接口账号密码，格式为 `admin:<内部密码>`；仅在 Docker 私有内网 `wildmail-net` 中供 `wildmail` 面板调用，不对外暴露 | `admin:wildmail-internal-admin-change-me` |

---

## 三、`.env` 与 `docker-compose.yml` 额外端口变量

使用仓库自带 `docker-compose.yml` + `.env`（或 `install.sh`）部署时支持：

| 变量名 | 说明 | 默认值 |
| --- | --- | --- |
| `WILDMAIL_HTTP_PORT` | 宿主机映射给网页管理面板的端口（映射至容器内 `3000` 端口） | `80` |

> 若通过 Nginx / Caddy / 1Panel 反代，可在 `docker-compose.yml` 里把端口写成 `"127.0.0.1:8080:3000"`，仅本机监听不直接暴露公网端口。

---

## 四、一键脚本 `install.sh` 全部可选参数

正常部署直接运行 `bash install.sh` 按提示输入即可；自动化或运维排障时可附加参数：

| 参数 | 说明 | 默认值 |
| --- | --- | --- |
| `-u`, `--user <账号>` | 直接指定网页登录管理员账号（传入后跳过该项提问） | `admin` |
| `-p`, `--pass <密码>` | 直接指定网页登录管理员密码（至少 6 位，传入后跳过该项提问） | 自动生成 |
| `-P`, `--port <端口>` | 直接指定网页管理面板端口（`1–65535`） | `80` |
| `-d`, `--dir <目录>` | 指定源码与配置安装目录 | `/opt/wildmail` |
| `--ip <IPv4>` | 手动写入 `PUBLIC_IP` | 自动探测 |
| `--reset-pass` | 在已有实例上强制用新账号密码覆盖原管理员 | 关闭 |
| `--disable-2fa` | 在已有实例上强制关闭管理员 2FA | 关闭 |
| `--wizard` | 跳过自动建号，改用网页首次初始化向导 | 关闭 |
| `-h`, `--help` | 查看脚本帮助信息 | — |
