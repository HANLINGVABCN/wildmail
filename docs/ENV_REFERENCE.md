# 完整环境变量与高级配置说明

平时部署只需填写管理员账号、密码和网页端口，以下全部参数都有内置默认值或自动生成逻辑，按需添加到 `docker-compose.yml` 的 `environment` 中即可。

---

## 一、`wildmail` 面板容器环境变量

| 变量名 | 说明 | 默认值 / 不填时的行为 |
| --- | --- | --- |
| `WILDMAIL_ADMIN_USER` | 网页管理面板管理员账号（至少 2 位，**首次部署必填**，已关闭网页端初始化） | 未设置且数据库为空时，网页端将提示未初始化并禁止通过网页创建账号 |
| `WILDMAIL_ADMIN_PASS` | 网页管理面板管理员密码（至少 6 位，**首次部署必填**） | 未设置且数据库为空时无法完成管理员初始化 |
| `WILDMAIL_ADMIN_RESET` | 设为 `1` 或 `true` 时，强制用 `WILDMAIL_ADMIN_USER` / `WILDMAIL_ADMIN_PASS` 覆盖已有管理员账号和密码（重置生效后请删除该行） | 关闭（已有账号时不会覆盖） |
| `WILDMAIL_DISABLE_2FA` | 设为 `1` 或 `true` 时，启动后强制关闭管理员 2FA 二次验证（验证器丢失救命用，生效后请删除该行） | 关闭 |
| `WILDMAIL_DISABLE_IP_BAN` | 设为 `1` 或 `true` 时，启动后临时跳过全部 IP 封禁拦截（不慎误封自己 IP 时救命用，登录解封/加白后请删除该行） | 关闭 |
| `WILDMAIL_ENABLE_DOCS` | 设为 `1` 或 `true` 时开启 FastAPI 交互式接口文档（`/docs`、`/redoc`、`/openapi.json`） | 关闭（默认返回 `404`，减少公网暴露面） |
| `WILDMAIL_ENABLE_AUTH_FAILURE_REPORTS` | 设为 `1` 或 `true` 时保留 Stalwart 默认的出站单封认证失败报告（DMARC `ruf` / SPF / DKIM 失败取证报告）；默认自动关闭以防对方失效报告邮箱产生退信噪声及隐私外泄（不影响 DMARC `rua` 聚合报告） | 关闭（默认自动禁用出站失败报告） |
| `WILDMAIL_SECRET_KEY` | 数据库敏感信息（Cloudflare 密钥、邮箱密码、2FA 密钥）加密主密钥；使用带持久化盐的 PBKDF2-HMAC-SHA256 派生（平滑兼容旧版升级）；想在换机迁移时自行掌控密钥可手动填写任意长随机字符串 | 留空时程序自动随机生成并持久化保存在 `/data/.master.key`（`0600` 权限） |
| `PUBLIC_IP` | 手动指定服务器公网 IPv4（多 IP 服务器用来指定发信与 DNS 检测所用的 IP） | 留空时自动探测当前服务器公网 IPv4 |
| `WILDMAIL_DATA_DIR` | 面板 SQLite 数据库（`0600` 权限）与主密钥在容器内的存储目录 | `/data` |
| `STALWART_URL` | 面板连接内部 Stalwart 邮件引擎的 HTTP API 地址 | `http://stalwart:8080` |
| `STALWART_SMTP_HOST` | 面板发信时连接的内部 Stalwart SMTP 主机名 | `stalwart` |
| `STALWART_ADMIN_USER` | 面板连接内部 Stalwart 管理接口所用的内部账号 | `admin` |
| `STALWART_ADMIN_PASS` | 面板连接内部 Stalwart 管理接口所用的内部密码（**生产环境强烈建议改为随机强密码**，且必须与 `stalwart` 容器的 `STALWART_RECOVERY_ADMIN` 冒号后面一致） | `wildmail-internal-admin-change-me` |

---

## 二、`stalwart` 邮件引擎容器环境变量

| 变量名 | 说明 | 默认值 |
| --- | --- | --- |
| `STALWART_RECOVERY_ADMIN` | 内部管理接口账号密码，格式为 `admin:<内部密码>`；仅在 Docker 私有内网 `wildmail-net` 中供 `wildmail` 面板调用，不对外暴露；**生产环境强烈建议改为强随机密码**，并同步设置 `wildmail` 容器的 `STALWART_ADMIN_PASS` | `admin:wildmail-internal-admin-change-me` |

---

## 三、网页端口监听与 HTTPS 反向代理说明

`docker-compose.yml` 中 `wildmail` 默认配置为：

```yaml
ports:
  - "127.0.0.1:8080:3000"
```

- **HTTPS 反向代理部署（生产强烈推荐）**：
  - 保持 `127.0.0.1:8080:3000`，不直接对外暴露明文端口；
  - 在 Nginx / Caddy / 1Panel / 宝塔 中反代至 `http://127.0.0.1:8080`，并传递标准反代头：
    ```nginx
    proxy_set_header Host $host;
    proxy_set_header X-Real-IP $remote_addr;
    proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
    proxy_set_header X-Forwarded-Proto $scheme;
    ```
  - WildMail 默认启用 `proxy` 客户端 IP 模式，仅在直连来源为回环/内网反代地址时信任上述转发头，既能准确按真实客户端 IP 限流防爆破，也会在检测到 `X-Forwarded-Proto: https` 时自动启用 `Secure` 登录 Cookie；如若直连公网暴露则可在「安全与 IP 防护」切换为 `direct` 模式，接入 Cloudflare 时可切换为 `cloudflare` 模式（已校验 Cloudflare 源段防伪造 `CF-Connecting-IP`）。
- **公网 IP 直接访问（仅建议临时测试）**：将 `127.0.0.1:8080:3000` 改为 `"0.0.0.0:8080:3000"`（或 `"0.0.0.0:80:3000"`），即可通过 `http://<服务器IP>:<端口>` 访问。
- **关于 `4190` 端口**：`4190` 为 ManageSieve 客户端远程规则管理端口，默认已收紧为仅本机 `127.0.0.1:4190:4190`；如确需外部邮件客户端直接管理 Sieve 规则，可按需放开为 `"4190:4190"`。
