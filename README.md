# WildMail — 全中文开箱即用泛子域自建邮局

基于 **Stalwart Mail Server v1.x** + **WildMail 全中文管理面板、泛子域网页邮箱、跨全域名 HTTP API 与内置 MCP 服务端**，仅需 **2 个容器**（常驻内存约 250MB），开箱即用。

---

## 部署步骤（Docker Compose 编排）

### 第 1 步：安装 Docker（已安装可跳过）

```bash
curl -fsSL https://get.docker.com | sh
systemctl enable --now docker
```

### 第 2 步：把项目放到 `/opt/wildmail`

```bash
git clone https://github.com/HANLINGVABCN/wildmail.git /opt/wildmail
cd /opt/wildmail
```

> 也可以直接用 SFTP 把项目文件夹上传到 `/opt/wildmail`，再执行 `cd /opt/wildmail`。

### 第 3 步：编辑 `docker-compose.yml` 填账号和密码

```bash
nano docker-compose.yml
```

在 `WILDMAIL_ADMIN_USER=` 和 `WILDMAIL_ADMIN_PASS=` 后面填上你的网页登录账号和密码（其他内部密钥与参数均有默认值，无需填写）：

```yaml
services:
  stalwart:
    image: stalwartlabs/stalwart:latest
    container_name: wildmail-stalwart
    restart: unless-stopped
    environment:
      - STALWART_RECOVERY_ADMIN=admin:wildmail-internal-admin-change-me
    ports:
      - "25:25"
      - "465:465"
      - "587:587"
      - "143:143"
      - "993:993"
      - "4190:4190"
    volumes:
      - stalwart-etc:/etc/stalwart
      - stalwart-var:/var/lib/stalwart
    networks:
      - wildmail-net

  wildmail:
    build: ./app
    container_name: wildmail-panel
    restart: unless-stopped
    depends_on:
      - stalwart
    environment:
      - WILDMAIL_ADMIN_USER=      # 填写你的网页登录账号（至少 2 位）
      - WILDMAIL_ADMIN_PASS=      # 填写你的网页登录密码（至少 6 位）
    ports:
      - "127.0.0.1:8080:3000"     # 仅本机监听供反代；如需 IP 直连去掉 127.0.0.1:
    volumes:
      - panel-data:/data
    networks:
      - wildmail-net

volumes:
  stalwart-etc:
  stalwart-var:
  panel-data:

networks:
  wildmail-net:
    driver: bridge
```

改完按 `Ctrl + O` → 回车保存 → `Ctrl + X` 退出编辑器。

> 需要自定义内部密钥、多 IP 绑定、重置密码或关闭 2FA，请查看 👉 **[完整环境变量与高级配置说明](docs/ENV_REFERENCE.md)**。

### 第 4 步：启动容器并检查状态

```bash
cd /opt/wildmail
docker compose up -d --build
docker ps
```

看到 `wildmail-stalwart` 和 `wildmail-panel` 两个容器状态都是 `Up` 即启动成功。

### 第 5 步：反代访问并登录

- 在 Nginx / Caddy / 1Panel / 宝塔 中，将你的网页域名反向代理到 `http://127.0.0.1:8080`。
- 浏览器打开你的网页域名，直接用第 3 步填的账号密码登录（如果两项都留空，首次打开会自动进入网页初始化向导）。
- 如不想配反代、希望直接用 `http://<服务器IP>:8080` 访问，只需在第 3 步把 `"127.0.0.1:8080:3000"` 改成 `"8080:3000"`（或 `"80:3000"`），再执行一次 `docker compose up -d`。

### 日常维护命令

```bash
cd /opt/wildmail

# 无损升级（保留全部邮件、账号与证书）
git pull && docker compose up -d --build

# 重启服务
docker compose restart

# 停止服务（不会删数据）
docker compose down

# 查看面板 / 邮局日志
docker compose logs -f --tail 100 wildmail
docker compose logs -f --tail 100 stalwart
```

> ⚠️ 切勿执行 `docker compose down -v`，带 `-v` 会清空邮件、证书与配置数据卷。

---

## 核心特性

1. **预设账号直登 + 可选 2FA**：可在编排文件里直接预设管理员账号与密码，开箱直接登录；面板内可随时绑定/关闭 TOTP 2FA。
2. **服务器发信环境自动体检**：一键检测公网 IPv4、出站 25 端口、PTR 反向解析与常见黑名单。
3. **极简域名列表 + 直观 DNS 卡片 + Cloudflare 一键同步**：
   - 域名列表一域一行，点选进入单域名管理页（收发规则与转发 / 直观 DNS 卡片与并发验证 / TLS 证书 / 邮箱账号）；
   - 支持 Cloudflare API Token（推荐）与 Global API Key，自动写入全部必需记录（`A` 灰云、`MX`、`* MX`、`SPF`、`* SPF`、RSA + Ed25519 双 `DKIM`、`DMARC`），并发秒级校验。
4. **任意前缀 + 任意多级子域全收全发**：
   - 收信：`*@domain` 与 `*@*.domain` 全部自动汇入兜底主邮箱；
   - 发信：任意前缀与任意多级子域自由发信，自动使用主域密钥签发 DKIM 并归档至已发送；
   - 转发：支持按域名或按账号设置 Sieve 自动转发至外部邮箱（可选保留本地副本）。
5. **自动 Let's Encrypt TLS 证书**：多域名共用同一个邮局主机名，只需一张 TLS 证书即可覆盖全部域名（SMTPS 465 / Submission 587 / IMAPS 993 / IMAP 143）。
6. **全中文网页邮箱（桌面端 & 安卓移动端适配）**：
   - 桌面端与安卓端统一暗色侧边栏，全站独立 Hash URL 路由（支持浏览器前进/后退与手机侧滑返回）；
   - 支持「全部域名」跨域汇总与单域名切换，发件人结构化控件 + 回复自动锁定原收件子域。
7. **全生态 AI 接入（内置 MCP Server + 跨全域名 HTTP API + 通用 Skill）**：
   - **内置 Streamable HTTP MCP 服务端（`POST /mcp`）**：Antigravity / Claude Code / Cursor / Codex / n8n 直接配置 URL 与 Bearer Token 即可使用 6 个邮件工具；
   - **跨全域名 REST API（`/api/v1/*` & `/docs`）**：所有查信/读信/操作/验证码提取接口默认覆盖全部已托管域名，支持 `Authorization: Bearer` 与 `X-API-Key` 鉴权、验证码轮询等待、Base64 附件与随机发件地址；
   - **通用 Agent Skill**：仓库内自带 `integrations/wildmail-skill/`（含 `SKILL.md` 与零依赖 `wildmail_cli.py`）。

---

## AI / MCP 接入示例

在面板 **「设置与安全」** 生成 API Token 后，直接在 MCP 客户端配置：

```json
{
  "mcpServers": {
    "wildmail": {
      "url": "https://<你的网页域名>/mcp",
      "headers": {
        "Authorization": "Bearer <你的API_TOKEN>"
      }
    }
  }
}
```

或使用通用 Skill（`integrations/wildmail-skill/`）：

```bash
export WILDMAIL_URL="https://<你的网页域名>"
export WILDMAIL_TOKEN="<你的API_TOKEN>"
python integrations/wildmail-skill/scripts/wildmail_cli.py code --wait 30
```

## 部署注意事项

- **25 端口**：确保 VPS 放行入站与出站 `25` 端口（外网收发信必需），同时放行 `465 / 587 / 993` 端口。
- **Cloudflare 灰云**：只有 **MX 记录指向的那一条邮局主机 A 记录** 必须保持灰云直连（仅 DNS）；其他专门用来进网页后台的域名可自由开小黄云。
- **反代与证书**：如果使用 `127.0.0.1:8080:3000` 配合 Nginx / Caddy / 1Panel 反代，需在面板一键签发邮局 Let's Encrypt 证书时，将邮局主机域名的 80 端口 `/.well-known/acme-challenge/` 路径反代到 `http://127.0.0.1:8080`。
- **PTR 反向解析**：在 VPS 后台将 IPv4 的 rDNS 设为邮局主机名（如 `mail.yourdomain.com`）以提升外网投递送达率。
- **内存与 Swap**：1GB 及以下内存服务器建议配置 1–2GB Swap。
