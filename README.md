# WildMail — 全中文开箱即用泛子域自建邮局

基于 **Stalwart Mail Server v1.x** + **WildMail 全中文管理面板、泛子域网页邮箱、跨全域名 HTTP API 与内置 MCP 服务端**，仅需 **2 个容器**（常驻内存约 250MB），一键部署，打开网页直接登录。

---

## 部署方式

### 方式一：一键脚本部署（执行后依次填账号、密码、端口，装完直接登录）

在全新 Linux VPS（Debian / Ubuntu，root 权限）里粘贴运行：

```bash
curl -fsSL https://raw.githubusercontent.com/HANLINGVABCN/wildmail/main/install.sh | bash
```

运行后会依次问你 3 个问题（直接回车用默认值）：
1. **网页登录账号**（默认 `admin`）
2. **网页登录密码**（至少 6 位，直接回车自动随机生成）
3. **网页端访问端口**（默认 `80`，可填 `8080` / `9000` 等任意端口）

填完自动装 Docker、拉代码、配端口、建管理员并启动，最后终端直接打出网址和账号密码，**打开浏览器直接登录**即可。

> 如果代码目录已经在服务器上了，直接运行：
> ```bash
> bash install.sh
> ```
>
> 如果以后要重置管理员密码或强制关闭 2FA：
> ```bash
> bash install.sh --reset-pass
> bash install.sh --disable-2fa
> ```

### 方式二：直接用 `docker-compose.yml` 文件编排（无需 `.env`，适合 1Panel / 宝塔 / Portainer）

把项目放到服务器目录（例如 `/opt/wildmail`）后，直接打开根目录的 `docker-compose.yml`，改掉下面带 `←` 注释的几行即可（不用建 `.env` 文件）：

```yaml
services:
  stalwart:
    image: stalwartlabs/stalwart:latest
    container_name: wildmail-stalwart
    restart: unless-stopped
    environment:
      - STALWART_RECOVERY_ADMIN=admin:改为一串随机内部密码   # ← 与下面 wildmail 里的保持一致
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
      - STALWART_URL=http://stalwart:8080
      - STALWART_SMTP_HOST=stalwart
      - STALWART_ADMIN_USER=admin
      - STALWART_ADMIN_PASS=改为一串随机内部密码             # ← 与上面 stalwart 里的保持一致
      - WILDMAIL_DATA_DIR=/data
      - WILDMAIL_SECRET_KEY=改为一串随机加密密钥             # ← 随便填一串长随机字符（可选）
      - WILDMAIL_ADMIN_USER=admin                           # ← 改成你的网页登录账号
      - WILDMAIL_ADMIN_PASS=你的登录密码                     # ← 改成你的网页登录密码（至少 6 位）
      - PUBLIC_IP=                                          # ← 留空自动探测服务器公网 IPv4
    ports:
      - "8080:3000"                                         # ← 冒号左边改成你的网页端口（如 80 或 8080）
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

保存后在项目目录运行（或在 1Panel / 宝塔编排里直接启动）：

```bash
docker compose up -d --build
```

启动完成后打开 `http://<你的服务器IP>:<你填的网页端口>`，直接用上面填的账号密码登录。

### 一键脚本常用参数

| 参数 | 说明 | 默认值 |
| --- | --- | --- |
| `--user` / `-u` | 网页登录管理员账号（至少 2 位） | `admin` |
| `--pass` / `-p` | 网页登录管理员密码（至少 6 位，不填会自动随机生成并打印） | 自动生成 |
| `--port` / `-P` | 网页管理面板端口（如 `80`、`8080`、`9000`） | `80` |
| `--reset-pass` | 已有服务器上强制用新账号密码重置管理员 | 关闭 |
| `--disable-2fa` | 忘记验证器时紧急关闭管理员 2FA | 关闭 |
| `--dir` / `-d` | 指定安装目录 | `/opt/wildmail` |

### 日常维护命令

```bash
cd /opt/wildmail

# 无损升级（保留全部邮件、账号与证书）
git pull && docker compose up -d --build

# 重启服务 / 查看日志
docker compose restart
docker compose logs -f --tail 100 wildmail
```

> ⚠️ 切勿执行 `docker compose down -v`，带 `-v` 会清空邮件、证书与配置数据卷。

---

## 核心特性

1. **一键部署直登 + 可选 2FA**：支持启动参数直接预设管理员账号、密码与网页端口，开箱直接登录；面板内可随时绑定/关闭 TOTP 2FA。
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
      "url": "http://<你的服务器IP>:<端口>/mcp",
      "headers": {
        "Authorization": "Bearer <你的API_TOKEN>"
      }
    }
  }
}
```

或使用通用 Skill（`integrations/wildmail-skill/`）：

```bash
export WILDMAIL_URL="http://<你的服务器IP>:<端口>"
export WILDMAIL_TOKEN="<你的API_TOKEN>"
python integrations/wildmail-skill/scripts/wildmail_cli.py code --wait 30
```

## 部署注意事项

- **25 端口**：确保 VPS 放行入站与出站 `25` 端口（外网收发信必需），同时放行 `465 / 587 / 993` 及你设定的网页端口。
- **Cloudflare 灰云**：只有 **MX 记录指向的那一条邮局主机 A 记录** 必须保持灰云直连（仅 DNS）；其他专门用来进网页后台的域名可自由开小黄云。
- **PTR 反向解析**：在 VPS 后台将 IPv4 的 rDNS 设为邮局主机名（如 `mail.yourdomain.com`）以提升外网投递送达率。
- **内存与 Swap**：1GB 及以下内存服务器建议配置 1–2GB Swap。
