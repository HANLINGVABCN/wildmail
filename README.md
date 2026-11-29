# WildMail — 全中文开箱即用泛子域自建邮局

基于 **Stalwart Mail Server v1.x** + **WildMail 全中文管理面板、泛子域网页邮箱、4 级权限与邀请码注册系统、跨全域名 HTTP API 与内置 MCP 服务端**，仅需 **2 个容器**（常驻内存约 250MB），支持 **GHCR 预构建多架构镜像直跑** 或 **拉取源码本地构建**。

---

## 快速部署

### 第 1 步：安装 Docker（已安装可跳过）

```bash
curl -fsSL https://get.docker.com | sh
systemctl enable --now docker
```

### 第 2 步：拉取项目并配置 `docker-compose.yml`

#### 方式 A：拉取仓库（推荐，包含编排文件、文档与 Agent Skill）

```bash
git clone https://github.com/HANLINGVABCN/wildmail.git /opt/wildmail
cd /opt/wildmail
nano docker-compose.yml
```

#### 方式 B：不拉代码，仅创建编排文件（纯镜像直跑）

```bash
mkdir -p /opt/wildmail && cd /opt/wildmail
nano docker-compose.yml
```

`docker-compose.yml` 参考配置如下，在 `WILDMAIL_ADMIN_USER=` 和 `WILDMAIL_ADMIN_PASS=` 后面填上你的网页管理员账号密码（也可留空，首次打开网页通过初始化向导设置）：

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
    image: ghcr.io/hanlingvabcn/wildmail:latest
    # 如需直接从本地源码构建，将上面 image 一行注释掉，取消下面 build 注释即可：
    # build: ./app
    container_name: wildmail-panel
    restart: unless-stopped
    depends_on:
      - stalwart
    environment:
      - WILDMAIL_ADMIN_USER=      # 填写你的网页登录账号（至少 2 位）
      - WILDMAIL_ADMIN_PASS=      # 填写你的网页登录密码（至少 6 位）
      # 生产环境建议同时修改内部通信密码（需与上方 STALWART_RECOVERY_ADMIN 冒号后一致）：
      # - STALWART_ADMIN_PASS=你的随机强密码
    ports:
      - "127.0.0.1:8080:3000"     # 仅本机监听供 HTTPS 反代；如需 IP 直连去掉 127.0.0.1:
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

保存退出（`nano` 按 `Ctrl + O` → 回车 → `Ctrl + X`）。

> 需要自定义加密主密钥、多 IP 绑定、开启 `/docs`、重置管理员密码或紧急关闭 2FA，请查看 👉 **[完整环境变量与高级配置说明](docs/ENV_REFERENCE.md)**。

### 第 3 步：启动服务

```bash
cd /opt/wildmail

# 使用预构建镜像启动（默认）
docker compose pull && docker compose up -d

# 如果你在 docker-compose.yml 中改成了 build: ./app（从源码构建），请用：
# docker compose up -d --build

docker ps
```

看到 `wildmail-stalwart` 和 `wildmail-panel` 两个容器状态都是 `Up` 即启动成功。

### 第 4 步：配置 HTTPS 反向代理并登录

- **生产环境强烈建议配置 HTTPS**：在 Nginx / Caddy / 1Panel / 宝塔 中，将你的网页域名反向代理到 `http://127.0.0.1:8080`，并正常透传 `X-Forwarded-For` 与 `X-Forwarded-Proto` 请求头（WildMail 会自动识别反代 HTTPS 并开启 `Secure` Cookie）。
- 浏览器打开你的网页域名，使用第 2 步填写的账号密码登录（若留空则自动进入网页初始化向导）。
- 如仅在内网或测试环境希望用 `http://<服务器IP>:8080` 直连，可将 `"127.0.0.1:8080:3000"` 改为 `"8080:3000"`（或 `"80:3000"`）后再执行 `docker compose up -d`。

### 日常维护与无损升级

```bash
cd /opt/wildmail

# 镜像模式：拉取最新镜像并无损升级（保留全部邮件、账号与证书）
docker compose pull && docker compose up -d

# 源码构建模式：拉取最新代码并重建面板容器
git pull && docker compose up -d --build

# 重启 / 停止服务（不会删除数据）
docker compose restart
docker compose down

# 查看面板 / 邮局日志
docker compose logs -f --tail 100 wildmail
docker compose logs -f --tail 100 stalwart
```

> ⚠️ 切勿执行 `docker compose down -v`，带 `-v` 会清空邮件、证书与配置数据卷。

---

## 核心特性

1. **双模式开箱部署 + 预设账号直登**：提供官方多架构预构建镜像（`linux/amd64` / `linux/arm64`）与源码一键构建两种方式；支持编排文件预设管理员账号密码直登，面板内随时绑定/关闭 TOTP 2FA。
2. **4 级递减权限体系（RBAC）与 SMTP 角色隔离**：
   - `系统管理员`（含面板账号与系统管理员邮箱，统一复用系统 2FA）→ 全部域名配置、安全设置、Cloudflare 与全局收发；
   - `普通管理员` → 查看全部域名、全域名收发、管理邮箱与特权用户、管理邀请码审批，不可见域名底层/CF/安全配置；
   - `特权用户` → 可收发所在域名的任意前缀与任意多级子域别名邮件，严格隔离兜底主邮箱直达私有邮件与他人独立邮箱；
   - `普通用户` → 仅可收发本人独立邮箱。
   - 联动 Stalwart 底层 SMTP `mustMatchSender` 规则，外部邮件客户端同样受角色发信隔离约束。
3. **邀请码与公开注册系统**：
   - 支持 **一级邀请码**（用户提交申请，管理员后台审批同意后开通）与 **二级邀请码**（自动发送 6 位邮箱验证码，验证通过自动开通并直登）；
   - 所有申请记录挂载在对应邀请码下方，邀请码支持归档停用但不可删除，便于完整审计追溯。
4. **完整全中文网页邮箱（桌面端 & 移动端适配）**：
   - 支持「全部域名」跨域汇总与单域名/单账号切换，收件、发件、**草稿保存与继续编辑（发送后自动清理）**、回复、**回复全部**、转发、**密送（Bcc）**；
   - 支持 **多选批量操作**（已读/未读/星标/移动/回收站/彻底删除）、**分页翻页**、**自定义文件夹（新建/重命名/删除）**、移动与误删还原、**查看原始邮件头与下载 `.eml`**、**分批增删附件列表**与 **个人发件签名**。
5. **任意前缀 + 任意多级子域全收全发 & Cloudflare 一键同步**：
   - 收信：`*@domain` 与 `*@*.domain` 自动汇入兜底主邮箱；发信自动使用主域密钥签发 RSA + Ed25519 双 DKIM 并归档至已发送；
   - 内置服务器发信环境体检（公网 IPv4、出站 25 端口、PTR 反向解析、黑名单检测），支持 Cloudflare API Token / Global Key 一键同步 DNS 与自动 Let's Encrypt TLS 证书。
6. **纵深安全防护**：
   - 登录、2FA、邀请码查询、注册发码与提交全链路滑动窗口限流防爆破/防轰炸；
   - 前端存储型 XSS 转义与 HTML 邮件预览严格 CSP + `no-referrer` 沙箱隔离；
   - 附件下载越权校验、RFC 5987 文件名清洗与可执行 MIME 降级；默认关闭 `/docs` 公开文档、全局安全响应头、改密/切换 2FA 自动吊销其他会话、数据库 `0600` 落盘权限。
7. **全生态 AI 接入（内置 MCP Server + 跨全域名 HTTP API + 通用 Skill）**：
   - **内置 Streamable HTTP MCP 服务端（`POST /mcp`）**：兼容 Antigravity、Claude Code、Cursor、Codex、n8n 等客户端，开箱提供 6 个邮件工具；
   - **跨全域名 REST API（`/api/v1/*`）**：支持 `Authorization: Bearer` 与 `X-API-Key` 鉴权、验证码轮询提取、Base64 附件与随机子域发信；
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
