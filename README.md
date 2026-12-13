# WildMail — 全中文开箱即用泛子域自建邮局

基于 **Stalwart Mail Server v1.x** + **内置纯内网 Unbound 递归 DNS（保障 Spamhaus/DBL/URIBL 反垃圾黑名单不被公共 DNS 限流）** + **WildMail 全中文管理面板、泛子域网页邮箱、4 级权限与邀请码注册系统、跨全域名 HTTP API 与内置 MCP 服务端**，仅需 **3 个轻量容器**（总常驻内存约 265MB），支持 **交互式一键部署**、**GHCR 官方多架构镜像（`amd64` / `arm64`）** 与 **源码本地构建**。

---

## 快速部署

### 方法一：交互式一键安装（推荐，自动引导填账号、密码与端口）

直接执行下面一条命令，脚本会自动检测/安装 Docker，并依次通过交互式提问引导你配置 **安装目录、镜像/源码模式、管理员账号与密码（全新部署必填，支持自动生成 16 位强密码；检测到已部署则提示回车跳过保留原账号）、网页端口与监听方式（`127.0.0.1` 反代 / `0.0.0.0` 公网直连）**，同时自动生成随机内部通信密钥并启动服务：

```bash
bash <(curl -fsSL https://raw.githubusercontent.com/HANLINGVABCN/wildmail/main/install.sh)
```

如果你习惯先拉取仓库到本地再运行，也可以：

```bash
git clone https://github.com/HANLINGVABCN/wildmail.git /opt/wildmail
cd /opt/wildmail
bash install.sh
```

---

### 方法二：手动拉取 / 手动编写 `docker-compose.yml`

#### 1. 安装 Docker（已安装可跳过）

```bash
curl -fsSL https://get.docker.com | sh
systemctl enable --now docker
```

#### 2. 拉取项目（或新建目录）并编辑 `docker-compose.yml`

```bash
git clone https://github.com/HANLINGVABCN/wildmail.git /opt/wildmail
cd /opt/wildmail
nano docker-compose.yml
```

> 说明：出于安全考虑，WildMail **已关闭网页端初始化管理员功能**，全新部署必须通过方法一脚本或在 `docker-compose.yml` 中设置 `WILDMAIL_ADMIN_USER`（至少 2 位）与 `WILDMAIL_ADMIN_PASS`（至少 6 位）；网页端口默认为 `127.0.0.1:8080:3000`（仅本机监听供反代）。如果不想拉代码，也可以直接 `mkdir -p /opt/wildmail && cd /opt/wildmail && nano docker-compose.yml` 粘贴下方内容：

```yaml
services:
  unbound:
    image: klutchell/unbound:latest
    container_name: wildmail-unbound
    restart: unless-stopped
    # 纯内网本地递归 DNS（不暴露宿主机 53 端口），供 Stalwart 实时查询 Spamhaus/DBL/URIBL
    networks:
      - wildmail-net

  stalwart:
    image: stalwartlabs/stalwart:latest
    container_name: wildmail-stalwart
    restart: unless-stopped
    depends_on:
      - unbound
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
    # 如需直接从本地源码构建，注释上面 image 一行并取消下面 build 注释：
    # build: ./app
    container_name: wildmail-panel
    restart: unless-stopped
    depends_on:
      - stalwart
      - unbound
    environment:
      - WILDMAIL_ADMIN_USER=admin                    # 首次部署必填：网页管理员账号（至少 2 位）
      - WILDMAIL_ADMIN_PASS=change-me-strong-pass    # 首次部署必填：网页管理员密码（至少 6 位）
      # 生产环境建议修改内部密码（需与上方 STALWART_RECOVERY_ADMIN 冒号后一致）：
      # - STALWART_ADMIN_PASS=你的随机强密码
    ports:
      - "127.0.0.1:8080:3000"     # 仅本机监听 127.0.0.1 供 HTTPS 反代；如需公网 0.0.0.0 直连改成 "0.0.0.0:8080:3000"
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

保存退出（`nano` 按 `Ctrl + O` → 回车 → `Ctrl + X`），然后启动：

```bash
# 使用官方预构建镜像启动（默认）
docker compose pull && docker compose up -d

# 如改成了 build: ./app（源码构建），请用：
# docker compose up -d --build

docker ps
```

> 需要自定义加密主密钥、多 IP 绑定、开启 `/docs`、重置管理员密码或紧急关闭 2FA，请查看 👉 **[完整环境变量与高级配置说明](docs/ENV_REFERENCE.md)**。

---

### 访问面板与 HTTPS 反向代理

- **生产环境强烈建议配置 HTTPS**：在 Nginx / Caddy / 1Panel / 宝塔 中将网页域名反代到 `http://127.0.0.1:<你设置的端口>`（默认 `8080`），并透传 `X-Forwarded-For` 与 `X-Forwarded-Proto` 请求头（WildMail 会自动识别反代 HTTPS 并开启 `Secure` Cookie）。
- 浏览器打开你的网页域名，使用部署时设置的管理员账号与密码登录；登录后可在 **「设置与安全」** 中绑定 TOTP 2FA 二次验证。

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

1. **交互式一键部署 + 双模式支持**：提供 [install.sh](install.sh) 交互式安装向导（自动生成强随机内部密钥），同时支持官方多架构预构建镜像（`linux/amd64` / `linux/arm64`）与本地源码构建。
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
6. **纵深安全防护与可自定义 IP 防火墙**：
   - 内置 **IP 访问与安全日志 + 可自定义规则的自动封禁引擎 + 黑/白名单（支持单 IP 与 CIDR 网段）**：可自定义登录爆破、2FA 爆破、API/MCP 未授权、404 敏感路径扫描、高频 429 限流、单 IP CC 洪水及指定路径匹配规则（自由设置时间窗、阈值与封禁时长/永久封禁），内置防误封当前管理 IP、白名单优先与 `WILDMAIL_DISABLE_IP_BAN=true` 紧急解锁通道；
   - 关闭网页端初始化建号入口（部署期必填管理员账号密码），登录、2FA、邀请码查询、注册发码与提交全链路滑动窗口限流防爆破/防轰炸；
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

## 许可证

本项目代码采用 [MIT License](LICENSE) 开源。所集成部署的 Stalwart Mail Server 与 Unbound 等第三方组件各自遵循其上游开源许可证。

