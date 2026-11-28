# WildMail — 全中文开箱即用泛子域自建邮局

基于 **Stalwart Mail Server v1.x**（后台邮件引擎）+ **WildMail 全中文管理面板、泛子域网页邮箱、跨全域名 HTTP API 与内置 MCP 服务端**，仅需 **2 个容器**（常驻内存约 250MB），开箱即用，无需额外补丁脚本。

## 核心特性

1. **首次初始化向导 + 2FA 二次验证**：部署后打开网页即可创建管理员账号密码并扫码绑定 TOTP 2FA。
2. **服务器发信环境自动体检**：一键检测公网 IPv4、出站 25 端口、PTR 反向解析与常见黑名单。
3. **单域名独立管理 + Cloudflare 一键同步 & 并发检测**：
   - 域名列表一域一行，点选进入单域名管理页（收发规则与转发 / 完整 DNS 记录与检测 / TLS 证书 / 该域邮箱账号）；
   - 支持 Cloudflare API Token（推荐）与 Global API Key，自动写入全部必需记录（`A` 灰云、`MX`、`* MX`、`SPF`、`* SPF`、RSA + Ed25519 双 `DKIM`、`DMARC`），支持并发秒级验证。
4. **任意前缀 + 任意多级子域全收全发**：
   - 收信：`*@domain` 与 `*@*.domain` 全部自动汇入兜底主邮箱；
   - 发信：任意前缀与任意多级子域自由发信，自动使用主域密钥签发 DKIM 并归档至已发送；
   - 转发：支持按域名或按账号设置 Sieve 自动转发至外部邮箱（可选保留本地副本）。
5. **自动 Let's Encrypt TLS 证书**：面板内一键申请与自动续期，覆盖 SMTPS (465)、Submission (587)、IMAPS (993)、IMAP (143)。
6. **全中文网页邮箱（桌面端 & 安卓移动端适配）**：
   - 桌面端与安卓端统一暗色侧边栏，支持「全部域名」跨域汇总与单域名即时切换；
   - 发件人结构化控件（手填前缀 + 可选子域 + 固定已添加域名后缀下拉 + 一键随机生成）；
   - 回复自动拆解并锁定原收件子域地址。
7. **全生态 AI 接入（内置 MCP Server + 跨全域名 HTTP API + 通用 Skill）**：
   - **内置 Streamable HTTP MCP 服务端（`POST /mcp`）**：Antigravity / Claude Code / Cursor / Codex / n8n 直接配置 URL 与 Bearer Token 即可使用 6 个邮件工具，无需额外容器；
   - **跨全域名 REST API（`/api/v1/*` & `/docs`）**：所有查信/读信/操作/验证码提取接口默认覆盖**全部已托管域名**（绝不仅限首个主邮箱），同时支持 `Authorization: Bearer` 与 `X-API-Key` 鉴权、一键提取验证码（支持轮询等待）、JSON Base64 附件及随机发件地址生成；
   - **通用 Agent Skill**：仓库内自带 `integrations/wildmail-skill/`（含 `SKILL.md` 与零依赖 `wildmail_cli.py`）。

## 快速部署

```bash
# 1. 复制环境变量模板并修改密码与密钥
cp .env.example .env

# 2. 启动 2 容器服务
docker compose up -d --build
```

启动后浏览器访问 `http://<服务器IP>` 完成中文初始化向导。

## AI / MCP 接入示例

在面板 **「设置与安全」** 生成 API Token 后，直接在 MCP 客户端配置：

```json
{
  "mcpServers": {
    "wildmail": {
      "url": "http://<你的服务器IP>/mcp",
      "headers": {
        "Authorization": "Bearer <你的API_TOKEN>"
      }
    }
  }
}
```

或使用通用 Skill（`integrations/wildmail-skill/`）：

```bash
export WILDMAIL_URL="http://<你的服务器IP>"
export WILDMAIL_TOKEN="<你的API_TOKEN>"
python integrations/wildmail-skill/scripts/wildmail_cli.py code --wait 30
```

## 部署注意事项

- **25 端口**：确保 VPS 放行入站与出站 `25` 端口（外网收发信必需），同时放行 `80 / 465 / 587 / 993` 端口且无其他邮局或 Web 服务冲突。
- **Cloudflare 灰云**：`mail.<域名>` 的 A 记录必须保持 **仅 DNS（灰云）**，勿开橙云代理。
- **PTR 反向解析**：在 VPS 后台将 IPv4 的 rDNS 设为邮局主机名（如 `mail.yourdomain.com`）以提升外网投递送达率。
- **内存与 Swap**：1GB 及以下内存服务器建议配置 1–2GB Swap。
- **数据备份**：邮件、证书与配置持久化在 Docker 命名卷 `stalwart-etc`、`stalwart-var`、`panel-data` 中，升级请使用 `docker compose up -d --build`，**切勿执行 `docker compose down -v`**。
