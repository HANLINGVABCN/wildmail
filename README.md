# WildMail — 全中文开箱即用泛子域自建邮局

基于 **Stalwart Mail Server v1.x**（后台邮件引擎）+ **WildMail 全中文管理面板与泛子域网页邮箱**，仅需 **2 个容器**（常驻内存约 250MB），开箱即用，无需额外补丁脚本。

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
6. **全中文网页邮箱（桌面端 & 安卓移动端适配）+ HTTP API**：
   - 支持「全部域名」跨域汇总查看与单域名即时切换；
   - 发件人结构化控件（手填前缀 + 可选子域 + 固定已添加域名后缀下拉 + 一键随机生成）；
   - 回复自动拆解并锁定原收件子域地址；
   - 提供 Bearer Token 鉴权 HTTP API（`/api/v1/mail/send`、`/api/v1/mail/messages`），便于自动化与 AI Agent 调用。

## 快速部署

```bash
# 1. 复制环境变量模板并修改密码与密钥
cp .env.example .env

# 2. 启动 2 容器服务
docker compose up -d --build
```

启动后浏览器访问 `http://<服务器IP>` 完成中文初始化向导。

## 部署注意事项

- **25 端口**：确保 VPS 放行入站与出站 `25` 端口（外网收发信必需），同时放行 `80 / 465 / 587 / 993` 端口且无其他邮局或 Web 服务冲突。
- **Cloudflare 灰云**：`mail.<域名>` 的 A 记录必须保持 **仅 DNS（灰云）**，勿开橙云代理。
- **PTR 反向解析**：在 VPS 后台将 IPv4 的 rDNS 设为邮局主机名（如 `mail.yourdomain.com`）以提升外网投递送达率。
- **内存与 Swap**：1GB 及以下内存服务器建议配置 1–2GB Swap。
- **数据备份**：邮件、证书与配置持久化在 Docker 命名卷 `stalwart-etc`、`stalwart-var`、`panel-data` 中，升级请使用 `docker compose up -d --build`，**切勿执行 `docker compose down -v`**。
