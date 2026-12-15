#!/usr/bin/env bash
set -euo pipefail

# WildMail 交互式一键安装与升级脚本
# 用法：
#   方式 1（在线一键）：bash <(curl -fsSL https://raw.githubusercontent.com/HANLINGVABCN/wildmail/main/install.sh)
#   方式 2（克隆仓库后）：git clone https://github.com/HANLINGVABCN/wildmail.git /opt/wildmail && cd /opt/wildmail && bash install.sh

REPO_URL="https://github.com/HANLINGVABCN/wildmail.git"
IMAGE_REF="ghcr.io/hanlingvabcn/wildmail:latest"

RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
BLUE='\033[0;34m'
CYAN='\033[0;36m'
BOLD='\033[1m'
NC='\033[0m'

info()  { echo -e "${BLUE}[INFO]${NC} $*"; }
ok()    { echo -e "${GREEN}[OK]${NC} $*"; }
warn()  { echo -e "${YELLOW}[WARN]${NC} $*"; }
err()   { echo -e "${RED}[ERR]${NC} $*" >&2; }

# 兼容 curl ... | bash（stdin 为管道时从 /dev/tty 读取交互输入）
TTY_IN="/dev/tty"
if [ ! -r "$TTY_IN" ]; then
  TTY_IN="/dev/stdin"
fi

ask() {
  local prompt="$1"
  local default_val="${2:-}"
  local ans=""
  if [ -n "$default_val" ]; then
    printf "%b%s%b [%s]: " "$CYAN" "$prompt" "$NC" "$default_val" > /dev/tty 2>/dev/null || printf "%s [%s]: " "$prompt" "$default_val"
  else
    printf "%b%s%b: " "$CYAN" "$prompt" "$NC" > /dev/tty 2>/dev/null || printf "%s: " "$prompt"
  fi
  IFS= read -r ans < "$TTY_IN" || ans=""
  ans="${ans%$'\r'}"
  if [ -z "$ans" ]; then
    printf "%s" "$default_val"
  else
    printf "%s" "$ans"
  fi
}

ask_secret() {
  local prompt="$1"
  local ans=""
  printf "%b%s%b: " "$CYAN" "$prompt" "$NC" > /dev/tty 2>/dev/null || printf "%s: " "$prompt"
  IFS= read -rs ans < "$TTY_IN" || ans=""
  printf "\n" > /dev/tty 2>/dev/null || printf "\n"
  ans="${ans%$'\r'}"
  printf "%s" "$ans"
}

gen_rand() {
  local len="${1:-24}"
  local out=""
  if command -v openssl >/dev/null 2>&1; then
    out="$(openssl rand -base64 64 | tr -dc 'A-Za-z0-9')"
  else
    out="$(dd if=/dev/urandom bs=64 count=1 2>/dev/null | od -An -tx1 | tr -dc '0-9a-f')"
  fi
  printf "%s" "${out:0:$len}"
}

yaml_escape() {
  # Escape '$' for Docker Compose interpolation and single quotes for YAML single-quoted scalar
  local s="$1"
  s="${s//\$/\$\$}"
  s="${s//\'/\'\'}"
  printf "'%s'" "$s"
}

has_dotenv_var() {
  local dir="$1"
  local key="$2"
  [ -f "$dir/.env" ] && grep -qE "^[[:space:]]*${key}[[:space:]]*=[[:space:]]*[^[:space:]#]+" "$dir/.env" 2>/dev/null
}

extract_compose_env_val() {
  local file="$1"
  local key="$2"
  local raw=""
  [ -f "$file" ] || return 0
  raw="$(grep -E "^[[:space:]]*(-[[:space:]]*)?${key}[[:space:]]*[:=]" "$file" 2>/dev/null | head -n1 | sed -E "s/^[[:space:]]*(-[[:space:]]*)?${key}[[:space:]]*[:=][[:space:]]*//; s/[[:space:]]+$//" || true)"
  raw="${raw#\'}"
  raw="${raw%\'}"
  raw="${raw#\"}"
  raw="${raw%\"}"
  raw="${raw//\'\'/\'}"
  raw="${raw//\$\$/\$}"
  printf "%s" "$raw"
}

echo -e "${BOLD}${BLUE}"
echo "=============================================="
echo "   📮 WildMail 泛子域自建邮局 · 交互式安装向导"
echo "=============================================="
echo -e "${NC}"

if [ "$(id -u)" -ne 0 ]; then
  warn "当前非 root 用户，如安装 Docker 或写入 /opt 目录需要 sudo 权限。"
fi

# 1. 检测/安装 Docker
if ! command -v docker >/dev/null 2>&1; then
  ans_docker="$(ask '未检测到 Docker，是否立即自动安装？(y/n)' 'y')"
  if [[ "$ans_docker" =~ ^[Yy]$ ]]; then
    info "正在安装 Docker..."
    curl -fsSL https://get.docker.com | sh
    systemctl enable --now docker 2>/dev/null || true
    ok "Docker 安装完成"
  else
    err "请先安装 Docker 后再运行本脚本。"
    exit 1
  fi
fi

if ! docker compose version >/dev/null 2>&1; then
  err "当前 Docker 未包含 docker compose 插件，请升级 Docker 或安装 docker-compose-plugin。"
  exit 1
fi

# 2. 安装目录
DEFAULT_DIR="/opt/wildmail"
if [ -f "./app/Dockerfile" ] && [ -f "./docker-compose.yml" ]; then
  DEFAULT_DIR="$(pwd)"
fi
INSTALL_DIR="$(ask '1) 安装目录' "$DEFAULT_DIR")"
mkdir -p "$INSTALL_DIR"

# 如果目录已有 docker-compose.yml：
# - 若只是刚 git clone 下来的默认模板且尚未创建过容器，则按全新部署处理（生成全新随机内部密码）；
# - 若已部署过，则不直接覆盖，自动解析原有的镜像方式、监听方式、端口与内部通信密码作为默认值，
#   用户一路回车即可原样确认且不覆盖原文件；若修改了任一选项，则自动备份旧文件后再更新。
EXISTING_INTERNAL_PASS=""
IS_REPO_TEMPLATE="0"
HAS_EXISTING_COMPOSE="0"
EXISTING_DEPLOY_MODE=""
EXISTING_LISTEN_MODE=""
EXISTING_WEB_PORT=""

DEFAULT_DEPLOY_MODE="1"
DEFAULT_LISTEN_MODE="1"
DEFAULT_PORT="8080"

if [ -f "$INSTALL_DIR/docker-compose.yml" ]; then
  HAS_STALWART_CONTAINER="0"
  if docker ps -a --format '{{.Names}}' 2>/dev/null | grep -qx 'wildmail-stalwart'; then
    HAS_STALWART_CONTAINER="1"
  fi
  if grep -q 'wildmail-internal-admin-change-me' "$INSTALL_DIR/docker-compose.yml" 2>/dev/null; then
    IS_REPO_TEMPLATE="1"
  fi

  if [ "$IS_REPO_TEMPLATE" = "1" ] && [ "$HAS_STALWART_CONTAINER" = "0" ]; then
    info "检测到仓库默认模板 docker-compose.yml，将按本次向导输入生成专属配置与随机内部密码。"
  else
    HAS_EXISTING_COMPOSE="1"
    RAW_INTERNAL="$(grep -E 'STALWART_RECOVERY_ADMIN' "$INSTALL_DIR/docker-compose.yml" 2>/dev/null | head -n1 | sed -E "s/.*admin://; s/[[:space:]]+$//" || true)"
    RAW_INTERNAL="${RAW_INTERNAL%\'}"
    RAW_INTERNAL="${RAW_INTERNAL%\"}"
    RAW_INTERNAL="${RAW_INTERNAL//\'\'/\'}"
    RAW_INTERNAL="${RAW_INTERNAL//\$\$/\$}"
    EXISTING_INTERNAL_PASS="$RAW_INTERNAL"

    if grep -qE '^[[:space:]]*build:' "$INSTALL_DIR/docker-compose.yml" 2>/dev/null; then
      EXISTING_DEPLOY_MODE="2"
    else
      EXISTING_DEPLOY_MODE="1"
    fi
    DEFAULT_DEPLOY_MODE="$EXISTING_DEPLOY_MODE"

    RAW_PORT_LINE="$(grep -E '^[[:space:]]*-[[:space:]]*["'\'']?[^#]*:3000["'\'']?[[:space:]]*(#.*)?$' "$INSTALL_DIR/docker-compose.yml" 2>/dev/null | head -n1 || true)"
    PORT_SPEC="$(printf "%s" "$RAW_PORT_LINE" | sed -E "s/^[[:space:]]*-[[:space:]]*//; s/[[:space:]]*#.*$//; s/^[\"']//; s/[\"'][[:space:]]*$//")"
    if [[ "$PORT_SPEC" =~ ^127\.0\.0\.1:([0-9]+):3000$ ]]; then
      EXISTING_LISTEN_MODE="1"
      EXISTING_WEB_PORT="${BASH_REMATCH[1]}"
    elif [[ "$PORT_SPEC" =~ ^(0\.0\.0\.0:)?([0-9]+):3000$ ]]; then
      EXISTING_LISTEN_MODE="2"
      EXISTING_WEB_PORT="${BASH_REMATCH[2]}"
    fi
    [ -n "$EXISTING_LISTEN_MODE" ] && DEFAULT_LISTEN_MODE="$EXISTING_LISTEN_MODE"
    [ -n "$EXISTING_WEB_PORT" ] && DEFAULT_PORT="$EXISTING_WEB_PORT"

    info "检测到已有配置 $INSTALL_DIR/docker-compose.yml，已自动读取原配置作为默认值（一路回车即可原样确认且不覆盖原文件，输入新值可修改）："
    if [ "$DEFAULT_DEPLOY_MODE" = "2" ]; then
      echo "       - 当前镜像方式：2（拉取源码本地构建）"
    else
      echo "       - 当前镜像方式：1（官方预构建镜像）"
    fi
    if [ "$DEFAULT_LISTEN_MODE" = "2" ]; then
      echo "       - 当前监听方式：2（公网监听 0.0.0.0） · 端口：${DEFAULT_PORT}"
    else
      echo "       - 当前监听方式：1（仅本机监听 127.0.0.1） · 端口：${DEFAULT_PORT}"
    fi
  fi
fi

# 检测是否已部署过且存在管理员账号（用于第 3 步判断是否允许回车跳过）
HAS_EXISTING_ADMIN="0"
EXISTING_ADMIN_USER=""
if docker ps --format '{{.Names}}' 2>/dev/null | grep -qx 'wildmail-panel'; then
  EXISTING_ADMIN_USER="$(docker exec wildmail-panel python3 -c "import db; db.init_db(); print(db.get_setting('admin_username') or '')" 2>/dev/null | tr -d '\r\n' || true)"
  if [ -n "$EXISTING_ADMIN_USER" ]; then
    HAS_EXISTING_ADMIN="1"
  fi
fi
if [ "$HAS_EXISTING_ADMIN" = "0" ]; then
  PROJ_NAME="$(basename "$INSTALL_DIR" | tr '[:upper:]' '[:lower:]' | tr -cd 'a-z0-9_-')"
  if docker ps -a --format '{{.Names}}' 2>/dev/null | grep -qx 'wildmail-panel' \
     || docker volume ls --format '{{.Name}}' 2>/dev/null | grep -qx "${PROJ_NAME}_panel-data"; then
    HAS_EXISTING_ADMIN="1"
  fi
  if [ -f "$INSTALL_DIR/docker-compose.yml" ] && [ "$IS_REPO_TEMPLATE" = "0" ]; then
    CFG_USER="$(grep -E 'WILDMAIL_ADMIN_USER' "$INSTALL_DIR/docker-compose.yml" 2>/dev/null | head -n1 | sed -E "s/.*WILDMAIL_ADMIN_USER[:=][[:space:]]*//; s/^['\"]//; s/['\"[:space:]]+$//" || true)"
    if [ -n "$CFG_USER" ]; then
      EXISTING_ADMIN_USER="${EXISTING_ADMIN_USER:-$CFG_USER}"
      HAS_EXISTING_ADMIN="1"
    fi
  fi
fi

# 3. 部署方式
echo ""
echo "2) 选择面板镜像方式："
echo "   1) 使用官方预构建镜像（推荐，最快：${IMAGE_REF}）"
echo "   2) 拉取源码本地构建（适合二次开发或自定义修改）"
DEPLOY_MODE="$(ask '请输入选项 (1 或 2)' "$DEFAULT_DEPLOY_MODE")"

if [ "$DEPLOY_MODE" = "2" ]; then
  if ! command -v git >/dev/null 2>&1; then
    err "选择源码构建需要先安装 git（apt install -y git / yum install -y git）。"
    exit 1
  fi
  if [ ! -f "$INSTALL_DIR/app/Dockerfile" ]; then
    if [ -d "$INSTALL_DIR/.git" ]; then
      info "更新已有仓库..."
      git -C "$INSTALL_DIR" pull --ff-only
    else
      if [ -n "$(ls -A "$INSTALL_DIR" 2>/dev/null || true)" ]; then
        TMP_CLONE="$(mktemp -d)"
        git clone --depth 1 "$REPO_URL" "$TMP_CLONE"
        # Preserve existing docker-compose.yml (and its secrets/keys) until user confirms update
        if [ -f "$INSTALL_DIR/docker-compose.yml" ]; then
          rm -f "$TMP_CLONE/docker-compose.yml"
        fi
        cp -rf "$TMP_CLONE"/. "$INSTALL_DIR"/
        rm -rf "$TMP_CLONE"
      else
        git clone --depth 1 "$REPO_URL" "$INSTALL_DIR"
      fi
    fi
  fi
fi

# 4. 网页管理员账号与密码（网页端初始化已关闭，全新部署必须在此时设置；已部署过则允许回车跳过）
echo ""
ADMIN_USER=""
ADMIN_PASS=""
AUTO_GEN_PASS="0"
SKIP_ADMIN_SETUP="0"
RESET_EXISTING_ADMIN="0"

if [ "$HAS_EXISTING_ADMIN" = "1" ]; then
  if [ -n "$EXISTING_ADMIN_USER" ]; then
    info "3) 检测到已部署过 WildMail，且已存在管理员账号（${EXISTING_ADMIN_USER}）"
  else
    info "3) 检测到已部署过 WildMail，且已存在管理员账号与密码"
  fi
  ADMIN_USER="$(ask '直接回车跳过并保留原有账号密码（如需重置请输入新管理员账号）' '')"
  if [ -z "$ADMIN_USER" ]; then
    SKIP_ADMIN_SETUP="1"
    ok "已跳过管理员账号设置，保留原有账号密码"
  else
    while [ "${#ADMIN_USER}" -lt 2 ]; do
      warn "账号至少需要 2 位字符"
      ADMIN_USER="$(ask '请重新输入新管理员账号（直接回车跳过保留原账号）' '')"
      if [ -z "$ADMIN_USER" ]; then
        SKIP_ADMIN_SETUP="1"
        ok "已跳过管理员账号设置，保留原有账号密码"
        break
      fi
    done
    if [ "$SKIP_ADMIN_SETUP" = "0" ]; then
      RESET_EXISTING_ADMIN="1"
      while true; do
        ADMIN_PASS="$(ask_secret '新管理员密码（至少 6 位，直接回车自动生成 16 位强密码）')"
        if [ -z "$ADMIN_PASS" ]; then
          ADMIN_PASS="$(gen_rand 16)"
          AUTO_GEN_PASS="1"
          ok "已自动生成 16 位高强度管理员密码"
          break
        elif [ "${#ADMIN_PASS}" -lt 6 ]; then
          warn "密码至少需要 6 位，请重新输入"
        else
          break
        fi
      done
    fi
  fi
else
  info "3) 设置网页管理面板管理员账号与密码（必填，网页端初始化已关闭）"
  while true; do
    ADMIN_USER="$(ask '管理员账号（至少 2 位，必填）' '')"
    if [ "${#ADMIN_USER}" -ge 2 ]; then
      break
    fi
    warn "管理员账号必填且至少需要 2 位字符，请重新输入"
  done
  while true; do
    ADMIN_PASS="$(ask_secret '管理员密码（至少 6 位，直接回车自动生成 16 位强密码）')"
    if [ -z "$ADMIN_PASS" ]; then
      ADMIN_PASS="$(gen_rand 16)"
      AUTO_GEN_PASS="1"
      ok "已自动生成 16 位高强度管理员密码"
      break
    elif [ "${#ADMIN_PASS}" -lt 6 ]; then
      warn "密码至少需要 6 位，请重新输入"
    else
      break
    fi
  done
fi

# 5. 网页访问方式与端口
echo ""
echo "4) 选择网页管理面板监听方式："
echo "   1) 仅本机监听 127.0.0.1（推荐，配合 Nginx / Caddy / 1Panel / 宝塔反代并开启 HTTPS）"
echo "   2) 公网监听 0.0.0.0（允许公网 IP 直接访问，适合测试或无反代环境）"
LISTEN_MODE="$(ask '请输入选项 (1 或 2)' "$DEFAULT_LISTEN_MODE")"

while true; do
  WEB_PORT="$(ask '请输入网页访问端口 (1-65535)' "$DEFAULT_PORT")"
  if [[ "$WEB_PORT" =~ ^[0-9]+$ ]] && [ "$WEB_PORT" -ge 1 ] && [ "$WEB_PORT" -le 65535 ]; then
    break
  fi
  warn "端口格式无效，请输入 1~65535 之间的数字"
done

if [ "$LISTEN_MODE" = "2" ]; then
  PORT_BIND="0.0.0.0:${WEB_PORT}:3000"
else
  PORT_BIND="127.0.0.1:${WEB_PORT}:3000"
fi

# 6. 内部 Stalwart 通信密码 & 保留 .env / 自定义环境变量（防止重写丢掉 WILDMAIL_SECRET_KEY 或误转义 ${STALWART_ADMIN_PASS}）
USE_DOTENV_STALWART_PASS="0"
if has_dotenv_var "$INSTALL_DIR" "STALWART_ADMIN_PASS"; then
  USE_DOTENV_STALWART_PASS="1"
fi

if [ "$USE_DOTENV_STALWART_PASS" = "1" ]; then
  INTERNAL_PASS=""
elif [ -n "$EXISTING_INTERNAL_PASS" ]; then
  INTERNAL_PASS="$EXISTING_INTERNAL_PASS"
else
  INTERNAL_PASS="$(gen_rand 28)"
fi

PRESERVED_ENV_NAMES=()
EXTRA_ENV_LINES=""
for EXTRA_KEY in WILDMAIL_SECRET_KEY PUBLIC_IP WILDMAIL_ENABLE_DOCS WILDMAIL_DISABLE_IP_BAN; do
  if has_dotenv_var "$INSTALL_DIR" "$EXTRA_KEY"; then
    EXTRA_ENV_LINES="${EXTRA_ENV_LINES}      ${EXTRA_KEY}: \"\${${EXTRA_KEY}}\""$'\n'
    PRESERVED_ENV_NAMES+=("${EXTRA_KEY}(.env)")
  elif [ "$HAS_EXISTING_COMPOSE" = "1" ]; then
    INLINE_VAL="$(extract_compose_env_val "$INSTALL_DIR/docker-compose.yml" "$EXTRA_KEY")"
    if [ -n "$INLINE_VAL" ] && [[ "$INLINE_VAL" != \$* ]]; then
      EXTRA_ENV_LINES="${EXTRA_ENV_LINES}      ${EXTRA_KEY}: $(yaml_escape "$INLINE_VAL")"$'\n'
      PRESERVED_ENV_NAMES+=("${EXTRA_KEY}")
    fi
  fi
done
if [ "$USE_DOTENV_STALWART_PASS" = "1" ]; then
  PRESERVED_ENV_NAMES=("STALWART_ADMIN_PASS(.env)" "${PRESERVED_ENV_NAMES[@]}")
fi
if [ "${#PRESERVED_ENV_NAMES[@]}" -gt 0 ]; then
  info "已自动保留原有密钥与扩展变量：${PRESERVED_ENV_NAMES[*]}"
fi

# 7. 判断是否需要写入/更新 docker-compose.yml（已有配置且无变更时绝不覆盖原文件）
NEED_WRITE_COMPOSE="1"
if [ "$HAS_EXISTING_COMPOSE" = "1" ] \
   && [ "$DEPLOY_MODE" = "$EXISTING_DEPLOY_MODE" ] \
   && [ "$LISTEN_MODE" = "$EXISTING_LISTEN_MODE" ] \
   && [ "$WEB_PORT" = "$EXISTING_WEB_PORT" ]; then
  NEED_WRITE_COMPOSE="0"
  ok "配置与现有 $INSTALL_DIR/docker-compose.yml 完全一致，保留原文件不覆盖。"
elif [ "$HAS_EXISTING_COMPOSE" = "1" ]; then
  echo ""
  info "检测到您修改了配置项："
  [ "$DEPLOY_MODE" != "$EXISTING_DEPLOY_MODE" ] && echo "  - 镜像方式：${EXISTING_DEPLOY_MODE} -> ${DEPLOY_MODE}"
  [ "$LISTEN_MODE" != "$EXISTING_LISTEN_MODE" ] && echo "  - 监听方式：${EXISTING_LISTEN_MODE} -> ${LISTEN_MODE}"
  [ "$WEB_PORT" != "$EXISTING_WEB_PORT" ] && echo "  - 网页端口：${EXISTING_WEB_PORT} -> ${WEB_PORT}"
  ans_confirm="$(ask '确认按以上新配置更新 docker-compose.yml（旧文件将自动备份）并重启服务？(y/n)' 'y')"
  if [[ ! "$ans_confirm" =~ ^[Yy]$ ]]; then
    warn "已取消修改，原 docker-compose.yml 未做任何改动。"
    exit 0
  fi
  BACKUP_COMPOSE="$INSTALL_DIR/docker-compose.yml.bak.$(date +%Y%m%d-%H%M%S)"
  cp -a "$INSTALL_DIR/docker-compose.yml" "$BACKUP_COMPOSE"
  chmod 600 "$BACKUP_COMPOSE"
  ok "已自动备份旧配置至：$BACKUP_COMPOSE"
fi

if [ "$NEED_WRITE_COMPOSE" = "1" ]; then
  IMAGE_BLOCK="    image: ${IMAGE_REF}"
  if [ "$DEPLOY_MODE" = "2" ]; then
    IMAGE_BLOCK="    build: ./app"
  fi

  ENV_ADMIN_USER="      WILDMAIL_ADMIN_USER: $(yaml_escape "$ADMIN_USER")"
  ENV_ADMIN_PASS="      WILDMAIL_ADMIN_PASS: $(yaml_escape "$ADMIN_PASS")"
  if [ "$USE_DOTENV_STALWART_PASS" = "1" ]; then
    ENV_STALWART_PASS='      STALWART_ADMIN_PASS: "${STALWART_ADMIN_PASS}"'
    ENV_RECOVERY='      STALWART_RECOVERY_ADMIN: "admin:${STALWART_ADMIN_PASS}"'
  else
    ENV_STALWART_PASS="      STALWART_ADMIN_PASS: $(yaml_escape "$INTERNAL_PASS")"
    ENV_RECOVERY="      STALWART_RECOVERY_ADMIN: $(yaml_escape "admin:${INTERNAL_PASS}")"
  fi

  (
    umask 077
    cat > "$INSTALL_DIR/docker-compose.yml" <<EOF
services:
  unbound:
    image: klutchell/unbound:latest
    container_name: wildmail-unbound
    restart: unless-stopped
    networks:
      - wildmail-net

  stalwart:
    image: stalwartlabs/stalwart:latest
    container_name: wildmail-stalwart
    restart: unless-stopped
    depends_on:
      - unbound
    environment:
${ENV_RECOVERY}
    ports:
      - "25:25"
      - "465:465"
      - "587:587"
      - "143:143"
      - "993:993"
      - "127.0.0.1:4190:4190"
    volumes:
      - stalwart-etc:/etc/stalwart
      - stalwart-var:/var/lib/stalwart
    networks:
      - wildmail-net

  wildmail:
${IMAGE_BLOCK}
    container_name: wildmail-panel
    restart: unless-stopped
    depends_on:
      - stalwart
      - unbound
    environment:
${ENV_ADMIN_USER}
${ENV_ADMIN_PASS}
${ENV_STALWART_PASS}
${EXTRA_ENV_LINES%$'\n'}
    ports:
      - "${PORT_BIND}"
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
EOF
  )
  chmod 600 "$INSTALL_DIR/docker-compose.yml"
  ok "已写入配置文件：$INSTALL_DIR/docker-compose.yml（权限 600）"
fi

# 8. 拉取/构建并启动
cd "$INSTALL_DIR"
if [ "$DEPLOY_MODE" = "2" ]; then
  info "正在从源码构建并启动容器..."
  docker compose up -d --build
else
  info "正在拉取官方镜像并启动容器..."
  docker compose pull && docker compose up -d
fi

# 若是在已部署环境中用户显式输入了新管理员账号密码，立即同步写入面板数据库（不留 WILDMAIL_ADMIN_RESET 常驻）
if [ "$RESET_EXISTING_ADMIN" = "1" ] && [ -n "$ADMIN_USER" ] && [ -n "$ADMIN_PASS" ]; then
  info "正在重置已有部署的管理员账号与密码..."
  RESET_OK="0"
  for _ in 1 2 3 4 5; do
    if docker exec -e WM_NEW_USER="$ADMIN_USER" -e WM_NEW_PASS="$ADMIN_PASS" wildmail-panel python3 -c \
      "import os, db; db.init_db(); db.set_setting('admin_username', os.environ['WM_NEW_USER']); db.set_setting('admin_password_hash', db.hash_password(os.environ['WM_NEW_PASS']))" 2>/dev/null; then
      RESET_OK="1"
      break
    fi
    sleep 2
  done
  if [ "$RESET_OK" = "1" ]; then
    ok "已将管理员账号密码更新为新设置的值"
  else
    warn "未能自动写入新密码，请检查 wildmail-panel 容器日志"
  fi
fi

echo ""
docker ps --filter "name=wildmail-" --format 'table {{.Names}}\t{{.Status}}\t{{.Ports}}'

echo ""
echo -e "${BOLD}${GREEN}=============================================="
echo "   ✅ WildMail 部署完成！"
echo "==============================================${NC}"
echo "  安装目录：${INSTALL_DIR}"
if [ "$LISTEN_MODE" = "2" ]; then
  PUB_IP="$(curl -4 -fsSL --max-time 4 https://api.ipify.org 2>/dev/null || echo '<你的服务器IP>')"
  echo "  监听地址：0.0.0.0:${WEB_PORT}"
  echo "  访问地址：http://${PUB_IP}:${WEB_PORT}"
  echo "  安全提示：生产环境建议在面板前挂载 HTTPS 反向代理"
else
  echo "  监听地址：127.0.0.1:${WEB_PORT}"
  echo "  下一步  ：在 Nginx / Caddy / 1Panel / 宝塔 中将域名反代到 http://127.0.0.1:${WEB_PORT} 并开启 HTTPS"
fi
if [ "$SKIP_ADMIN_SETUP" = "1" ]; then
  if [ -n "$EXISTING_ADMIN_USER" ]; then
    echo "  管理账号：${EXISTING_ADMIN_USER}（已保留原有账号密码）"
  else
    echo "  管理账号：已保留原有管理员账号与密码"
  fi
else
  echo "  管理账号：${ADMIN_USER}"
  if [ "$AUTO_GEN_PASS" = "1" ]; then
    echo "  初始密码：${ADMIN_PASS}  （请立即妥善保存）"
  else
    echo "  管理密码：（您刚才自行设置的密码）"
  fi
fi
echo ""
echo "  常用命令："
if [ "$DEPLOY_MODE" = "2" ]; then
  echo "    升级更新：cd ${INSTALL_DIR} && git pull && docker compose up -d --build"
else
  echo "    升级更新：cd ${INSTALL_DIR} && docker compose pull && docker compose up -d"
fi
echo "    查看日志：cd ${INSTALL_DIR} && docker compose logs -f --tail 100 wildmail"
echo "=============================================="
