#!/usr/bin/env bash
set -euo pipefail

# WildMail 全自动一键部署脚本
# 运行后会依次询问：网页登录账号、登录密码、网页端端口，填完自动部署，打开浏览器直接登录。

REPO="${WILDMAIL_REPO:-HANLINGVABCN/wildmail}"
BRANCH="${WILDMAIL_BRANCH:-main}"
INSTALL_DIR="${WILDMAIL_DIR:-/opt/wildmail}"
DIR_EXPLICIT=0
ADMIN_USER="${WILDMAIL_USER:-}"
ADMIN_PASS="${WILDMAIL_PASS:-}"
WEB_PORT="${WILDMAIL_PORT:-}"
USER_SET=0
PASS_SET=0
PORT_SET=0
[[ -n "$ADMIN_USER" ]] && USER_SET=1
[[ -n "$ADMIN_PASS" ]] && PASS_SET=1
[[ -n "$WEB_PORT" ]] && PORT_SET=1

GH_TOKEN="${GH_TOKEN:-${GITHUB_TOKEN:-}}"
PUBLIC_IP="${PUBLIC_IP:-}"
RESET_PASS=0
DISABLE_2FA=0
USE_WIZARD=0

usage() {
  cat <<'EOF'
WildMail 一键部署脚本

直接运行（推荐，运行后会依次询问账号、密码、网页端口）:
  bash install.sh

可选参数（传了就不问对应项）:
  -u, --user <账号>       网页登录管理员账号（默认: admin）
  -p, --pass <密码>       网页登录管理员密码（至少 6 位；回车则自动生成）
  -P, --port <端口>       网页管理面板端口（默认: 80）
  -t, --token <Token>     GitHub Token（从私人仓库拉取代码时需要）
  -d, --dir <目录>        安装目录（默认: /opt/wildmail）
      --reset-pass        已有服务器上强制用新账号密码覆盖旧管理员
      --disable-2fa       紧急关闭管理员 2FA 二次验证
      --wizard            跳过自动建号，改用网页初始化向导
  -h, --help              显示帮助
EOF
}

log()  { printf '\033[1;34m[WildMail]\033[0m %s\n' "$*"; }
ok()   { printf '\033[1;32m[  成功  ]\033[0m %s\n' "$*"; }
warn() { printf '\033[1;33m[  提示  ]\033[0m %s\n' "$*"; }
err()  { printf '\033[1;31m[  错误  ]\033[0m %s\n' "$*" >&2; exit 1; }

while [[ $# -gt 0 ]]; do
  case "$1" in
    -u|--user)             ADMIN_USER="${2:-}"; USER_SET=1; shift 2 ;;
    --user=*)              ADMIN_USER="${1#*=}"; USER_SET=1; shift ;;
    -p|--pass|--password)  ADMIN_PASS="${2:-}"; PASS_SET=1; shift 2 ;;
    --pass=*|--password=*) ADMIN_PASS="${1#*=}"; PASS_SET=1; shift ;;
    -P|--port)             WEB_PORT="${2:-}"; PORT_SET=1; shift 2 ;;
    --port=*)              WEB_PORT="${1#*=}"; PORT_SET=1; shift ;;
    -t|--token)            GH_TOKEN="${2:-}"; shift 2 ;;
    --token=*)             GH_TOKEN="${1#*=}"; shift ;;
    -d|--dir)              INSTALL_DIR="${2:-}"; DIR_EXPLICIT=1; shift 2 ;;
    --dir=*)               INSTALL_DIR="${1#*=}"; DIR_EXPLICIT=1; shift ;;
    --repo)                REPO="${2:-}"; shift 2 ;;
    --repo=*)              REPO="${1#*=}"; shift ;;
    --branch)              BRANCH="${2:-}"; shift 2 ;;
    --branch=*)            BRANCH="${1#*=}"; shift ;;
    --ip)                  PUBLIC_IP="${2:-}"; shift 2 ;;
    --ip=*)                PUBLIC_IP="${1#*=}"; shift ;;
    --reset-pass)          RESET_PASS=1; shift ;;
    --disable-2fa)         DISABLE_2FA=1; shift ;;
    --wizard)              USE_WIZARD=1; shift ;;
    -h|--help)             usage; exit 0 ;;
    *)                     err "未知参数: $1（使用 --help 查看用法）" ;;
  esac
done

if [[ "$(id -u)" -ne 0 ]]; then
  err "请使用 root 权限运行（例如在命令前加 sudo）"
fi

# 支持 curl | bash 场景下从 /dev/tty 交互式读取输入
HAS_TTY=0
if [[ -r /dev/tty && -w /dev/tty ]]; then
  HAS_TTY=1
fi

gen_random_pass() {
  if command -v openssl >/dev/null 2>&1; then
    openssl rand -base64 12 | tr -dc 'A-Za-z0-9' | head -c 12
  else
    tr -dc 'A-Za-z0-9' </dev/urandom | head -c 12
  fi
}

AUTO_GEN_PASS=0
if [[ "$USE_WIZARD" -eq 0 && "$HAS_TTY" -eq 1 && ( "$USER_SET" -eq 0 || "$PASS_SET" -eq 0 || "$PORT_SET" -eq 0 ) ]]; then
  echo ""
  echo "============================================================"
  echo "  WildMail 一键部署配置（直接回车使用括号里的默认值）"
  echo "============================================================"

  if [[ "$USER_SET" -eq 0 ]]; then
    while true; do
      read -r -p "1. 网页登录账号 [默认 admin]: " INPUT_USER </dev/tty
      ADMIN_USER="${INPUT_USER:-admin}"
      if [[ ${#ADMIN_USER} -ge 2 ]]; then
        break
      fi
      warn "账号至少需要 2 位，请重新输入。"
    done
  fi

  if [[ "$PASS_SET" -eq 0 ]]; then
    while true; do
      read -r -p "2. 网页登录密码 [至少6位，直接回车自动生成]: " INPUT_PASS </dev/tty
      if [[ -z "$INPUT_PASS" ]]; then
        ADMIN_PASS="$(gen_random_pass)"
        AUTO_GEN_PASS=1
        echo "   -> 已自动生成密码: ${ADMIN_PASS}"
        break
      elif [[ ${#INPUT_PASS} -ge 6 ]]; then
        ADMIN_PASS="$INPUT_PASS"
        break
      fi
      warn "密码至少需要 6 位，请重新输入（或直接回车自动生成）。"
    done
  fi

  if [[ "$PORT_SET" -eq 0 ]]; then
    while true; do
      read -r -p "3. 网页端访问端口 [默认 80]: " INPUT_PORT </dev/tty
      WEB_PORT="${INPUT_PORT:-80}"
      if [[ "$WEB_PORT" =~ ^[0-9]+$ ]] && (( WEB_PORT >= 1 && WEB_PORT <= 65535 )); then
        break
      fi
      warn "端口必须是 1–65535 之间的数字，请重新输入。"
    done
  fi
  echo "============================================================"
  echo ""
fi

# 非交互模式兜底默认值与参数校验
WEB_PORT="${WEB_PORT:-80}"
if ! [[ "$WEB_PORT" =~ ^[0-9]+$ ]] || (( WEB_PORT < 1 || WEB_PORT > 65535 )); then
  err "网页端口无效: ${WEB_PORT}（需为 1–65535 的数字）"
fi

if [[ "$USE_WIZARD" -eq 0 ]]; then
  ADMIN_USER="${ADMIN_USER:-admin}"
  if [[ ${#ADMIN_USER} -lt 2 ]]; then
    err "管理员账号长度至少 2 位，当前: '${ADMIN_USER}'"
  fi
  if [[ -z "$ADMIN_PASS" ]]; then
    ADMIN_PASS="$(gen_random_pass)"
    AUTO_GEN_PASS=1
  elif [[ ${#ADMIN_PASS} -lt 6 ]]; then
    err "管理员密码长度至少 6 位"
  fi
fi

install_pkg() {
  local pkgs=("$@")
  if command -v apt-get >/dev/null 2>&1; then
    export DEBIAN_FRONTEND=noninteractive
    apt-get update -qq
    apt-get install -y -qq "${pkgs[@]}"
  elif command -v dnf >/dev/null 2>&1; then
    dnf install -y -q "${pkgs[@]}"
  elif command -v yum >/dev/null 2>&1; then
    yum install -y -q "${pkgs[@]}"
  elif command -v apk >/dev/null 2>&1; then
    apk add --no-cache "${pkgs[@]}"
  else
    err "未识别系统包管理器，请先手动安装: ${pkgs[*]}"
  fi
}

log "1/5 检查基础工具与 Docker 环境..."
MISSING_PKGS=()
for cmd in curl git openssl; do
  command -v "$cmd" >/dev/null 2>&1 || MISSING_PKGS+=("$cmd")
done
if [[ ${#MISSING_PKGS[@]} -gt 0 ]]; then
  log "正在安装基础依赖: ${MISSING_PKGS[*]}"
  install_pkg "${MISSING_PKGS[@]}"
fi

if ! command -v docker >/dev/null 2>&1; then
  log "未检测到 Docker，正在自动安装官方 Docker..."
  curl -fsSL https://get.docker.com | sh
fi
if command -v systemctl >/dev/null 2>&1; then
  systemctl enable --now docker >/dev/null 2>&1 || true
fi

if docker compose version >/dev/null 2>&1; then
  COMPOSE_CMD=(docker compose)
elif command -v docker-compose >/dev/null 2>&1; then
  COMPOSE_CMD=(docker-compose)
else
  log "正在安装 Docker Compose 插件..."
  install_pkg docker-compose-plugin
  COMPOSE_CMD=(docker compose)
fi

log "2/5 准备 WildMail 项目代码..."
if [[ "$DIR_EXPLICIT" -eq 0 && -f "./docker-compose.yml" && -f "./app/main.py" ]]; then
  INSTALL_DIR="$(pwd)"
  log "检测到当前目录已是 WildMail 项目，直接使用: ${INSTALL_DIR}"
else
  REPO_URL="https://github.com/${REPO}.git"
  GIT_AUTH_ARGS=()
  if [[ -n "$GH_TOKEN" ]]; then
    AUTH_B64="$(printf 'x-access-token:%s' "$GH_TOKEN" | base64 | tr -d '\r\n')"
    GIT_AUTH_ARGS=(-c "http.extraheader=AUTHORIZATION: basic ${AUTH_B64}")
  fi

  if [[ -f "${INSTALL_DIR}/docker-compose.yml" && -f "${INSTALL_DIR}/app/main.py" ]]; then
    log "检测到已有目录 ${INSTALL_DIR}，尝试拉取最新代码..."
    if [[ -d "${INSTALL_DIR}/.git" ]]; then
      git -C "$INSTALL_DIR" ${GIT_AUTH_ARGS[@]+"${GIT_AUTH_ARGS[@]}"} pull --ff-only origin "$BRANCH" || warn "git pull 跳过，将使用本地现有代码继续部署"
    fi
  else
    mkdir -p "$(dirname "$INSTALL_DIR")"
    log "正在从 GitHub 克隆仓库到 ${INSTALL_DIR}..."
    if ! git ${GIT_AUTH_ARGS[@]+"${GIT_AUTH_ARGS[@]}"} clone --depth 1 -b "$BRANCH" "$REPO_URL" "$INSTALL_DIR"; then
      err "拉取仓库失败！如果是私人仓库，请确认已填入有效的 GitHub Token"
    fi
  fi
fi

cd "$INSTALL_DIR"

log "3/5 生成配置文件 .env（网页端口: ${WEB_PORT}）..."
read_env_val() {
  local key="$1" file="$2"
  [[ -f "$file" ]] || return 0
  grep -E "^${key}=" "$file" | tail -n 1 | cut -d'=' -f2- || true
}

escape_compose_env() {
  printf '%s' "$1" | sed 's/\$/\$\$/g'
}

EXISTING_STALWART_PASS="$(read_env_val STALWART_ADMIN_PASS .env)"
EXISTING_SECRET_KEY="$(read_env_val WILDMAIL_SECRET_KEY .env)"
EXISTING_PUBLIC_IP="$(read_env_val PUBLIC_IP .env)"

STALWART_ADMIN_PASS="${EXISTING_STALWART_PASS:-$(openssl rand -hex 16)}"
WILDMAIL_SECRET_KEY="${EXISTING_SECRET_KEY:-$(openssl rand -hex 32)}"
PUBLIC_IP="${PUBLIC_IP:-$EXISTING_PUBLIC_IP}"

if [[ "$USE_WIZARD" -eq 1 ]]; then
  ENV_ADMIN_USER=""
  ENV_ADMIN_PASS=""
else
  ENV_ADMIN_USER="$(escape_compose_env "$ADMIN_USER")"
  ENV_ADMIN_PASS="$(escape_compose_env "$ADMIN_PASS")"
fi

cat > .env <<EOF
# WildMail 运行配置（由 install.sh 自动生成）
WILDMAIL_ADMIN_USER=${ENV_ADMIN_USER}
WILDMAIL_ADMIN_PASS=${ENV_ADMIN_PASS}
WILDMAIL_HTTP_PORT=${WEB_PORT}
STALWART_ADMIN_PASS=${STALWART_ADMIN_PASS}
WILDMAIL_SECRET_KEY=${WILDMAIL_SECRET_KEY}
PUBLIC_IP=${PUBLIC_IP}
EOF
chmod 600 .env

if command -v ufw >/dev/null 2>&1; then
  if ufw status 2>/dev/null | grep -qi "Status: active"; then
    log "检测到 UFW 防火墙已启用，自动放行邮件端口与网页端口 ${WEB_PORT}..."
    ufw allow 25/tcp >/dev/null 2>&1 || true
    ufw allow 465/tcp >/dev/null 2>&1 || true
    ufw allow 587/tcp >/dev/null 2>&1 || true
    ufw allow 143/tcp >/dev/null 2>&1 || true
    ufw allow 993/tcp >/dev/null 2>&1 || true
    ufw allow "${WEB_PORT}/tcp" >/dev/null 2>&1 || true
  fi
fi

log "4/5 构建并启动 WildMail 容器（首次构建约需 30–60 秒）..."
EXTRA_ENV=()
EXTRA_UP_FLAGS=()
if [[ "$RESET_PASS" -eq 1 ]]; then
  EXTRA_ENV+=(WILDMAIL_ADMIN_RESET=1)
  EXTRA_UP_FLAGS+=(--force-recreate)
fi
if [[ "$DISABLE_2FA" -eq 1 ]]; then
  EXTRA_ENV+=(WILDMAIL_DISABLE_2FA=1)
  EXTRA_UP_FLAGS+=(--force-recreate)
fi

env ${EXTRA_ENV[@]+"${EXTRA_ENV[@]}"} "${COMPOSE_CMD[@]}" up -d --build ${EXTRA_UP_FLAGS[@]+"${EXTRA_UP_FLAGS[@]}"}

log "5/5 等待面板就绪..."
READY=0
for _ in $(seq 1 30); do
  if curl -fsS --max-time 2 "http://127.0.0.1:${WEB_PORT}/api/status" >/dev/null 2>&1; then
    READY=1
    break
  fi
  sleep 2
done

DETECTED_IP="$PUBLIC_IP"
if [[ -z "$DETECTED_IP" ]]; then
  DETECTED_IP="$(curl -4 -fsS --max-time 5 https://api.ipify.org 2>/dev/null || curl -4 -fsS --max-time 5 https://ifconfig.me 2>/dev/null || hostname -I | awk '{print $1}')"
fi
DETECTED_IP="${DETECTED_IP:-<你的服务器IP>}"

if [[ "$WEB_PORT" == "80" ]]; then
  ACCESS_URL="http://${DETECTED_IP}"
else
  ACCESS_URL="http://${DETECTED_IP}:${WEB_PORT}"
fi

echo ""
if [[ "$READY" -eq 1 ]]; then
  ok "WildMail 部署完成，可以直接登录！"
else
  warn "容器已启动，但端口 ${WEB_PORT} 暂未响应，请稍候几秒刷新或运行 docker compose logs 查看日志。"
fi

echo "============================================================"
echo "  WildMail 网页管理面板"
echo "  访问地址 : ${ACCESS_URL}"
if [[ "$USE_WIZARD" -eq 1 ]]; then
  echo "  初始化   : 打开上述网页完成首次管理员设置"
else
  echo "  登录账号 : ${ADMIN_USER}"
  if [[ "$AUTO_GEN_PASS" -eq 1 ]]; then
    echo "  登录密码 : ${ADMIN_PASS}  (自动生成，请妥善保存)"
  else
    echo "  登录密码 : ${ADMIN_PASS}"
  fi
fi
echo "  安装目录 : ${INSTALL_DIR}"
echo "============================================================"
if [[ "$WEB_PORT" != "80" ]]; then
  warn "当前网页端口为 ${WEB_PORT}：若后续在面板一键签发 Let's Encrypt 证书，需保证公网 80 端口可达或反代 /.well-known/acme-challenge/ 到本端口。"
fi
echo "常用命令（在 ${INSTALL_DIR} 执行）："
echo "  重启服务 : docker compose restart"
echo "  查看日志 : docker compose logs -f --tail 100 wildmail"
echo "  重置密码 : bash install.sh --reset-pass"
