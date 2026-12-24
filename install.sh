#!/bin/sh
# SoftVault 离线导入：加载镜像 + 生成 .env（不覆盖已有配置）
set -e
cd "$(dirname "$0")"
# 容器内以非 root 用户运行，bind mount 的 data 目录必须可写；
# 以 root 解压离线包时 data 属主为 root，会导致启动时建库失败重启循环。
mkdir -p data
chmod 0777 data
echo "==> 导入 Docker 镜像（离线，无需联网）"
docker load -i image/installer-library-1.6.8.tar
if [ ! -f .env ]; then
  cp .env.example .env
  echo "==> 已生成 .env，请先编辑它：选择本地目录或 SMB 来源，填好路径/账号"
  echo "    编辑完成后运行：docker compose up -d"
else
  echo "==> .env 已存在，直接启动"
  if ! grep -q "image: installer-library:1.6.8" docker-compose.yml; then
    echo "警告：docker-compose.yml 里的镜像版本不是 1.6.8，可能解压错了离线包，请核对文件名后重试"
  fi
  docker compose up -d --force-recreate
  echo "==> 运行镜像：$(docker inspect -f '{{.Config.Image}}' installer-library 2>/dev/null || echo 未知)"
  PORT=$(grep '^PORT=' .env | cut -d= -f2- | tr -d ' \r')
  PORT=${PORT:-8080}
  echo "==> 健康检查 http://127.0.0.1:$PORT/api/health"
  ok=""
  i=0
  while [ $i -lt 15 ]; do
    if command -v curl >/dev/null 2>&1; then
      body=$(curl -s -m 3 "http://127.0.0.1:$PORT/api/health" || true)
    else
      body=$(wget -qO- -T 3 "http://127.0.0.1:$PORT/api/health" 2>/dev/null || true)
    fi
    case "$body" in
      *'"version": "1.6.8"'*|*'"version":"1.6.8"'*) ok=1; break ;;
    esac
    i=$((i+1)); sleep 2
  done
  if [ -n "$ok" ]; then
    echo "==> 健康检查通过：$body"
  else
    echo "警告：健康检查未通过（最后响应：${body:-无}），请看日志：docker compose logs -f"
  fi
  echo "==> 已启动，浏览器打开 http://<服务器IP>:$PORT"
fi
