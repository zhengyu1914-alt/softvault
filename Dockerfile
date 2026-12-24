FROM python:3.12-slim

# msitools: 解析 MSI；p7zip-full: 解析 DMG/PKG/压缩包；7zip-rar: RAR 解码插件（Debian non-free）
# zstd: 解 deb 的 control.tar.zst / data.tar.zst（新版 dpkg 默认 zstd 压缩）
RUN sed -i 's/^Components: main$/Components: main non-free/' /etc/apt/sources.list.d/debian.sources \
 && apt-get update \
 && apt-get install -y --no-install-recommends msitools p7zip-full 7zip-rar zstd ca-certificates \
 && rm -rf /var/lib/apt/lists/*

WORKDIR /srv
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt \
 # 裁剪 androguard 带入的交互式分析依赖（本应用只用 APK 解析，减小镜像约 90MB）
 && rm -rf /usr/local/lib/python3.12/site-packages/jedi \
           /usr/local/lib/python3.12/site-packages/IPython \
           /usr/local/lib/python3.12/site-packages/sqlalchemy \
           /usr/local/lib/python3.12/site-packages/networkx \
           /usr/local/lib/python3.12/site-packages/prompt_toolkit \
           /usr/local/lib/python3.12/site-packages/pygments \
           /usr/local/lib/python3.12/site-packages/wcwidth \
           /usr/local/lib/python3.12/site-packages/parso
COPY app ./app

RUN useradd -m appuser && mkdir -p /data /installers && chown -R appuser:appuser /data \
 && chmod -R a+rX /srv/app
USER appuser
VOLUME ["/data"]
EXPOSE 8080
# 扫描占满 CPU 时 health 响应会变慢，超时/重试放宽，避免误报 unhealthy
HEALTHCHECK --interval=30s --timeout=15s --retries=5 --start-period=60s \
  CMD python -c "import urllib.request;urllib.request.urlopen('http://127.0.0.1:8080/api/health',timeout=10)"
CMD ["uvicorn", "app.main:app", "--host", "0.0.0.0", "--port", "8080"]
