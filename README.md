# SoftVault · 软件分发平台

![SoftVault](app/static/icon-192.png)

把一堆散落在 SMB 共享 / 本地目录 / OpenList 里的安装包，变成一个能搜、能筛、能看版本、能一键更新的软件库网页。

同一软件的多个版本、多平台包自动归到一张卡片，显示名称、图标、厂商、版本号和「库内最新」；还能自动查询官网最新版，有新版时一键下载回共享目录并入库。

> 适合内网小团队：装机、运维、给同事分发常用软件。不商用、小众工具，免费开源（MIT）。

## 界面截图

> 以下为演示数据截图；截图中各软件名称与图标商标归各自权利人所有，仅作界面演示。

![软件库首页：卡片列表、平台/类别筛选、官网新版提示](docs/screenshots/home.png)

![软件详情：简介、是否开源、静默安装命令、按平台分组的全部安装包](docs/screenshots/detail.png)

![管理后台统计：软件/安装包数、来源空间容量条、平台与类别分布、下载排行](docs/screenshots/admin.png)

## 功能

- **多来源**：本地目录（只读挂载）、SMB2/3 直连（无需挂载）、OpenList；后台网页改配置、测试连接、保存即生效
- **真解析安装包**：APK（包名/图标/versionCode，识别 Android TV）、EXE（版本资源+图标，识别 NSIS/Inno/7zSFX 等壳与单文件/便携版）、MSI、DMG/PKG、DEB/RPM/AppImage、iOS IPA、zip/7z/rar 内含安装包
- **自动分组**：跨平台同名归一卡，按「软件+平台+架构+渠道」判定库内最新版；自动分类（浏览器/终端与远程/输入法等 16 类）
- **官网版本监测**：GitHub Releases / winget / Homebrew Cask / F-Droid 自动匹配绑定（按库内平台选源），卡片显示「官网已有 x.x」，支持一键下载新版回共享（平台/架构/变体校验，下载前预览文件名）
- **刮削与手动修正**：GitHub/winget/Homebrew/F-Droid/Wikipedia/Bing 候选点选填充简介/官网/许可证；手动编辑、合并/拆分、文件级改平台/版本，手动字段重扫不覆盖
- **账号权限**：多用户+用户组/软件组，按用户/组隐藏软件/类别/平台（API 层过滤），登录 IP/网段与时间段策略、登录锁定、会话超时
- **后台统计**：软件/安装包数、总容量、来源空间条形图（含 SMB 剩余空间）、下载排行、清理建议（旧版本/重复文件）、SHA256 校验、免登录分享链接（限时限次可撤销）、静默安装命令、审计日志
- **真删除**：管理员二级确认删除原文件（不可恢复）
- 中文界面、深色模式、手机适配、PWA

## 部署

### 方式一：Docker Compose（源码构建）

```bash
git clone <仓库地址> softvault && cd softvault
cp .env.example .env   # 编辑：管理员账号/密码、来源（本地/SMB/OpenList）
docker compose up -d --build
# 浏览器打开 http://<服务器IP>:8080（端口由 .env 的 PORT 决定）
```

### 方式二：离线包（无网环境）

从 Releases 下载 `installer-library-offline-<版本>.tar.gz`，上传到服务器：

```bash
tar xzf installer-library-offline-<版本>.tar.gz --strip-components=1
./install.sh   # 导入镜像、生成 .env（不覆盖已有）、启动并健康检查
```

更新同理：覆盖解压新版离线包再 `./install.sh`，`.env` 与 `data/` 保留，不清库不重扫。不要 `docker compose down -v`。

> compose 里固定了示例子网 `192.168.213.0/24`，避免 Docker 自动分配网段遮蔽局域网路由；与你的网络冲突时改成空闲网段即可。

## 配置

主要配置在 `.env`（见 [.env.example](.env.example)），来源相关配置也可在后台「来源设置」网页修改（存数据库，优先于 .env，密码只写不回显）。

| 配置 | 说明 |
|---|---|
| `PORT` | 网页端口，默认 8080 |
| `ADMIN_USERNAME` / `ACCESS_PASSWORD` | 首次启动种子管理员；之后以数据库为准，正式使用请改强密码 |
| `SOURCE_TYPE` | `local` / `smb` / `openlist` |
| `SMB_HOST/SHARE/SUBPATH/USERNAME/PASSWORD` | SMB 来源（建议专用账号；一键下载/真删除需要写权限，只浏览可用只读） |
| `OPENLIST_URL/USERNAME/PASSWORD/TOKEN/ROOT` | OpenList 来源 |
| `SCAN_EXCLUDE_KEYWORDS` | 屏蔽文件夹关键词（逗号分隔，整棵子树跳过） |
| `SCAN_INTERVAL_MINUTES` | 定时扫描间隔，0 关闭 |

版本监测可选填 GitHub fine-grained token（Public repositories 只读即可）提升 API 限额，在后台「版本监测」填写，只存数据库不回显。

## 安全说明

- 只解析安装包元数据，不执行安装包；下载只用文件 ID，防路径穿越
- 密码 pbkdf2 哈希存储；登录失败锁定；分享链接 token 只存哈希
- 建议仅内网部署；如需公网访问，请置于 HTTPS 反向代理之后并改强密码，`TRUST_PROXY_HEADERS` 仅在可信代理后开启
- 真删除不可恢复，请给 SMB 账号最小必要权限并做好共享备份

## 商标声明

界面中的 Windows、Android、Apple、Linux 等平台标志仅用于标识安装包所属平台，商标归各自权利人所有，本项目与之无隶属或背书关系。SoftVault 名称与图标为本项目原创。

## 许可证

[MIT](LICENSE)
