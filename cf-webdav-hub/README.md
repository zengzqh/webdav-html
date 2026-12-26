# cf-webdav-hub

基于 **Cloudflare Workers + D1 SQLite** 的多用户 WebDAV 管理面板，支持 **服务端流式 URL → WebDAV 离线直传**（零整文件内存缓冲、无需 R2、零前端构建步骤）以及精确字节数的实时上传/下载进度条。

## 核心功能

- **多 WebDAV 存储管理**：支持添加、编辑、测试连接（`PROPFIND`）、删除与切换多个 WebDAV 服务器，支持全局共享或用户私有。Stored 密码采用 **AES-GCM** 加密保存于 D1。
- **完整文件浏览器**：目录列表（`PROPFIND`）、新建文件夹（`MKCOL`）、重命名（`MOVE`）、删除（`DELETE`）、下载（`GET`）与本地上传（`PUT`）。
- **离线 URL → WebDAV 服务端流式直传**：使用 `ReadableStream` / `TransformStream` 直接将远程 HTTP(S) 文件流转发至目标 WebDAV `PUT`（在已知 `Content-Length` 时自动使用 `FixedLengthStream` 兼容各类 WebDAV 服务端），不经过用户本地设备。
- **精确实时进度条**：
  - 离线 URL 直传：通过 **SSE (Server-Sent Events)** 实时推送精确已传字节 / 总字节、百分比、速率与 ETA，并同步写入 D1 历史记录。
  - 本地上传：使用 `XMLHttpRequest` (`xhr.upload.onprogress`) 实时显示上传进度与速度。
  - 文件下载：使用 `fetch()` + `response.body.getReader()` 实时显示下载进度，并保留「直链」下载入口供超大文件直接流式保存。
- **多用户认证与管理后台**：
  - Web Crypto API：`PBKDF2-SHA256`（随机盐）密码哈希 + `HMAC-SHA256` 签名 `HttpOnly; SameSite=Lax; Secure` 会话 Cookie。
  - 管理员后台：用户管理（新建/启用/禁用/改角色/重置密码/删除）、全局 WebDAV 管理、传输日志筛选清理、系统安全与配置概览。
- **首次启动自动初始化**：首次访问自动执行 `CREATE TABLE IF NOT EXISTS`，仅在 `users` 表为空时创建默认管理员账号；若尚未绑定 D1，会返回友好的配置引导页而不会抛出 500 错误。

## 目录结构

```text
cf-webdav-hub/
├── package.json
├── wrangler.jsonc
├── schema.sql
├── .gitignore
├── .dev.vars.example
├── README.md
├── src/
│   └── index.js          # Worker 路由、鉴权、D1 自动建表、WebDAV XML 解析、流式直传与 SSE
└── public/
    ├── index.html        # 中文 SPA 页面骨架
    ├── styles.css        # 深浅主题与响应式样式
    └── app.js            # 前端交互、XHR/Stream 进度与 SSE 客户端
```

## GitHub + Cloudflare Workers 部署步骤

### 1. 上传代码到 GitHub 仓库
将本项目所有文件提交并推送到你的 GitHub 仓库（私有或公开均可）。

### 2. 创建 Cloudflare D1 数据库
1. 登录 Cloudflare Dashboard → **Storage & Databases → D1 SQL database**。
2. 点击 **Create**，数据库名称可填 `cf-webdav-hub-db`，创建后复制它的 `Database ID`。
3. 将 `wrangler.jsonc` 中的 `REPLACE_WITH_YOUR_D1_DATABASE_ID` 替换为真实的 `database_id` 并推送到 GitHub（**或者**在部署后进入 Worker 的 **Settings → Bindings → Add Binding → D1 database**，添加变量名为 `DB` 的绑定）。
   > `schema.sql` 仅作可选手动初始化参考；应用会在首次请求时自动建表并创建管理员。

### 3. 连接 GitHub 并导入部署
1. 在 Cloudflare Dashboard 进入 **Workers & Pages → Create → Workers → Import a repository**。
2. 选择你的 GitHub 仓库。
3. 构建与部署配置：
   - **Build command**: `npm install`
   - **Deploy command**: `npx wrangler deploy`
4. 点击保存并部署。

### 4. 配置环境变量 / Secrets（强烈建议）
在 Worker 的 **Settings → Variables and Secrets** 中添加以下项（敏感项建议选 **Secret / Encrypt**）：

| 变量名 | 说明 |
| --- | --- |
| `SESSION_SECRET` | 随机 32+ 位字符串，用于 HMAC-SHA256 签名会话 Cookie |
| `ENCRYPTION_KEY` | 随机 32+ 位字符串，用于 AES-GCM 加密数据库中的 WebDAV 密码 |
| `ADMIN_USERNAME` | 首次初始化管理员用户名（默认 `admin`） |
| `ADMIN_PASSWORD` | 首次初始化管理员密码（若未设置则默认为 `admin123456`，首次登录会强制提示修改） |
| `ALLOW_PRIVATE_URLS` | 默认 `false`（启用 SSRF 防护，阻止访问内网/本地 IP） |

配置完成后访问 `https://<你的域名>/api/health`，若返回 `{"ok":true,"d1Bound":true,"d1Ready":true}` 即部署成功。

## 本地开发

```bash
cp .dev.vars.example .dev.vars
npm install
npm run dev
```

## 注意事项与 Cloudflare Workers 限制说明

1. **无需 R2，流式传输避免内存爆满**：离线上传采用 `ReadableStream` / `TransformStream` 边读边 `PUT`，Worker 不会将完整文件缓存在内存中。
2. **免费版时长与 CPU 限制**：Cloudflare Workers 免费版对单次请求的 CPU 时间及连接时长有限制，数 GB 的超大文件离线直传可能因连接超时或配额被中断；大文件下载可直接使用列表中的「直链」入口。
3. **SSRF 安全防护**：默认拦截 `localhost`、`.local`、`.internal` 及所有 IPv4/IPv6 私有与元数据地址（含重定向后的目标地址）。
4. **WebDAV 兼容性**：对于不支持 `Transfer-Encoding: chunked` `PUT` 的 WebDAV 服务端，当源站返回有效 `Content-Length` 时会自动通过 `FixedLengthStream` 定长发送。
