# cf-webdav-hub

基于 **Cloudflare Workers + D1 SQLite** 的多用户 WebDAV 管理面板，支持 **服务端流式 URL → WebDAV 离线直传**（零整文件内存缓冲、无需 R2、零前端构建步骤）以及精确字节数的实时上传/下载进度条。

## 核心功能

- **多 WebDAV 存储管理**：支持添加、编辑、测试连接（`PROPFIND`）、删除与切换多个 WebDAV 服务器，支持全局共享或用户私有。Stored 密码采用 **AES-GCM** 加密保存于 D1。
- **完整文件浏览器**：目录列表（`PROPFIND`）、新建文件夹（`MKCOL`）、重命名（`MOVE`）、删除（`DELETE`）、下载（`GET`）与**多线程分片上传**。
- **多线程分片上传（避开 Cloudflare 掐断 + 提速）**：
  - 大文件在浏览器端切分为固定大小的分片（默认 8 MiB），通过**多个并发短请求**同时写入目标 WebDAV，并发数（线程数）与分片大小可在「多线程设置」中调整。
  - 单个请求体积远小于 Cloudflare 的请求体上限、存活时间也很短，因此不会再被 `413 / 524 / 1102` 掐断；个别分片失败只自动重试该分片（指数退避），整条上传不会前功尽弃。
  - 服务端自动探测目标服务器的并发写入方式：
    1. `chunk-file`：Nextcloud / ownCloud 原生分片接口（`MKCOL` uploads 目录 → 并发 `PUT` 分片 → `MOVE .file`，原子提交）；
    2. `partial`：WebDAV 局部写入（sabre/dav `PATCH` + `Content-Range`，或通用 `PUT` + `Content-Range`），先写临时文件再 `MOVE` 成正式文件；
    3. 两者都不支持时自动回退单流上传（并在 UI 中提示）。
  - **写入校验**：合并前用两点内容采样 + 最终大小校验确认数据无误，发现服务端「忽略偏移」等静默损坏时自动清理并回退单流重传，不会产生坏文件。
- **离线 URL 直传也支持多线程**：源站返回 `Range`/`206` 时，按区间并发拉取 + 并发写入（每个分片请求都很短），失败自动回退单流 SSE 直传。
- **离线 URL → WebDAV 服务端流式直传**：使用 `ReadableStream` / `TransformStream` 直接将远程 HTTP(S) 文件流转发至目标 WebDAV `PUT`（在已知 `Content-Length` 时自动使用 `FixedLengthStream` 兼容各类 WebDAV 服务端），不经过用户本地设备。
- **精确实时进度条**：
  - 离线 URL 直传：通过 **SSE (Server-Sent Events)** 实时推送精确已传字节 / 总字节、百分比、速率与 ETA，并同步写入 D1 历史记录。
  - 本地上传：多线程分片模式下按「已完成分片字节数」聚合实时进度、速度与 ETA，并在抽屉中显示 `分片 x/y · N 线程`；回退单流时使用 `XMLHttpRequest` (`xhr.upload.onprogress`) 显示进度与速度。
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
│   └── index.js          # Worker 路由、鉴权、D1 自动建表、WebDAV XML 解析、分片上传引擎、流式直传与 SSE
└── public/
    ├── index.html        # 中文 SPA 页面骨架
    ├── styles.css        # 深浅主题与响应式样式
    └── app.js            # 前端交互、多线程分片上传器（并发闸门/重试/采样校验）、XHR/Stream 进度与 SSE 客户端
```

## 多线程分片上传用到的接口

| 方法与路径 | 说明 |
| --- | --- |
| `GET /api/webdav/:id/capabilities?dir=/path` | 探测目标目录支持的分片写入方式（结果缓存 10 分钟） |
| `POST /api/webdav/:id/session` | 创建分片会话，返回 `sessionId` / `strategy` / `chunkSize` / `totalChunks` |
| `PUT /api/webdav/:id/chunk?sessionId=&index=` | 写入单个分片（`X-Chunk-Length` 声明字节数，正文为该分片数据） |
| `POST /api/webdav/:id/session/:sid/finish` | 大小校验 + （`chunk-file`）`MOVE .file` 或（`partial`）校验后 `MOVE` 临时文件 |
| `GET /api/webdav/:id/session/:sid/sample?start=&length=` | 采样读取已写入数据，供前端比对防静默损坏 |
| `DELETE /api/webdav/:id/session/:sid` | 中止并清理临时文件 / uploads 目录 |
| `POST /api/webdav/:id/remote-chunk` | 离线直传分片：Worker 用 `Range` 拉取源站片段并写入 WebDAV |
| `POST /api/transfer/remote-plan` | 探测源站是否支持 `Range`（决定离线直传是否走多线程） |
| `GET /api/webdav/:id/filesize?path=` | 查询远端文件真实大小（校验用） |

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

1. **无需 R2，流式传输避免内存爆满**：离线上传采用 `ReadableStream` / `TransformStream` 边读边写，Worker 不会将完整文件缓存在内存中；分片上传时每个分片都使用 `FixedLengthStream` 定长转发，同样零整文件缓冲。
2. **为什么必须分片（Cloudflare 限制）**：Workers 单次请求的请求体上限约 100 MB（免费/Pro），且长连接会被 Cloudflare 中断（`413 / 524 / 1102`）。整包上传大文件必然失败，分片上传把大文件拆成多个体积小、耗时短的请求并发写入，属于「绕过限制 + 提速」的标准做法。
3. **并发分片数怎么选**：默认 4 线程 / 8 MiB 分片适合绝大多数场景。服务端限速或带宽较小时可降到 2；跨境高速链路可提到 6–8。线程数过高只会增加请求排队与失败重试开销。
4. **全局限流**：所有上传（多个文件同时上传、离线直传）共享同一个并发闸门，不会把浏览器连接数打满。分片请求带 180s 超时，超时/失败按指数退避重试 4 次。
5. **临时文件与清理**：`partial` 模式先写入同目录隐藏临时文件（`.<文件名>.cfpart-<id>`），成功后才 `MOVE` 成正式文件；失败/取消会自动删除临时文件与 Nextcloud `uploads` 目录，`upload_sessions` 记录 2 天后自动清理。
6. **SSRF 安全防护**：默认拦截 `localhost`、`.local`、`.internal` 及所有 IPv4/IPv6 私有与元数据地址（含重定向后的目标地址）。
7. **WebDAV 兼容性**：对于不支持 `Transfer-Encoding: chunked` 的 WebDAV 服务端，会自动通过 `FixedLengthStream` 定长发送；`chunk-file` 模式要求服务器为 Nextcloud/ownCloud（或实现了相同 uploads 接口）。
