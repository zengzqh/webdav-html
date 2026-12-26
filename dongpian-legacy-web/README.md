# dongpian-legacy-web

面向 **Android 6.0 / Chrome 44–50 旧 WebView（如小米电视 4）** 的 Cloudflare Workers 兼容网关，用于访问 `https://dongpian.ai` 及其**动态分配的源站线路**。

通过 Cloudflare 边缘节点接管 **TLS 1.3 / 证书兼容性**、**服务端中转跳转页跟随**与 **多源站动态代理**，并提供**零跳转（Zero-Redirect）**与**双模式浏览**（完整代理模式 + 纯 HTML4/ES5 精简阅读模式）。

## 核心特性

1. **动态多源站 + 服务端跳转页跟随（适配 `dongpian.ai` 分配网址机制）**
   - `dongpian.ai` 首次打开会返回跳转页/线路分配页，然后再指向真正的源站域名。
   - Worker 在服务端循环跟随（最多 8 跳，带 `visited` 防死循环与逐跳 SSRF 校验）：
     - 上游 HTTP `301` / `302` / `303` / `307` / `308` 跨域名重定向（自动透传链路 Cookie）。
     - `<meta http-equiv="refresh" content="...;url=...">` 中转页自动跟随。
     - 短中转页里的单目标 JS 跳转（如 `window.location.replace('https://...')`、`location.href = '...'`、`location.assign('...')`，支持 `\/` 转义与简单字符串拼接）自动跟随。
     - 若中转页包含**多条候选分配线路**（如线路 1、线路 2、线路 3），则在 **精简阅读模式** 顶部和 **代理模式** 工具栏下方直接渲染大按钮供遥控器一键进入（`/__reader__?url=...`、`/__go__?url=...`）。
   - 使用 `dp_origin` Cookie 记住当前分配的活跃源站，确保后续根相对路径（如 `/watch/123`、`/static/app.js`）继续正确代理到分配后的源站。
   - 顶部工具栏提供 **“换线路”**（`/__origin__`）入口，可随时手动粘贴新分配的源站网址或一键重置回 `TARGET_ORIGIN`。

2. **严格零跳转架构（专为无法跳转的旧 WebView 设计）**
   - **绝不向客户端返回** `3xx` 状态码、`Location` 响应头、`Refresh` 响应头或 `<meta http-equiv="refresh">`。
   - 登录、退出、切换线路、切换模式均通过普通链接/表单直接返回 `200 OK` 页面并写入 `Set-Cookie`。
   - 自动改写 `target="_blank"` / `_new` / `_top` / `_parent` 为 `target="_self"`。

3. **双模式浏览（解决现代 JS 语法报错白屏）**
   - **代理模式（Proxy Mode）**：完整转发活跃源站的 HTML/CSS/JS/图片/接口，去除限制性响应头（`CSP`、`X-Frame-Options`、`HSTS`、`Cross-Origin-*`），并注入 **100% 纯 ES5 垫片**与纯 CSS2 高对比度遥控器工具栏。
   - **精简阅读 / 直链模式（Reader Mode，`/__reader__?url=...`）**：服务端解析 HTML，输出 **100% 纯 HTML4/ES5、零外部依赖** 页面，提取分配线路、标题、搜索框、导航链接、海报图片，以及 `<video>` / `<source>` / `.m3u8` / `.mp4` 视频直链。

4. **视频流与 HLS 代理（`/__stream__?url=...`）**
   - 透传 `Range`、`If-Range`、`Referer`、`Origin`、`User-Agent`，二进制流直通不缓冲内存，并自动改写 `.m3u8` 播放列表内的相对/绝对分片与 `URI="..."`。

5. **安全与运维**
   - **SSRF 防护**：拦截 `localhost`、`127.0.0.1`、RFC1918 私网、链路本地 `169.254.0.0/16`、CGNAT、IPv6 私网及十六进制/整数混淆 IP。
   - **健康检查**：`/__healthz` 返回 `{ ok, target, activeOrigin, mode, authEnabled, redirectsDisabled, dynamicOriginsEnabled }`。
   - **可选密码保护**：设置 `ACCESS_PASSWORD` 后启用 HMAC-SHA256 签名 `HttpOnly` Cookie 登录页（登录后直接返回 `200 OK` 内容）。

## 零阻塞 GitHub → Cloudflare Workers 部署

`wrangler.jsonc` **不包含** R2、D1 或任何占位 ID，首次推送即可成功部署。

1. 将解压后的文件推送到你的 GitHub 仓库（更新已有仓库时直接覆盖文件后 `git add . && git commit -m "support dynamic dispatch origins" && git push`）。
2. 在 **Cloudflare Dashboard → Workers & Pages → Create → Import a repository** 选择该仓库（已有项目则会自动触发构建部署）：
   - **Build command**: `npm install`
   - **Deploy command**: `npx wrangler deploy`
3. 部署完成后访问 `https://<你的worker域名>/__healthz` 校验返回 `"redirectsDisabled": true` 和 `"dynamicOriginsEnabled": true`。

## 可选环境变量（Settings → Variables and Secrets）

| 变量名 | 默认值 | 说明 |
| --- | --- | --- |
| `TARGET_ORIGIN` | `https://dongpian.ai` | 默认入口源站地址 |
| `DEFAULT_MODE` | `auto` | `auto`（旧版 Android/Chrome 自动进精简阅读模式）\| `proxy` \| `reader` |
| `ACCESS_PASSWORD` | 空（关闭验证） | 建议设为 **Secret**；开启后保护代理额度 |
