# NetHub 整改计划

日期：2026-12-03。依据：对 `feat/relay-ingress`（含未提交改动）和 `origin/main` 的只读审查。
前提：**当前版本已部署在 Production Server（Docker）**。所以整改分两条线：先让生产可追溯、可回滚，再做不改变行为的结构整理。任何一步都不能让生产行为在没有明确发布的情况下改变。

---

## 1. 现状诊断

### 1.1 一句话结论

代码本身质量不差：Go 测试很多，`go vet` 干净，没有 TODO 堆积。问题在于**项目被当成"验收记录仓库"来运营，而不是产品仓库**。代码结构、文档、CI 和分支都是按"一次验收、一个脚本、一份记录"的方式长出来的。

### 1.2 关键数据

| 项 | 数值 | 说明 |
| --- | --- | --- |
| `main` 上非合并提交 | 689 | 其中 **515（75%）只改 md/json/png**，也就是只写记录 |
| 文档总量 | `docs/` 约 7.1 万行，`deploy/` 下 67 个 md | `deploy/` 里 47 个是 `validation-*` 一次性验收报告，和运维手册混放 |
| 证据文件 | `docs/handoff/evidence` 共 16 MB：143 json、104 png、38 zip | 二进制证据提交进了 git |
| 计划和交接文档 | `PLAN.md` 2209 行、`HANDOFF_PROMPT.md` 725 行、`HANDOFF.md`、`docs/handoff/*`、w3/w4/w5 文档 | 多份"当前状态"互相覆盖。README 第一段仍指向 11-15 的 Ubuntu 交接快照 |
| Go 包内文档 | 约 32 个 `.md`，约 4.4k 行 | 与 DESIGN.md 重复，或者已经过时 |
| 分支 | 远端 287 个，其中 214 个已合并；本地 70 个 | |
| 开放 PR | 10 个 dependabot、2 个陈旧草稿（#256、#262） | |
| 版本号 | `v0.0.x-beta.N` 和 `v2026.WW` 两套并存 | |
| CI | 11 个 workflow，9 个在每个 PR 上运行，含 VM 和恢复演练 | 没有文档写明哪些检查是 required |

### 1.3 生产实况（2026-12-03 SSH 只读核查）

| 组件 | 生产实际 | 来源 |
| --- | --- | --- |
| compose 项目 | `nethub-stable`，目录 `/opt/nethub-2026.47/deployment` | 目录名是 2026.47，镜像却是 2026.48 |
| 容器镜像 | `nethub-staged-{runtime,frps,backup,postgres}:2026.48`，2026-11-24 01:26 UTC 本机构建 | 没有 OCI label，没有 revision，也没推送到任何 registry |
| 主机二进制 | `/opt/nethub-2026.47/nethub`，日期 11-22，`nethub version` 输出 `dev` | 没写入版本号；systemd 的 GUI issuer 和 HTTP-01 cleanup 都调用它 |
| 数据库 schema | goose 版本 **32**，2026-11-29 01:13 UTC 应用 | 00032 来自 `c95eef5`，只在 `feat/relay-ingress` 上，**`main` 和运行中的镜像里都没有** |
| GUI issuer | `nethub-gui-issuer.timer` 处于 **disabled**，最近一次手动运行成功 | |
| 设备 GUI 入口 | frps 监听 `*:8443`，TLS 透传到设备证书；NGINX 上的 `*.tunnel.nethub.kazuhahub.com` 只开 80 端口，只回 ACME challenge，其余返回 404 | **还没有切到云端终止 TLS** |
| 主机 NGINX | 由 aaPanel 管理（`/www/server/panel/vhost/nginx/`），控制台反代到 `127.0.0.1:20024` | |

结论：生产是**三个来源拼起来的**。镜像来自 2026.48，数据库来自 `feat/relay-ingress`，主机二进制来自 11-22 的某次本地构建。没有任何一个 git 提交能完整描述生产。

**2026-12-03 21:03 PST 升级后（P0-4b）：** 四个镜像 `nethub-release-{runtime,backup,frps,postgres}:2026.49` 和主机二进制都由 `main` 的 `958fdcd`（#309 合入）构建，`nethub version` 输出 `nethub 2026.49 (958fdcd0769122382d4c2df298cd2108308fdd7d)`，镜像带 OCI revision label。数据库仍是 goose 32，迁移没有改动。生产现在可以由一个 git 提交完整描述。过程见 `docs/runbooks/production-upgrade-2026.49.md`。

### 1.4 生产相关风险（最高优先级）

1. **生产代码可能不在远端。**（2026-12-03 已推送 `feat/relay-ingress`） `feat/relay-ingress` 有 6 个提交从未推送，没有 upstream。其中包括生产修复：`b86e940` 支持独立 relay DNS 和主机 NGINX 入口，`c95eef5` 在未认领任务过期后恢复首次 GUI 签发。提交信息里也写了"production enrollment / HTTP-01 issuance"。这台机器出问题，这些就丢了。
2. **生产运行的版本无法从仓库确定。** `deploy/docker-compose.yml` 用的是本地构建的 `nethub-local:dev` 这类镜像，没有版本号也没有 digest。最新 release 是 `v2026.48`，而生产显然跑在它之后的提交上。
3. **工作区里混着一个会改变生产行为的改动。** 未提交的 `cron.d/nethub-agent` 删除了设备端的 `certificate` 定时任务；DESIGN.md 的新增段落写的是"GUI TLS 移到云端反向代理，生产切换待重新验收"。这个改动和一大块与它无关的控制台 UI 重构放在同一个工作区里。
4. **数据库迁移已经上过生产。** 00001–00032 只能冻结，不能再 squash 或修改。
5. **运维命令路径被 systemd 依赖。** `deploy/systemd/*.service` 直接调用 `nethub certificates issue-gui|maintain-relay|cleanup-http01`。重构 CLI 时必须保留这些入口。

6. **迁移 00032 已经在生产库里，`main` 却没有。** 用 `main` 构建的版本连上生产库，会遇到一个它不认识的已应用迁移。`c95eef5` 必须尽快进 `main`。
7. **cron 改动（`033aa83`）不能进 `main`。** 生产还在走 frps:8443 透传和设备证书，删掉设备端 `certificate` 任务会让设备证书停止续期。

### 1.5 代码结构问题（按影响排序）

**Go 控制面（`server/`）**

1. **依赖方向反了。** `store` 导入 `web`、`relayhook`、`sso` 等 12 个内部包，并返回 `web.ManagedUser` 这类 HTTP 层类型（`store/console_users.go:22,47`）。持久层依赖 HTTP 层，后面所有拆分都卡在这里。
2. **有三个上帝包。**
   - `store`：95 个文件，1.6 万行。控制台、SSO、审计、设备、GUI 证书、relay、备份全在里面。
   - `setup`：78 个文件，近 1 万行。compose 生成、token 轮换、authority 和 GUI issuer 混在一起。
   - `cmd/nethub`：40 个文件。
3. **二进制里塞满了运维和验收工具。** `nethub certificates` 底下约 30 个叶子命令，都是手写的 `if args[0]==` 分派，usage 只有一行（`cmd/nethub/certificates.go:20-39`）。
4. **relay 相关拆成了 10 个包**（authority/state/hook/maint/trust/cert/probe/token 等，约 1.1 万行）。每个包有自己的 README，各自接线进 `setup` 和 `store`。
5. **样板代码重复。** 事务开启 20 处、Rollback 80 处；`json.Unmarshal`/`NewDecoder` 101 处，而统一的 `boundedjson` 只用了 19 处。goroutine 生命周期各写各的，没有统一的 supervisor。

**React 控制台（`server/web/`）**

1. `app.tsx` 有 1122 行，登录、注册对话框、设备页和路由都在里面。
2. 没有路由库，靠比较 `location.pathname` 字符串分页。路由表在 TS、Go（`webui/assets.go`）和测试里各写一遍。
3. 没有数据层。`pending`/`error`/`useEffect` 每页手写一遍；OIDC 和 SAML 提供商页几乎是双胞胎（560 行和 568 行）。
4. 样式同时用了全局 CSS（1093 行）、Tailwind 和 cva 三套。
5. 浏览器测试是裸 Playwright 脚本，只有 `browser.mjs` 进了 `npm run verify`。
6. 前端产物 embed 进 Go 二进制。不先 `npm run build` 就 `go build`，得到的二进制会返回 503。

**OPNsense agent（`agents/opnsense/`）**

1. 产品代码约 1.25 万行，测试加验收约 1.4 万行。`acceptance/` 下约 40 个 `*_probe`/`*_failure` 脚本，基本一次事故一个脚本。
2. 发布脚本 `tools/prepare-weekly-release.py` 会把版本号写进验收脚本和测试文件，版本不是单一来源。

**CI、测试与历史目录**

1. 9 个 workflow 跑在每个 PR 上，`native-*`、`recovery-*`、`cold-recovery` 几乎是复制粘贴。
2. `weekend0/` 是 10 月的传输层 spike，它的结论已经写进 DESIGN，却仍在 CI 里跑（`weekend0-kit` job 和 `w0-vm.yml`）。
3. `server/tests/` 下 41 个 Python 故障注入脚本，和集成测试没有分层。

---

## 2. 整改原则

1. **生产优先。** 先保证"生产跑的是什么"可以从 git 和镜像 digest 精确回答，并且能回滚。
2. **结构整理不改行为。** 每个重构 PR 只做一件事，由现有测试兜底，不夹带功能。
3. **只搬走，不销毁。** 历史文档和证据先打 tag（例如 `archive/2026-12-pre-remediation`），再从 `main` 移出。不重写历史，不 force push。
4. **记录不再进代码仓库。** 验收结果放进 GitHub Release、CI artifact 或 issue；仓库里只保留"当前状态"一份。
5. **小 PR，有 required checks。** 先把 CI 收敛到几分钟内能跑完的必需集合。

---

## 3. 分阶段计划

### P0：生产止血（约 1–2 天，最先做）

| # | 动作 | 完成标准 |
| --- | --- | --- |
| P0-1 | ✅ 查清生产实际运行的版本（见 1.3） | 已完成 |
| P0-2 | ✅ 把 `feat/relay-ingress` 推到远端 | 已完成 |
| P0-3 | ✅ 拆开工作区：cron/test/DESIGN 提交为 `033aa83`，UI 重构移到 `feat/console-shell` | 已完成 |
| P0-4 | ✅ 把 `feat/relay-ingress` 中**除 `033aa83` 以外**的 6 个提交走 PR 合入 `main`，补上 00032；`033aa83` 留在单独分支，等云端反代切换完成后再合 | 已完成：PR #307 于 2026-12-03 合入（含 00032） |
| P0-4b | ✅ 用这个 `main` 提交重新构建一次，镜像和主机二进制都写入版本号和 revision，下一次生产升级按它部署 | 已完成：构建参数 `NETHUB_VERSION`/`NETHUB_REVISION` 写入二进制和 OCI label（见 `deploy/README.md` Build stamp）。2026-12-03 按 `docs/runbooks/production-upgrade-2026.49.md` 用 `958fdcd` 重建并部署生产，验证通过 |
| P0-5 | 镜像改成带版本的 tag 或 digest（例如 `ghcr.io/kazuhahub/nethub:<ver>`），compose 引用固定版本。写一页生产升级和回滚手册 | 生产能按 tag 回滚 |
| P0-6 | ✅ 冻结迁移：加测试校验 00001–00032 的 checksum；规定已发布的迁移不可修改 | 已完成：`store` 包测试 `TestReleasedMigrationsAreFrozen` 校验 00001–00032 的 SHA-256；规则写在 `server/internal/store/README.md`；`.gitattributes` 固定迁移文件为 LF |
| P0-7 | 确认生产备份可恢复：做一次恢复演练，或者确认最近一次演练的结果 | 有日期和结果 |

### P1：仓库卫生（约 1 周，零行为变更）

1. **文档瘦身。**
   - 打 archive tag。
   - 把 `deploy/validation-*`、`docs/handoff/`、`HANDOFF*.md`、`PLAN.md`、`w3/w4/w5-*.md`、`weekend0/` 结果文件移出 `main`，可以挪到 `archive/` 分支或 `docs/archive/`。
   - 16 MB 的 png/zip 证据只留在 tag 里。
2. **保留的核心文档**：`README`（第一段改成产品简介加当前状态）、`DESIGN`、`deployment`（运维手册，合并 `deploy/` 下约 20 篇运维 md）、`protocol`、`console-api`、`threat-model`、`CONTRIBUTING`，再加一页 `STATUS.md` 作为唯一的"当前状态"。
3. **包内 md**：32 个 md 合并进 `docs/`，包内只留 `doc.go` 注释。
4. **分支和 PR**：
   - 删除 214 个已合并的远端分支和已合并的本地分支。
   - 关闭 #256、#262。
   - dependabot PR 合并成一批处理。
   - 以后开启"合并后自动删除分支"。
5. **版本号统一为一套**，具体用哪套待决策，见第 4 节。
6. **`weekend0/`**：只保留测试仍在用的脱敏 fixture，其余归档；删除 `w0-vm.yml` 和 `weekend0-kit` job。

### P2：CI 与测试分层（约 1 周）

1. 定义 required checks：Go 单元测试、控制台 typecheck/单元测试、plugin 单元测试、actionlint、协议 contract。目标是 PR 15 分钟内出结果。
2. VM、恢复演练、native 系列改为 nightly 或手动触发（打 label），合并成一个带 matrix 的 reusable workflow。
3. 测试分三层：`unit`、`integration`（需要 Postgres）、`e2e/lab`。每层有一个 `make` 目标和固定的 CI 档位。
4. 把 `agents/opnsense` 拆成三块：`plugin/`（产品代码）、`tests/`（快速单测）、`lab/`（验收脚本）。约 40 个 probe 脚本合并成少数几个带参数的场景。版本号在构建时注入。
5. 加一个 `Makefile` 或 `justfile`，固定 `npm run build → go build` 的顺序，避免产出返回 503 的二进制。

### P3：代码结构重构（2–4 周，每步一个 PR，行为不变）

建议按下面的顺序做，前一步给后一步解锁。

1. **扭正依赖方向。** 把 `web` 用到的领域类型和接口移到中立包（例如 `internal/domain/...`），`store` 不再导入 `web` 和 `relayhook`。
2. **抽公共基础设施**：一个 `withTx(ctx, fn)` helper，所有 JSON 入口统一走 `boundedjson`，再加一个基于 `errgroup` 的服务运行器，替换各处手写的 goroutine 和 done channel。
3. **按领域拆 `store`**：console/auth、device、gui-cert、relay、audit、backup，下面共用一层 DB 层。
4. **拆 `setup`**：compose/config 生成、relay token、authority。同时评估 `_linux.go`/`_other.go` 这些桩代码还有没有必要。
5. **合并 relay 包**：10 个包合成一个 `relay` 模块，下设子包，只有一个生命周期所有者。
6. **CLI**：
   - 换成 cobra 或 kong。产品命令（`web`、`authz`、`migrate`、`admin`、`version`、`doctor`）留在 `nethub`。
   - 运维命令放进 `nethub ops ...` 或单独的二进制。
   - **`certificates issue-gui|maintain-relay|cleanup-http01` 保留兼容别名**，等 systemd unit 更新并完成发布后再移除。
7. **控制台前端**：
   - 引入路由表，Go 端对非 `/api`、非静态资源的路径统一回退到 `index.html`。
   - 拆 `app.tsx`，加 `useResource`/`useMutation`（或 TanStack Query）。
   - OIDC 和 SAML 页共用表格、对话框和表单组件。
   - 样式收敛到 Tailwind 一套。
   - 浏览器测试统一纳入 `node --test` 或 Playwright Test。

### P4：流程（持续）

1. **完成的定义**：代码、测试、`STATUS.md` 一行更新。验收记录放进 Release notes 或 CI artifact，不再写成单独的 md。
2. **每次事故**：先补一个参数化场景或回归测试，不再新增一次性 probe 脚本。
3. **发布**：版本号单一来源；每次发布对应镜像 digest、plugin 包和 tag；生产部署只用发布产物。

---

## 4. 已定事项（2026-12-03）

1. **生产访问**：SSH 别名 `production`。整改期间只做只读核查；任何变更先在这里写明步骤，确认后再执行。
2. **归档方式：参照大项目的通行做法。**
   - Go 的 `golang/proposal`、Rust 的 `rust-lang/rfcs`、Python 的 `python/peps`、Kubernetes 的 `kubernetes/enhancements`，都把长篇提案和历史放在**独立仓库**，主仓库只放当前文档。
   - 决策用简短、编号、写定后不再修改的 **ADR** 留在主仓库，Nygard 风格，路径 `docs/adr/NNNN-*.md`。
   - 测试和验收的原始证据不进 git，放 CI artifact 或测试面板（Kubernetes 用 TestGrid）。
   - NetHub 照此执行：
     - 先在 `main` 上打 tag `archive/pre-remediation-2026-12`，全部历史随时可以 `git show` 找回。
     - 从 `main` 删除验收记录、交接文档、PLAN 和 evidence。
     - 把 DESIGN 和 PLAN 里已经确认的 D1–D22 等决策提炼成 ADR。
     - 以后的验收结果写进 Release notes 或 CI artifact。
     - 不建 `docs/archive/` 目录。它会继续长大，搜索代码时也会把旧结论翻出来误导人。
3. **版本方案：沿用日历版本 `YYYY.WW[.n]`，不回退到 `0.x`。**
   - 理由：OPNsense 插件已经以 `2026.48` 发布，pkg 比较版本时 `0.1.0 < 2026.48`。改回 0.x，已经装了插件的设备会把新版当成降级，不会升级。
   - 成熟度用 Release 标签（Beta/Stable）表达，不靠版本号。
   - `v0.0.x-beta.N` 这套作为历史保留，不再使用。
   - 版本号只在构建时写入一次：二进制 ldflags、镜像 OCI label `org.opencontainers.image.version/revision`、插件包。仓库里不再有任何文件硬编码版本号。
4. **cron 改动**：生产**没有**切到云端反代（见 1.3），`033aa83` 暂不合入 `main`，见 P0-4。
5. **节奏：部分冻结。**
   - P0–P2 不冻结。这几步不改产品行为，可以和功能开发并行。
   - P3 期间，正在重构的包（例如 `store`、`setup`）不接新功能；其他包照常开发。
   - 同一时间只有一个结构性 PR 在途。
   - 生产问题修复永远优先：先合修复，再 rebase 重构 PR。
