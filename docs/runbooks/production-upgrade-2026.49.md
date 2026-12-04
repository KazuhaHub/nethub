# 生产升级手册：2026.48（无版本号）→ 2026.49（带版本号）

整改计划 P0-4b。目标：生产的四个镜像和主机二进制都来自同一个 `main` 提交，`nethub version`
不再输出 `dev`，并保留一条随时可用的回滚路径。

**状态：已于 2026-12-03 21:03 PST 执行，验证通过。** 执行记录见文末第 10 节。每一节开头标了在哪台机器上执行。任何一步结果和"预期"不符就停下，
不要继续，也不要临场改命令。

## 0. 现状（2026-12-03 只读核查）

| 项目 | 值 |
| --- | --- |
| 主机 | `production`（x86_64，root），磁盘 1.6 TB 可用，有 tmux、zstd |
| compose 项目 | `nethub-stable`，目录 `/opt/nethub-2026.47/deployment` |
| compose 文件 | `docker-compose.yml` + `docker-compose.override.yml` + `tested-images-2026.48.yml`（7 行 image） |
| 运行中的服务 | `postgres`、`migrate`（一次性，已退出）、`nethub-web`、`nethub-authz`、`frps`、`backup`；外部代理模式，没有 Caddy |
| 当前镜像 | `nethub-staged-{runtime,backup,frps,postgres}:2026.48`（11-24 构建，没有 label） |
| 主机二进制 | `/opt/nethub-2026.47/nethub`（11-22，输出 `nethub dev`） |
| 用到主机二进制的单元 | `nethub-http01-cleanup.timer`（每分钟，enabled）；`nethub-gui-issuer.service`（timer disabled，手动运行，`Requires=nethub-http01-cleanup.timer`，`ExecStart` 写死了 `--compose-file .../tested-images-2026.48.yml`）。没有其他 NetHub 定时任务 |
| 控制台 | `https://nethub.kazuhahub.com`，aaPanel NGINX → `127.0.0.1:20024` |
| 数据库 | goose 版本 32（00032 的函数体和 `main` 一致）；备份 worker 健康，每天约 18:25 PST 运行一次，归档在卷 `nethub-stable_database-backups` |
| 容灾 | `/opt/dr` 的 DR 推送**不包含 NetHub**；NetHub 的数据库备份只在本机。备机只在整机不可达 5–8 分钟后接管，本次不需要 DR 维护标记 |

`v2026.48` 到 `main` 之间影响运行时的改动：控制台改版（#308）、字体以 `font/woff2` 提供、
Alpine busybox CVE 修复（postgres/backup 镜像，postgres 基础镜像 digest 不变）、迁移 00032
（**生产库已经应用**，本次 migrate 应当什么都不做）、构建版本号（#309）。`init`/`setup`
的改动只影响新部署。新主机二进制支持现有 systemd 单元的全部参数和生产的 `setup.json`。

## 1. 前置条件与决定

- [ ] PR #309 已合入 `main`，且该提交的必需 CI 全绿。
- [ ] 确定 `REV`：#309 合入后的 `main` 提交（完整 SHA）。
- [ ] 版本号：`2026.49`（ISO 第 49 周）。**决定：** 是否同时推送 tag `v2026.49` 指向 `REV`。
      推送 tag 会对外可见；不走 `tools/prepare-weekly-release.py` 的完整发布流程（那会改 OPNsense 插件版本），
      所以 tag 只代表"控制面镜像 2026.49 = REV"。不推 tag 也可以，版本号和 revision 已写进镜像。
- [ ] 维护窗口：约 20 分钟，**避开 18:00–19:00 PST**（备份 worker 18:25 左右运行）。
      postgres、web、authz、frps、backup 都会重建；控制台约 1 分钟不可用；
      frps 重启会断开所有设备隧道，设备随后自动重连。
- [ ] 窗口期间暂停 Uptime Kuma 里 NetHub 的监控，避免误报。
- [ ] 会话：在 `production` 上用 tmux，防止 SSH 断开打断升级。每一节都先加载第 4 节写下的环境文件，
      tmux 丢了也能从任何一节接着做或回滚。

## 2. 构建镜像（开发机，不在生产上构建）

在干净的源码导出上构建，确保镜像只包含 `REV` 的内容。命令逐条执行，任何一条报错就停下。

```bash
REV=<完整 SHA>
VER=2026.49
cd ~/Codes/nethub && git fetch origin
git merge-base --is-ancestor "$REV" origin/main      # 必须成功：REV 在 main 上
WORK=$(mktemp -d /tmp/nethub-release-XXXXXX)
git archive "$REV" | tar -x -C "$WORK"
cd "$WORK"
ARGS="--provenance=false --build-arg NETHUB_VERSION=$VER --build-arg NETHUB_REVISION=$REV"
docker build $ARGS -f deploy/Dockerfile                  -t nethub-release-runtime:$VER  .
docker build $ARGS -f deploy/Dockerfile --target backup  -t nethub-release-backup:$VER   .
docker build $ARGS -f deploy/images/frps/Dockerfile      -t nethub-release-frps:$VER     .
docker build $ARGS -f deploy/images/postgres/Dockerfile  -t nethub-release-postgres:$VER .
```

验证（预期：两条版本输出都是 `nethub 2026.49 (<REV>)`，四个镜像的 revision label 都等于 `REV`）：

```bash
docker run --rm --network none nethub-release-runtime:$VER version
docker run --rm --network none nethub-release-backup:$VER version
for i in runtime backup frps postgres; do
  docker image inspect -f "$i {{index .Config.Labels \"org.opencontainers.image.revision\"}} {{.Id}}" nethub-release-$i:$VER
done   # 记下四个 ID
```

## 3. 传到生产（开发机 → 生产）

```bash
docker save nethub-release-{runtime,backup,frps,postgres}:$VER | zstd -T2 \
  | ssh production 'zstd -d | docker load'
ssh production "for i in runtime backup frps postgres; do docker image inspect -f \"\$i {{index .Config.Labels \\\"org.opencontainers.image.revision\\\"}} {{.Id}}\" nethub-release-\$i:$VER; done"
```

预期：生产上四个镜像的 revision 都等于 `REV`，ID 和第 2 步一致。ID 不一致但 revision 一致时，
停下来确认原因（镜像存储差异），不要直接继续。

## 4. 升级前准备（生产，不影响运行）

先把变量写进环境文件，后面每一节都从它开始：

```bash
umask 077
U=/opt/nethub-2026.47/upgrade-2026.49
mkdir -p "$U"
cat > "$U/env" <<'EOF'
umask 077
VER=2026.49
D=/opt/nethub-2026.47/deployment
U=/opt/nethub-2026.47/upgrade-2026.49
B=/opt/nethub-2026.47
C="docker compose -p nethub-stable -f $D/docker-compose.yml -f $D/docker-compose.override.yml"
OLD="$C -f $D/tested-images-2026.48.yml"
NEW="$C -f $D/tested-images-2026.49.yml"
cd "$D"
EOF
. "$U/env"
```

```bash
. /opt/nethub-2026.47/upgrade-2026.49/env

# 4.1 记录现状，回滚时对照
$OLD ps -a --format '{{.Service}} {{.Image}} {{.State}} {{.Status}}' > "$U/before-ps.txt"
docker image ls --format '{{.Repository}}:{{.Tag}} {{.ID}}' | grep nethub-staged > "$U/before-images.txt"
$OLD exec -T postgres psql -U postgres -d nethub -Atc 'select max(version_id) from goose_db_version' | tee "$U/before-goose.txt"
# 预期：32

# 4.2 保存旧镜像，防止有人清理镜像后回滚路径消失
docker save nethub-staged-{runtime,backup,frps,postgres}:2026.48 | zstd -T2 > "$U/images-2026.48.tar.zst"

# 4.3 新的镜像覆盖文件：只替换镜像名
sed -e "s/nethub-staged-\(runtime\|backup\|frps\|postgres\):2026.48/nethub-release-\1:$VER/" \
  tested-images-2026.48.yml > tested-images-$VER.yml
grep -c "nethub-release-.*:$VER" tested-images-$VER.yml   # 预期：7
grep -c 2026.48 tested-images-$VER.yml                    # 预期：0

# 4.4 新旧 compose 配置对比：除了 image 行不应有任何差别（配置里只有 *_FILE 路径，没有密钥值）
$OLD config > "$U/config-2026.48.yml"
$NEW config > "$U/config-$VER.yml"
diff "$U/config-2026.48.yml" "$U/config-$VER.yml" | grep '^[<>]' | grep -v 'image:' || echo "only image lines differ"
# 预期：only image lines differ

# 4.5 从新的 runtime 镜像取出主机二进制（和容器里是同一个文件）
cid=$(docker create nethub-release-runtime:$VER)
docker cp "$cid:/nethub" "$B/nethub.$VER" || true
docker rm "$cid"
chmod 0700 "$B/nethub.$VER"
"$B/nethub.$VER" version   # 预期：nethub 2026.49 (<REV>)
```

## 5. 升级前备份（生产）

正在运行的备份 worker 持有锁，所以在一个独立的一次性容器里做备份（`--no-deps` 不会重跑 migrate，
`--pull never` 不会去外网拉镜像）：

```bash
. /opt/nethub-2026.47/upgrade-2026.49/env
$OLD logs --since 30m backup | tail -5        # 预期：没有正在进行的备份周期
$OLD run --rm --no-deps --pull never -T backup backup run --sslmode disable
# 预期：Private database backup completed; N expired archives removed
$OLD exec -T backup /nethub doctor --recent-backup \
  --backup-directory /var/lib/nethub-backups \
  --password-file /run/secrets/pg_nethub_backup --sslmode disable
# 预期：全部通过（它会完整校验最新归档的哈希）

# 把归档复制出卷，防止被 30 天保留策略或卷操作波及
cp -a /var/lib/docker/volumes/nethub-stable_database-backups/_data "$U/database-backups"
ls -la "$U/database-backups"
```

## 6. 切换（生产，维护窗口开始）

`nethub-gui-issuer.service` 依赖 http01 cleanup 的 timer，停 timer 会连带杀掉正在运行的签发。
所以先确认签发没有在运行，再停 timer：

```bash
. /opt/nethub-2026.47/upgrade-2026.49/env
systemctl is-active nethub-gui-issuer.service || true      # 必须是 inactive；如果是 active，等它结束再继续
systemctl stop nethub-http01-cleanup.timer

$NEW up -d --no-build --pull never
$NEW ps -a --format '{{.Service}} {{.Image}} {{.State}} {{.Status}}'
$NEW logs --no-color migrate | tail -20
```

预期：

- `migrate` 状态 exited（退出码 0），日志里没有应用任何新迁移。
- 其余五个服务都是 `nethub-release-*:2026.49`；`postgres`、`nethub-web`、`nethub-authz` 一两分钟内变成 healthy。
  `backup` 要等第一次备份周期跑完才会 healthy（最长约 11 分钟），这期间显示 starting 是正常的。

然后换主机二进制，并让 GUI issuer 指向新的覆盖文件：

```bash
. /opt/nethub-2026.47/upgrade-2026.49/env
mv "$B/nethub" "$B/nethub.2026.48-dev"
mv "$B/nethub.$VER" "$B/nethub"
"$B/nethub" version      # 预期：nethub 2026.49 (<REV>)

mkdir -p /etc/systemd/system/nethub-gui-issuer.service.d
cat > /etc/systemd/system/nethub-gui-issuer.service.d/2026.49.conf <<'EOF'
[Service]
ExecStart=
ExecStart=/opt/nethub-2026.47/nethub certificates issue-gui --directory /opt/nethub-2026.47/deployment --project-name nethub-stable --compose-file /opt/nethub-2026.47/deployment/tested-images-2026.49.yml --config-file /opt/nethub-2026.47/gui-issuer/policy.json
EOF
systemctl daemon-reload
systemctl cat nethub-gui-issuer.service | grep ExecStart    # 预期：最后一条 ExecStart 指向 tested-images-2026.49.yml
systemctl start nethub-http01-cleanup.timer
```

## 7. 验证（生产）

```bash
. /opt/nethub-2026.47/upgrade-2026.49/env
$NEW exec -T nethub-web /nethub version         # nethub 2026.49 (<REV>)
$NEW exec -T postgres psql -U postgres -d nethub -Atc 'select max(version_id) from goose_db_version'   # 32
curl -fsS -o /dev/null -w '%{http_code}\n' http://127.0.0.1:20024/healthz                  # 200
curl -fsS -o /dev/null -w '%{http_code}\n' https://nethub.kazuhahub.com/                   # 200
ss -ltn | grep -E ':(7000|8443) |172\.30\.89\.1:7500 '                                     # 三个监听都在
systemctl start nethub-http01-cleanup.service
systemctl status --no-pager nethub-http01-cleanup.service | tail -3                       # 成功退出
systemctl start nethub-gui-issuer.service
journalctl -u nethub-gui-issuer.service -n 5 --no-pager                                   # 预期：{"state":"idle"} 或一次正常的步骤
```

等 `$NEW ps` 显示 backup `(healthy)` 之后再检查：

```bash
. /opt/nethub-2026.47/upgrade-2026.49/env
$NEW exec -T backup /nethub backup health                   # Backup worker is healthy
```

在浏览器里（人工）：

- [ ] 登录 `https://nethub.kazuhahub.com`，看到新的控制台界面，字体正常（没有 CSP 报错）。
- [ ] 设备列表里，升级前在线的设备在几分钟内恢复 "Recently online"。
- [ ] 打开一台设备的详情页，Open 能进入路由器界面。
- [ ] 审计日志里能看到这次登录。

全部通过后，恢复 Uptime Kuma 的监控，维护窗口结束。

## 8. 回滚（任何一步失败时）

数据库没有新迁移，回滚只换镜像和二进制，不需要恢复数据库（2026.48 本来就跑在 00032 上）。
这一节只用环境文件和绝对路径，tmux 丢了也能直接执行。

```bash
. /opt/nethub-2026.47/upgrade-2026.49/env
systemctl is-active nethub-gui-issuer.service || true      # 必须是 inactive，否则等它结束
systemctl stop nethub-http01-cleanup.timer

# 旧镜像不在了就先从备份恢复
docker image inspect nethub-staged-runtime:2026.48 >/dev/null 2>&1 || \
  zstd -dc "$U/images-2026.48.tar.zst" | docker load

$OLD up -d --no-build --pull never
$OLD ps -a --format '{{.Service}} {{.Image}} {{.State}} {{.Status}}'
# 预期：migrate exited (0)，其余服务回到 nethub-staged-*:2026.48 并变成 healthy
diff <($OLD ps -a --format '{{.Service}} {{.Image}}' | sort) \
     <(cut -d' ' -f1,2 "$U/before-ps.txt" | sort) && echo "images match before-ps"

if [ -f "$B/nethub.2026.48-dev" ]; then
  mv "$B/nethub" "$B/nethub.$VER.failed"
  mv "$B/nethub.2026.48-dev" "$B/nethub"
fi
"$B/nethub" version          # 预期：nethub dev
rm -f /etc/systemd/system/nethub-gui-issuer.service.d/2026.49.conf
systemctl daemon-reload
systemctl start nethub-http01-cleanup.timer
```

只有数据库本身出问题（例如 migrate 意外改了 schema）时，才按 `deploy/database-backups.md`
从 `$U/database-backups` 里的升级前归档恢复。这一步要单独确认后再做。

## 9. 收尾

- [ ] `nethub-staged-*:2026.48` 镜像、`$U/images-2026.48.tar.zst` 和 `tested-images-2026.48.yml` 至少保留两周，作为回滚路径。
- [ ] `$U` 目录（含升级前备份）保留到下一次升级完成。
- [ ] 在 `docs/remediation-plan.md` 的 1.3 和 P0-4b 里记录：执行日期、`REV`、四个镜像 ID、验证结果。
- [ ] 如果决定推 tag：`git tag -a v2026.49 "$REV" -m "NetHub control plane 2026.49" && git push origin v2026.49`。
- [ ] 删除开发机上的 `$WORK` 和 `nethub-release-*:2026.49` 镜像（生产上那份保留）。

## 不在本次范围

- 目录名仍是 `/opt/nethub-2026.47`，不改：路径写在 setup.json、systemd 单元和 GUI issuer 配置里，改名风险大于收益。
- 镜像推送到 registry、按 digest 部署：P0-5。
- 设备 GUI 证书切到云端反代（`033aa83`）：另行安排。
- NetHub 数据库备份异地保存：建议单独加进 `/opt/dr` 的推送，本次不动。

## 10. 执行记录（2026-12-03）

| 项目 | 值 |
| --- | --- |
| `REV` | `958fdcd0769122382d4c2df298cd2108308fdd7d`（#309 合入 `main`，必需 CI 全绿） |
| tag | 没有推送 `v2026.49` |
| 时间（PST） | 21:01 开始构建；21:03:31 升级前备份；21:03:41 切换；21:04 验证完成。控制台不可用不到 1 分钟 |
| runtime | `sha256:013bf495c89c44abab1b59c1421839e190a38e48149c1ee49b0ea6238d056a80` |
| backup | `sha256:a4442b34b783c407b86235157ce7a8757dacdf24a1416cac3e51378a7c4f9a08` |
| frps | `sha256:1417807bb056ecd74e399487394222528a6781a2b3138d3f3d9a5ca33c1e9d27` |
| postgres | `sha256:fd4ca83e0543658a7eb69e74884316f4ebc6c078b174d58eb9397f26c85ddf8d` |
| 旧镜像 | `nethub-staged-{runtime,backup,frps,postgres}:2026.48` = `3994779e4468`、`80ec0ae36561`、`b7bf276cbbf2`、`e9096a278489`，另存为 `$U/images-2026.48.tar.zst`（248 MB） |
| 升级前备份 | `nethub-20261204T050331Z-6d6e803659706d43.dump`，`doctor --recent-backup` 通过，已复制到 `$U/database-backups` |

结果：

- 开发机和生产上四个镜像的 ID、revision 一致；`tested-images-2026.49.yml` 7 行替换、0 行残留；新旧 compose 配置只有 image 行不同。
- `migrate` 退出码 0（"Database migrations applied"），goose 仍是 32。五个服务都在 `nethub-release-*:2026.49` 上，全部 healthy。
- 容器里和主机上的 `nethub version` 都输出 `nethub 2026.49 (958fdcd…)`；旧主机二进制保留为 `nethub.2026.48-dev`。
- `/healthz` 200，公网控制台 200，CSP 不变，字体以 `font/woff2` 提供；`:7000`、`:8443`、`172.30.89.1:7500` 都在监听。
- http01 cleanup 和 GUI issuer 各手动运行一次都成功，issuer 输出 `{"state":"idle","steps":0}`；`backup health` 健康。
- 生产库里只有 1 台设备，最后一次上线是 2026-11-30 01:56 UTC，升级前就已离线，所以这次没有设备需要重连。

执行中发现的情况：

- **单元文件改过但没有重新加载：** 三个 NetHub systemd 单元文件在 2026-11-28 17:00 被重写过，systemd 一直没有 `daemon-reload`（`NeedDaemonReload=yes`）。对比后确认已加载的 ExecStart、Requires、ReadWritePaths 和定时规则都和磁盘上一致，第 6 节的 `daemon-reload` 没有带进其他变化。
- **一个已有的配置警告：** `nethub-gui-issuer.service` 用了 `Type=oneshot`，`RuntimeMaxSec=` 在这种类型下不生效，systemd 会给出警告。这是之前就有的配置问题，超时实际由 `TimeoutStartSec=190` 控制。
- **不要通过 stdin 传脚本：** 第一次用 `ssh production 'bash -s' <<EOF` 跑第 4 节时，`docker compose exec -T` 吞掉了 stdin 里剩下的脚本，4.1 之后的命令都没执行，也没造成改动；补上 `</dev/null` 后重跑。按手册在 tmux 里逐条执行不受影响，只有用 stdin 传脚本时才会出现。
- **监控没有暂停：** Uptime Kuma 的 NetHub 监控没有暂停，切换期间可能触发过一次短暂告警。

未完成：浏览器里的人工检查（登录、新界面、审计日志）要由 owner 自己做。
