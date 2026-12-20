# FakeIP Redis 存储

!!! warning "实验性功能"

    这是可选的实验功能，默认关闭。未启用时仍使用原有的 bbolt/内存 FakeIP 存储，行为不变。

基于 Redis 的 `FakeIPStore` 把 FakeIP 映射和分配游标保存在 Redis 中，使多个实例可以共享同一个地址池。分配由单个 Redis Lua 脚本完成：它对域名去重、推进游标、更新正向与反向映射，并原子地清理被复用地址的上一个持有者。

### 与 `cache_file.store_fakeip` 的关系

`experimental.fakeip_redis` 优先于 `experimental.cache_file.store_fakeip`：

- 当 `fakeip_redis.enabled` 为 `true` 时，FakeIP 映射和游标从 Redis 读写。`cache_file.store_fakeip` 被忽略；若两者同时设置会记录一条警告。
- 当 `cache_file.enabled` 为 `true` 时，缓存文件仍会创建，其无关功能（DNS 缓存、组状态、clash mode 等）照常工作。缓存文件中的 `fakeip_*` bucket 不会被触碰。
- 当 `fakeip_redis.enabled` 为 `false` 时，不会读取本节任何配置，原有 bbolt/内存行为保持不变。

### 结构

```json
{
  "enabled": false,
  "address": "127.0.0.1:6379",
  "db": 0,
  "prefix": "xhttp-box:fakeip",
  "username": "",
  "password": "",
  "timeout": "3s",
  "local_cache": false
}
```

### 字段

#### enabled

启用基于 Redis 的 FakeIP 存储。默认 `false`。

#### address

Redis 地址，格式为 `host:port`。启用时必填。

请使用可直接到达、且**不会**经过 TUN 路由的地址：Redis 连接若被 TUN 捕获会形成环路。客户端使用普通 TCP 拨号（绝不使用路由/代理拨号器），但操作系统仍会应用路由表，因此需要将 Redis 地址从 TUN 路由中排除（或使用回环/专用网卡）。

#### db

Redis 逻辑数据库编号。默认 `0`。

#### prefix

所有 Redis 键的命名空间前缀。默认 `xhttp-box:fakeip`。

键的形式为 `{<prefix>:<range>}:d4`、`:a4`、`:c4`（IPv6 为 `:d6`、`:a6`、`:c6`），其中 `<range>` 是 FakeIP CIDR。前缀用于隔离不同部署，CIDR 用于隔离地址范围；需要共享地址池的实例必须使用相同的前缀、DB 和范围。`{` 和 `}` 会被拒绝，因为它们是 Redis Cluster 的 hash tag 分隔符。

#### username / password

可选的 Redis ACL 用户名与密码。仅用于认证，绝不会写入日志。

#### timeout

单次操作超时。默认 `3s`。填 `0` 同样使用默认值。

#### local_cache

为向前兼容而保留，但**已禁用**。游标回绕时 FakeIP 映射会变化，而其他实例随时可能触发回绕；本地缓存因此可能返回过期的域名/地址对。若要安全地失效缓存，每次查询都必须访问 Redis 做权威校验，这会让缓存失去意义，因此映射始终从 Redis 读取，设置该选项时会记录警告。

### Redis 服务端要求

- 启用 AOF（`appendonly yes`）并使用持久的 `appendfsync` 策略。分配游标和映射是权威状态，丢失后可能重新分配仍在使用中的地址。
- 设置 `maxmemory-policy noeviction`。映射**不设置 TTL**，绝不能被淘汰。不要对该命名空间的键执行 `EXPIRE`。
- 将 Redis 数据集纳入常规备份。

### 从 `cache.db` 一次性迁移

离线执行迁移命令（建议先停止 box 及 Redis 消费端）：

```sh
xhttp-box tools fakeip-redis-migrate \
  --cache-db /var/lib/xhttp-box/cache.db \
  --dry-run
```

命令从配置中的 `experimental.fakeip_redis` 读取 Redis 连接和凭据。`--cache-db` 覆盖 `experimental.cache_file.path`（否则使用 `cache.db`）。

行为：

- 源 cache.db 以**只读**方式打开，永不修改。
- 导入已有的正向和反向映射；Redis 中已存在且值相同的映射会被跳过。若域名指向不同地址，或地址已被其他域名占用，则报告冲突并跳过，而不覆盖。
- IPv4/IPv6 游标通过 `SETNX` 恢复，因此不会覆盖 Redis 中已有的活动游标。
- `--dry-run` 执行相同的检查但不写入。

在移除旧数据前请验证结果：

1. 先用 `--dry-run` 运行，确认 `conflicts: 0`。
2. 去掉 `--dry-run` 正式运行，然后启动 box，验证此前缓存的域名仍能解析，新域名获得报告中游标之后的下一个地址。
3. 在确认部署正常前保留原 cache.db 以及 Redis 的 `BGSAVE`/AOF 副本。

回滚：停止 box，禁用 `experimental.fakeip_redis`（如之前使用过则重新启用 `cache_file.store_fakeip`），再恢复原 cache.db。Redis 键只是映射的副本，保留它们是无害的。若要撤销导入本身，仅删除该命名空间的键（`{<prefix>:<range>}:d4`、`:a4`、`:c4` 及 `6` 变体）——绝不要清空整个数据库。
