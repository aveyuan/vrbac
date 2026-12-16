# VRBAC 轻量级角色权限管理库

一款轻量、接口解耦的 Go 角色权限验证与管理库。权限规则的**加载、新增、修改、删除、精确校验**均在库内统一完成。

- **核心零依赖**：根包 `github.com/aveyuan/vrbac` 仅依赖 Go 标准库。
- **可插拔运行时存储 (`Store`)**：统一放在 `adapter/` 下，默认内置 [adapter/memory](adapter/memory/memory.go)（并发安全、零外部依赖），内置 [adapter/redis](adapter/redis/redis.go)（基于 `go-redis/v9`），也支持自行实现 `Store` 接口接入 **Memcached** 等其他存储。
- **可选持久化适配 (`Adapter`)**：内置 [adapter/gorm](adapter/gorm/gorm.go) 适配器；若仅用纯内存或直接以 Redis 为主存，可不配置 `Adapter`。
- **固定规则模型 & 精确匹配**：每条规则由 `Role` + 最多 3 级权限标识 (`V0`, `V1`, `V2`) 组成，查询时间复杂度 $O(1)$。

使用案例：www.vvcms.cn

---

## 快速开始

### 1. 默认内存模式（无数据库）

```go
package main

import (
	"context"
	"fmt"

	"github.com/aveyuan/vrbac"
)

func main() {
	ctx := context.Background()
	rbac := vrbac.New()

	// 新增权限
	_ = rbac.AddPolicy(ctx, vrbac.NewPolicy("admin", "user", "create"))
	_ = rbac.AddPolicies(ctx,
		vrbac.NewPolicy("admin", "user", "delete"),
		vrbac.NewPolicy("admin", "api", "order", "list"),
	)

	// 权限校验（精确匹配）
	ok, _ := rbac.Enforce(ctx, "admin", "user", "create")
	fmt.Println("allowed:", ok) // true

	// 多角色任意命中校验
	ok, _ = rbac.EnforceAny(ctx, []string{"guest", "admin"}, "user", "create")
	fmt.Println("any allowed:", ok) // true

	// 修改权限
	_ = rbac.UpdatePolicy(
		ctx,
		vrbac.NewPolicy("admin", "user", "delete"),
		vrbac.NewPolicy("admin", "user", "update"),
	)

	// 替换某角色的完整权限集
	_ = rbac.SetRolePolicies(ctx, "admin", []vrbac.Policy{
		{V0: "sys", V1: "config"},
		{V0: "sys", V1: "log"},
	})

	// 删除角色全部权限
	_ = rbac.RemoveRole(ctx, "admin")
}
```

### 2. 配合 GORM 持久化 + 默认内存缓存

```go
gormAdapter, err := gormadapter.New(db)
if err != nil {
	panic(err)
}
// 初始化表结构（首次启动按需调用）
if err := gormAdapter.Init(ctx); err != nil {
	panic(err)
}

rbac := vrbac.New(vrbac.WithAdapter(gormAdapter))

// 从数据库加载全部规则到内存
if err := rbac.LoadPolicy(ctx); err != nil {
	panic(err)
}

// 后续 Add / Update / Remove / SetRolePolicies 会先写数据库，再同步更新 Store
```

### 3. 使用内置 Redis 存储（支持单节点 / 哨兵 / 集群）

```go
import (
	"github.com/aveyuan/vrbac"
	redisstore "github.com/aveyuan/vrbac/adapter/redis"
	goredis "github.com/redis/go-redis/v9"
)

rdb := goredis.NewClient(&goredis.Options{Addr: "127.0.0.1:6379"})
store, err := redisstore.New(rdb, redisstore.WithKeyPrefix("vrbac"))
if err != nil {
	panic(err)
}

rbac := vrbac.New(
	vrbac.WithStore(store),
	// vrbac.WithAdapter(gormAdapter), // 可选：若 Redis 本身即主存可省略
)
```

### 4. 自定义外部存储（如 Memcached）

实现 `vrbac.Store` 接口后通过 `vrbac.WithStore(...)` 注入即可：

```go
type Store interface {
	Load(ctx context.Context, policies []Policy) error
	Has(ctx context.Context, policy Policy) (bool, error)
	Add(ctx context.Context, policies ...Policy) error
	Remove(ctx context.Context, policies ...Policy) error
	Update(ctx context.Context, oldPolicy, newPolicy Policy) error
	ReplaceRole(ctx context.Context, role string, policies []Policy) error
	RemoveRole(ctx context.Context, role string) error
	GetRolePolicies(ctx context.Context, role string) ([]Policy, error)
}
```

接入建议：
- **Memcached**：按角色 key `vrbac:role:{role}` 存储该角色的权限集合（JSON / Gob 编码）。
