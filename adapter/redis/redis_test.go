package redis_test

import (
	"context"
	"errors"
	"testing"

	"github.com/alicebob/miniredis/v2"
	"github.com/aveyuan/vrbac"
	redisstore "github.com/aveyuan/vrbac/adapter/redis"
	goredis "github.com/redis/go-redis/v9"
)

func setupTestRedisStore(t *testing.T, opts ...redisstore.Option) (*redisstore.Store, *miniredis.Miniredis) {
	t.Helper()
	mr := miniredis.RunT(t)
	client := goredis.NewClient(&goredis.Options{Addr: mr.Addr()})
	t.Cleanup(func() {
		_ = client.Close()
	})
	store, err := redisstore.New(client, opts...)
	if err != nil {
		t.Fatalf("redisstore.New error: %v", err)
	}
	return store, mr
}

func TestNewNilClient(t *testing.T) {
	if _, err := redisstore.New(nil); !errors.Is(err, redisstore.ErrNilClient) {
		t.Fatalf("New(nil) = %v, want ErrNilClient", err)
	}
}

func TestRedisStoreWithVRbac(t *testing.T) {
	ctx := context.Background()
	store, mr := setupTestRedisStore(t, redisstore.WithKeyPrefix("app:auth:"))
	rbac := vrbac.New(vrbac.WithStore(store))

	// 新增单条与批量规则
	if err := rbac.AddPolicy(ctx, vrbac.NewPolicy("admin", "user", "create")); err != nil {
		t.Fatalf("AddPolicy error: %v", err)
	}
	if err := rbac.AddPolicies(ctx,
		vrbac.NewPolicy("admin", "user", "delete"),
		vrbac.NewPolicy("admin", "api", "order", "list"),
		vrbac.NewPolicy("guest", "article", "read"),
	); err != nil {
		t.Fatalf("AddPolicies error: %v", err)
	}

	// 验证自定义前缀生效
	if !mr.Exists("app:auth:role:admin") || !mr.Exists("app:auth:roles") {
		t.Fatalf("expected prefixed redis keys to exist")
	}

	// 精确校验
	assertEnforce(t, rbac, ctx, true, "admin", "user", "create")
	assertEnforce(t, rbac, ctx, true, "admin", "api", "order", "list")
	assertEnforce(t, rbac, ctx, true, "guest", "article", "read")
	assertEnforce(t, rbac, ctx, false, "admin", "user")
	assertEnforce(t, rbac, ctx, false, "guest", "user", "create")

	// 更新规则
	if err := rbac.UpdatePolicy(ctx,
		vrbac.NewPolicy("admin", "user", "delete"),
		vrbac.NewPolicy("admin", "user", "update"),
	); err != nil {
		t.Fatalf("UpdatePolicy error: %v", err)
	}
	assertEnforce(t, rbac, ctx, false, "admin", "user", "delete")
	assertEnforce(t, rbac, ctx, true, "admin", "user", "update")

	// 删除单条
	if err := rbac.RemovePolicy(ctx, vrbac.NewPolicy("admin", "user", "create")); err != nil {
		t.Fatalf("RemovePolicy error: %v", err)
	}
	assertEnforce(t, rbac, ctx, false, "admin", "user", "create")

	// 替换角色全部规则
	if err := rbac.SetRolePolicies(ctx, "admin", []vrbac.Policy{
		{V0: "sys", V1: "config"},
		{V0: "sys", V1: "log", V2: "export"},
	}); err != nil {
		t.Fatalf("SetRolePolicies error: %v", err)
	}
	assertEnforce(t, rbac, ctx, false, "admin", "user", "update")
	assertEnforce(t, rbac, ctx, true, "admin", "sys", "config")
	assertEnforce(t, rbac, ctx, true, "admin", "sys", "log", "export")

	// 获取角色全部规则
	gotPolicies, err := rbac.GetRolePolicies(ctx, "admin")
	if err != nil {
		t.Fatalf("GetRolePolicies error: %v", err)
	}
	if len(gotPolicies) != 2 {
		t.Fatalf("GetRolePolicies len = %d, want 2", len(gotPolicies))
	}

	// 删除整个角色
	if err := rbac.RemoveRole(ctx, "admin"); err != nil {
		t.Fatalf("RemoveRole error: %v", err)
	}
	assertEnforce(t, rbac, ctx, false, "admin", "sys", "config")
	assertEnforce(t, rbac, ctx, true, "guest", "article", "read")

	// 全量 Load 覆盖（旧的 guest 应被清理）
	if err := store.Load(ctx, []vrbac.Policy{
		vrbac.NewPolicy("editor", "post", "publish"),
	}); err != nil {
		t.Fatalf("store.Load error: %v", err)
	}
	assertEnforce(t, rbac, ctx, false, "guest", "article", "read")
	assertEnforce(t, rbac, ctx, true, "editor", "post", "publish")

	// 全量空 Load 清空所有角色
	if err := store.Load(ctx, nil); err != nil {
		t.Fatalf("store.Load(nil) error: %v", err)
	}
	assertEnforce(t, rbac, ctx, false, "editor", "post", "publish")
}

func assertEnforce(t *testing.T, rbac *vrbac.VRbac, ctx context.Context, want bool, role string, perms ...string) {
	t.Helper()
	got, err := rbac.Enforce(ctx, role, perms...)
	if err != nil {
		t.Fatalf("Enforce(%q, %v) unexpected error: %v", role, perms, err)
	}
	if got != want {
		t.Errorf("Enforce(%q, %v) = %v, want %v", role, perms, got, want)
	}
}
