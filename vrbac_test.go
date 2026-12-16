package vrbac_test

import (
	"context"
	"errors"
	"sync"
	"testing"

	"github.com/aveyuan/vrbac"
)

func TestPolicyKeys(t *testing.T) {
	cases := []struct {
		p       vrbac.Policy
		permKey string
		fullKey string
	}{
		{vrbac.NewPolicy("admin"), "", "admin"},
		{vrbac.NewPolicy("admin", "user"), "user", "admin:user"},
		{vrbac.NewPolicy("admin", "user", "read"), "user:read", "admin:user:read"},
		{vrbac.NewPolicy("admin", "api", "user", "read"), "api:user:read", "admin:api:user:read"},
		{vrbac.Policy{Role: "admin", V0: "api", V1: "", V2: "read"}, "api::read", "admin:api::read"},
	}

	for _, tc := range cases {
		if got := tc.p.PermKey(); got != tc.permKey {
			t.Errorf("PermKey(%+v) = %q, want %q", tc.p, got, tc.permKey)
		}
		if got := tc.p.Key(); got != tc.fullKey {
			t.Errorf("Key(%+v) = %q, want %q", tc.p, got, tc.fullKey)
		}
	}
}

func TestVRbacMemoryCRUDAndEnforce(t *testing.T) {
	ctx := context.Background()
	rbac := vrbac.New()

	// 未配置 Adapter 时 LoadPolicy 应返回 ErrNoAdapter
	if err := rbac.LoadPolicy(ctx); !errors.Is(err, vrbac.ErrNoAdapter) {
		t.Fatalf("LoadPolicy without adapter = %v, want ErrNoAdapter", err)
	}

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

	// 精确匹配校验
	assertEnforce(t, rbac, ctx, true, "admin", "user", "create")
	assertEnforce(t, rbac, ctx, true, "admin", "user", "delete")
	assertEnforce(t, rbac, ctx, true, "admin", "api", "order", "list")
	assertEnforce(t, rbac, ctx, true, "guest", "article", "read")

	// 不匹配、空角色、超过 3 级权限
	assertEnforce(t, rbac, ctx, false, "admin", "user")
	assertEnforce(t, rbac, ctx, false, "admin", "user", "update")
	assertEnforce(t, rbac, ctx, false, "guest", "user", "create")
	assertEnforce(t, rbac, ctx, false, "", "user", "create")
	assertEnforce(t, rbac, ctx, false, "admin", "a", "b", "c", "d")

	// 多角色任意命中校验 EnforceAny
	ok, err := rbac.EnforceAny(ctx, []string{"guest", "admin"}, "user", "create")
	if err != nil || !ok {
		t.Fatalf("EnforceAny expected (true, nil), got (%v, %v)", ok, err)
	}
	ok, err = rbac.EnforceAny(ctx, []string{"guest", "unknown"}, "user", "create")
	if err != nil || ok {
		t.Fatalf("EnforceAny expected (false, nil), got (%v, %v)", ok, err)
	}

	// 字段包含保留分隔符 ":" 应被拒绝
	if err := rbac.AddPolicy(ctx, vrbac.NewPolicy("admin", "user:create")); !errors.Is(err, vrbac.ErrInvalidDelimiter) {
		t.Fatalf("AddPolicy with colon = %v, want ErrInvalidDelimiter", err)
	}

	// 修改规则
	oldP := vrbac.NewPolicy("admin", "user", "delete")
	newP := vrbac.NewPolicy("admin", "user", "update")
	if err := rbac.UpdatePolicy(ctx, oldP, newP); err != nil {
		t.Fatalf("UpdatePolicy error: %v", err)
	}
	assertEnforce(t, rbac, ctx, false, "admin", "user", "delete")
	assertEnforce(t, rbac, ctx, true, "admin", "user", "update")

	// 删除单条规则
	if err := rbac.RemovePolicy(ctx, vrbac.NewPolicy("admin", "user", "create")); err != nil {
		t.Fatalf("RemovePolicy error: %v", err)
	}
	assertEnforce(t, rbac, ctx, false, "admin", "user", "create")

	// 替换角色全部规则（支持自动补全空 Role）
	if err := rbac.SetRolePolicies(ctx, "admin", []vrbac.Policy{
		{V0: "sys", V1: "config"},
		{Role: "admin", V0: "sys", V1: "log"},
	}); err != nil {
		t.Fatalf("SetRolePolicies error: %v", err)
	}
	assertEnforce(t, rbac, ctx, false, "admin", "user", "update")
	assertEnforce(t, rbac, ctx, true, "admin", "sys", "config")
	assertEnforce(t, rbac, ctx, true, "admin", "sys", "log")
	// 其他角色不受影响
	assertEnforce(t, rbac, ctx, true, "guest", "article", "read")

	// 角色不匹配校验
	if err := rbac.SetRolePolicies(ctx, "admin", []vrbac.Policy{
		{Role: "guest", V0: "sys", V1: "config"},
	}); !errors.Is(err, vrbac.ErrRoleMismatch) {
		t.Fatalf("SetRolePolicies mismatch = %v, want ErrRoleMismatch", err)
	}

	// 获取角色权限
	policies, err := rbac.GetRolePolicies(ctx, "admin")
	if err != nil {
		t.Fatalf("GetRolePolicies error: %v", err)
	}
	if len(policies) != 2 {
		t.Fatalf("GetRolePolicies len = %d, want 2", len(policies))
	}

	// 删除整个角色
	if err := rbac.RemoveRole(ctx, "admin"); err != nil {
		t.Fatalf("RemoveRole error: %v", err)
	}
	assertEnforce(t, rbac, ctx, false, "admin", "sys", "config")
	assertEnforce(t, rbac, ctx, true, "guest", "article", "read")
}

// mockAdapter 模拟持久化层，验证先持久化再写 Store 以及全量 LoadPolicy（含空库清空）行为。
type mockAdapter struct {
	mu       sync.Mutex
	policies map[string]vrbac.Policy
	failNext error
}

func newMockAdapter(initial ...vrbac.Policy) *mockAdapter {
	m := &mockAdapter{policies: make(map[string]vrbac.Policy)}
	for _, p := range initial {
		m.policies[p.Key()] = p
	}
	return m
}

func (m *mockAdapter) LoadPolicies(ctx context.Context) ([]vrbac.Policy, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.failNext != nil {
		err := m.failNext
		m.failNext = nil
		return nil, err
	}
	res := make([]vrbac.Policy, 0, len(m.policies))
	for _, p := range m.policies {
		res = append(res, p)
	}
	return res, nil
}

func (m *mockAdapter) AddPolicies(ctx context.Context, policies ...vrbac.Policy) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.failNext != nil {
		err := m.failNext
		m.failNext = nil
		return err
	}
	for _, p := range policies {
		m.policies[p.Key()] = p
	}
	return nil
}

func (m *mockAdapter) RemovePolicies(ctx context.Context, policies ...vrbac.Policy) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.failNext != nil {
		err := m.failNext
		m.failNext = nil
		return err
	}
	for _, p := range policies {
		delete(m.policies, p.Key())
	}
	return nil
}

func (m *mockAdapter) UpdatePolicy(ctx context.Context, oldPolicy, newPolicy vrbac.Policy) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.failNext != nil {
		err := m.failNext
		m.failNext = nil
		return err
	}
	delete(m.policies, oldPolicy.Key())
	m.policies[newPolicy.Key()] = newPolicy
	return nil
}

func (m *mockAdapter) ReplaceRolePolicies(ctx context.Context, role string, policies []vrbac.Policy) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.failNext != nil {
		err := m.failNext
		m.failNext = nil
		return err
	}
	for k, p := range m.policies {
		if p.Role == role {
			delete(m.policies, k)
		}
	}
	for _, p := range policies {
		m.policies[p.Key()] = p
	}
	return nil
}

func (m *mockAdapter) RemoveRolePolicies(ctx context.Context, role string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.failNext != nil {
		err := m.failNext
		m.failNext = nil
		return err
	}
	for k, p := range m.policies {
		if p.Role == role {
			delete(m.policies, k)
		}
	}
	return nil
}

func TestVRbacWithAdapterConsistency(t *testing.T) {
	ctx := context.Background()
	adapter := newMockAdapter(vrbac.NewPolicy("admin", "order", "read"))
	rbac := vrbac.New(vrbac.WithAdapter(adapter))

	// 从 Adapter 加载
	if err := rbac.LoadPolicy(ctx); err != nil {
		t.Fatalf("LoadPolicy error: %v", err)
	}
	assertEnforce(t, rbac, ctx, true, "admin", "order", "read")

	// Adapter 失败时，Store 不应被污染
	dbErr := errors.New("db write failed")
	adapter.failNext = dbErr
	if err := rbac.AddPolicy(ctx, vrbac.NewPolicy("admin", "order", "delete")); !errors.Is(err, dbErr) {
		t.Fatalf("AddPolicy expected dbErr, got %v", err)
	}
	assertEnforce(t, rbac, ctx, false, "admin", "order", "delete")

	// 清空持久化后重新 LoadPolicy，内存应同步清空
	if err := adapter.RemoveRolePolicies(ctx, "admin"); err != nil {
		t.Fatalf("RemoveRolePolicies error: %v", err)
	}
	if err := rbac.LoadPolicy(ctx); err != nil {
		t.Fatalf("LoadPolicy empty error: %v", err)
	}
	assertEnforce(t, rbac, ctx, false, "admin", "order", "read")
}

func TestVRbacConcurrency(t *testing.T) {
	ctx := context.Background()
	rbac := vrbac.New()
	if err := rbac.AddPolicy(ctx, vrbac.NewPolicy("admin", "user", "read")); err != nil {
		t.Fatalf("AddPolicy error: %v", err)
	}

	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(2)
		go func() {
			defer wg.Done()
			for j := 0; j < 200; j++ {
				_, _ = rbac.Enforce(ctx, "admin", "user", "read")
			}
		}()
		go func() {
			defer wg.Done()
			for j := 0; j < 50; j++ {
				_ = rbac.AddPolicy(ctx, vrbac.NewPolicy("admin", "user", "write"))
				_ = rbac.RemovePolicy(ctx, vrbac.NewPolicy("admin", "user", "write"))
			}
		}()
	}
	wg.Wait()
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
