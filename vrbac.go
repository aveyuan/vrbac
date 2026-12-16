package vrbac

import (
	"context"

	"github.com/aveyuan/vrbac/adapter/memory"
)

// VRbac 是权限验证与管理的核心引擎，统一协调 Store（运行时存储）与可选的 Adapter（持久化）。
type VRbac struct {
	store   Store
	adapter Adapter
}

// Option 用于配置 VRbac 实例。
type Option func(*VRbac)

// WithStore 指定自定义运行时存储（如 adapter/memory、adapter/redis 或自定义 Memcached 实现）。
// 若未指定，默认使用内置的 adapter/memory。
func WithStore(store Store) Option {
	return func(v *VRbac) {
		if store != nil {
			v.store = store
		}
	}
}

// WithAdapter 指定持久化适配器（如 adapter/gorm）。
// 若未指定，VRbac 将仅在 Store 中读写权限规则。
func WithAdapter(adapter Adapter) Option {
	return func(v *VRbac) {
		v.adapter = adapter
	}
}

// New 创建并初始化一个 VRbac 实例，默认启用内存适配器 adapter/memory。
func New(opts ...Option) *VRbac {
	v := &VRbac{
		store: memory.New(),
	}
	for _, opt := range opts {
		if opt != nil {
			opt(v)
		}
	}
	return v
}

// Store 返回当前使用的运行时存储接口。
func (v *VRbac) Store() Store {
	return v.store
}

// Adapter 返回当前使用的持久化适配器（未配置时为 nil）。
func (v *VRbac) Adapter() Adapter {
	return v.adapter
}

// LoadPolicy 从持久化 Adapter 全量加载权限规则并覆盖写入 Store。
func (v *VRbac) LoadPolicy(ctx context.Context) error {
	if v.adapter == nil {
		return ErrNoAdapter
	}
	policies, err := v.adapter.LoadPolicies(ctx)
	if err != nil {
		return err
	}
	return v.store.Load(ctx, policies)
}

// Enforce 校验指定角色是否拥有给定权限（精确匹配，最多支持 3 级权限标识）。
func (v *VRbac) Enforce(ctx context.Context, role string, perms ...string) (bool, error) {
	if role == "" || len(perms) > 3 {
		return false, nil
	}
	return v.store.Has(ctx, NewPolicy(role, perms...))
}

// EnforcePolicy 使用 Policy 结构体校验权限（精确匹配）。
func (v *VRbac) EnforcePolicy(ctx context.Context, policy Policy) (bool, error) {
	if policy.Role == "" {
		return false, nil
	}
	return v.store.Has(ctx, policy)
}

// EnforceAny 校验多个角色中是否任意一个拥有给定权限（命中即返回 true）。
func (v *VRbac) EnforceAny(ctx context.Context, roles []string, perms ...string) (bool, error) {
	if len(roles) == 0 || len(perms) > 3 {
		return false, nil
	}
	for _, role := range roles {
		if role == "" {
			continue
		}
		ok, err := v.store.Has(ctx, NewPolicy(role, perms...))
		if err != nil {
			return false, err
		}
		if ok {
			return true, nil
		}
	}
	return false, nil
}

// AddPolicy 新增单条权限规则。若配置了 Adapter，会先持久化再写入 Store。
func (v *VRbac) AddPolicy(ctx context.Context, policy Policy) error {
	return v.AddPolicies(ctx, policy)
}

// AddPolicies 批量新增权限规则。若配置了 Adapter，会先持久化再写入 Store。
func (v *VRbac) AddPolicies(ctx context.Context, policies ...Policy) error {
	if len(policies) == 0 {
		return nil
	}
	for _, p := range policies {
		if err := p.Validate(); err != nil {
			return err
		}
	}
	if v.adapter != nil {
		if err := v.adapter.AddPolicies(ctx, policies...); err != nil {
			return err
		}
	}
	return v.store.Add(ctx, policies...)
}

// UpdatePolicy 将 oldPolicy 修改为 newPolicy。若配置了 Adapter，会先更新持久化再更新 Store。
func (v *VRbac) UpdatePolicy(ctx context.Context, oldPolicy, newPolicy Policy) error {
	if err := oldPolicy.Validate(); err != nil {
		return err
	}
	if err := newPolicy.Validate(); err != nil {
		return err
	}
	if v.adapter != nil {
		if err := v.adapter.UpdatePolicy(ctx, oldPolicy, newPolicy); err != nil {
			return err
		}
	}
	return v.store.Update(ctx, oldPolicy, newPolicy)
}

// RemovePolicy 删除单条权限规则。
func (v *VRbac) RemovePolicy(ctx context.Context, policy Policy) error {
	return v.RemovePolicies(ctx, policy)
}

// RemovePolicies 批量删除权限规则。
func (v *VRbac) RemovePolicies(ctx context.Context, policies ...Policy) error {
	if len(policies) == 0 {
		return nil
	}
	for _, p := range policies {
		if err := p.Validate(); err != nil {
			return err
		}
	}
	if v.adapter != nil {
		if err := v.adapter.RemovePolicies(ctx, policies...); err != nil {
			return err
		}
	}
	return v.store.Remove(ctx, policies...)
}

// RemoveRole 删除指定角色下的全部权限规则。
func (v *VRbac) RemoveRole(ctx context.Context, role string) error {
	if role == "" {
		return ErrEmptyRole
	}
	if v.adapter != nil {
		if err := v.adapter.RemoveRolePolicies(ctx, role); err != nil {
			return err
		}
	}
	return v.store.RemoveRole(ctx, role)
}

// SetRolePolicies 全量替换指定角色的权限规则（policies 为空时等价于清空该角色）。
// 若某条 policy.Role 为空，会自动填充为目标 role；若不为空且与 role 不一致则返回 ErrRoleMismatch。
func (v *VRbac) SetRolePolicies(ctx context.Context, role string, policies []Policy) error {
	if role == "" {
		return ErrEmptyRole
	}

	normalized := make([]Policy, 0, len(policies))
	for _, p := range policies {
		if p.Role == "" {
			p.Role = role
		} else if p.Role != role {
			return ErrRoleMismatch
		}
		if err := p.Validate(); err != nil {
			return err
		}
		normalized = append(normalized, p)
	}

	if v.adapter != nil {
		if err := v.adapter.ReplaceRolePolicies(ctx, role, normalized); err != nil {
			return err
		}
	}
	return v.store.ReplaceRole(ctx, role, normalized)
}

// GetRolePolicies 从 Store 获取指定角色下的全部权限规则。
func (v *VRbac) GetRolePolicies(ctx context.Context, role string) ([]Policy, error) {
	if role == "" {
		return nil, ErrEmptyRole
	}
	return v.store.GetRolePolicies(ctx, role)
}
