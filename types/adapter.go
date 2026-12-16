package types

import "context"

// Adapter 定义可选的权限持久化适配接口（例如 adapter/gorm、SQL、文件等）。
// 若仅使用纯内存或直接以 Redis 作为主存储，可不配置 Adapter。
type Adapter interface {
	// LoadPolicies 从持久化介质加载全部规则。
	LoadPolicies(ctx context.Context) ([]Policy, error)

	// AddPolicies 持久化新增一条或多条规则（建议幂等处理重复规则）。
	AddPolicies(ctx context.Context, policies ...Policy) error

	// RemovePolicies 持久化删除一条或多条规则。
	RemovePolicies(ctx context.Context, policies ...Policy) error

	// UpdatePolicy 持久化更新单条规则（将 oldPolicy 替换为 newPolicy）。
	UpdatePolicy(ctx context.Context, oldPolicy, newPolicy Policy) error

	// ReplaceRolePolicies 持久化替换指定角色的全部规则（建议在事务中执行）。
	ReplaceRolePolicies(ctx context.Context, role string, policies []Policy) error

	// RemoveRolePolicies 持久化删除指定角色的全部规则。
	RemoveRolePolicies(ctx context.Context, role string) error
}
