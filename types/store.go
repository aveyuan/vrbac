package types

import "context"

// Store 定义运行时权限存储与查询接口。
// 库默认提供基于内存的 adapter/memory；用户也可使用 adapter/redis 或自行接入 Memcached 等存储。
type Store interface {
	// Load 用全量规则覆盖当前存储中的全部数据。
	Load(ctx context.Context, policies []Policy) error

	// Has 判断指定规则是否存在（精确匹配）。
	Has(ctx context.Context, policy Policy) (bool, error)

	// Add 新增一条或多条规则（应为幂等操作）。
	Add(ctx context.Context, policies ...Policy) error

	// Remove 删除一条或多条规则（不存在时应忽略）。
	Remove(ctx context.Context, policies ...Policy) error

	// Update 将 oldPolicy 替换为 newPolicy。
	Update(ctx context.Context, oldPolicy, newPolicy Policy) error

	// ReplaceRole 用新的规则集覆盖指定角色的全部规则；policies 为空时等价于清空该角色。
	ReplaceRole(ctx context.Context, role string, policies []Policy) error

	// RemoveRole 删除指定角色下的全部规则。
	RemoveRole(ctx context.Context, role string) error

	// GetRolePolicies 获取指定角色下的全部规则。
	GetRolePolicies(ctx context.Context, role string) ([]Policy, error)
}
