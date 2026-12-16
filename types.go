package vrbac

import "github.com/aveyuan/vrbac/types"

// 重新导出核心类型与接口，调用方只需引入根包 github.com/aveyuan/vrbac 即可。
type (
	Policy  = types.Policy
	Store   = types.Store
	Adapter = types.Adapter
)

var (
	// ErrEmptyRole 角色为空时返回。
	ErrEmptyRole = types.ErrEmptyRole
	// ErrRoleMismatch 批量替换角色权限时，规则中的角色与目标角色不一致。
	ErrRoleMismatch = types.ErrRoleMismatch
	// ErrNoAdapter 未配置持久化 Adapter 时调用 LoadPolicy 返回。
	ErrNoAdapter = types.ErrNoAdapter
	// ErrInvalidDelimiter 规则字段包含保留分隔符 ":" 时返回。
	ErrInvalidDelimiter = types.ErrInvalidDelimiter
)

// NewPolicy 通过角色和最多 3 个权限片段构造一条 Policy。
func NewPolicy(role string, v ...string) Policy {
	return types.NewPolicy(role, v...)
}
