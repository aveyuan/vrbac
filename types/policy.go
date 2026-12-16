package types

import (
	"errors"
	"strings"
)

var (
	// ErrEmptyRole 角色为空时返回。
	ErrEmptyRole = errors.New("vrbac: role cannot be empty")
	// ErrRoleMismatch 批量替换角色权限时，规则中的角色与目标角色不一致。
	ErrRoleMismatch = errors.New("vrbac: policy role does not match target role")
	// ErrNoAdapter 未配置持久化 Adapter 时调用 LoadPolicy 返回。
	ErrNoAdapter = errors.New("vrbac: persistence adapter is not configured")
	// ErrInvalidDelimiter 规则字段包含保留分隔符 ":" 时返回。
	ErrInvalidDelimiter = errors.New("vrbac: policy fields cannot contain ':'")
)

// Policy 表示一条权限规则：角色 + 最多三级固定权限标识 (V0, V1, V2)。
type Policy struct {
	Role string
	V0   string
	V1   string
	V2   string
}

// NewPolicy 通过角色和最多 3 个权限片段构造一条 Policy。
// 超出 3 个的部分会被忽略。
func NewPolicy(role string, v ...string) Policy {
	p := Policy{Role: role}
	if len(v) > 0 {
		p.V0 = v[0]
	}
	if len(v) > 1 {
		p.V1 = v[1]
	}
	if len(v) > 2 {
		p.V2 = v[2]
	}
	return p
}

// Validate 校验规则是否合法（角色非空，且各字段不包含保留分隔符 ":"）。
func (p Policy) Validate() error {
	if p.Role == "" {
		return ErrEmptyRole
	}
	if strings.Contains(p.Role, ":") ||
		strings.Contains(p.V0, ":") ||
		strings.Contains(p.V1, ":") ||
		strings.Contains(p.V2, ":") {
		return ErrInvalidDelimiter
	}
	return nil
}

// PermKey 返回不包含角色的权限唯一键（如 "user:read" 或 "api:user:read"），
// 自动忽略尾部的空层级，便于按角色分组存储（如 Memory / Redis Set / Memcached）。
func (p Policy) PermKey() string {
	parts := []string{p.V0, p.V1, p.V2}
	end := len(parts)
	for end > 0 && parts[end-1] == "" {
		end--
	}
	return strings.Join(parts[:end], ":")
}

// Key 返回包含角色的完整唯一键（如 "admin:user:read"）。
func (p Policy) Key() string {
	permKey := p.PermKey()
	if permKey == "" {
		return p.Role
	}
	return p.Role + ":" + permKey
}
