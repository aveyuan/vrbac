package memory

import (
	"context"
	"sync"

	"github.com/aveyuan/vrbac/types"
)

// Store 是基于内存的 vrbac.Store 适配实现，并发安全，零外部依赖。
// 内部按角色分组存储，使得单条校验、单角色替换和删除均保持高效。
type Store struct {
	mu    sync.RWMutex
	roles map[string]map[string]types.Policy
}

var _ types.Store = (*Store)(nil)

// New 创建一个空的内存权限存储适配器。
func New() *Store {
	return &Store{
		roles: make(map[string]map[string]types.Policy),
	}
}

// Load 用全量规则覆盖当前内存数据。
func (s *Store) Load(ctx context.Context, policies []types.Policy) error {
	if err := ctx.Err(); err != nil {
		return err
	}

	next := make(map[string]map[string]types.Policy)
	for _, p := range policies {
		perms, ok := next[p.Role]
		if !ok {
			perms = make(map[string]types.Policy)
			next[p.Role] = perms
		}
		perms[p.PermKey()] = p
	}

	s.mu.Lock()
	s.roles = next
	s.mu.Unlock()
	return nil
}

// Has 判断指定规则是否存在。
func (s *Store) Has(ctx context.Context, policy types.Policy) (bool, error) {
	if err := ctx.Err(); err != nil {
		return false, err
	}

	s.mu.RLock()
	perms, ok := s.roles[policy.Role]
	if !ok {
		s.mu.RUnlock()
		return false, nil
	}
	_, exists := perms[policy.PermKey()]
	s.mu.RUnlock()
	return exists, nil
}

// Add 新增一条或多条规则（幂等）。
func (s *Store) Add(ctx context.Context, policies ...types.Policy) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if len(policies) == 0 {
		return nil
	}

	s.mu.Lock()
	defer s.mu.Unlock()
	for _, p := range policies {
		perms, ok := s.roles[p.Role]
		if !ok {
			perms = make(map[string]types.Policy)
			s.roles[p.Role] = perms
		}
		perms[p.PermKey()] = p
	}
	return nil
}

// Remove 删除一条或多条规则。
func (s *Store) Remove(ctx context.Context, policies ...types.Policy) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if len(policies) == 0 {
		return nil
	}

	s.mu.Lock()
	defer s.mu.Unlock()
	for _, p := range policies {
		perms, ok := s.roles[p.Role]
		if !ok {
			continue
		}
		delete(perms, p.PermKey())
		if len(perms) == 0 {
			delete(s.roles, p.Role)
		}
	}
	return nil
}

// Update 将 oldPolicy 替换为 newPolicy。
func (s *Store) Update(ctx context.Context, oldPolicy, newPolicy types.Policy) error {
	if err := ctx.Err(); err != nil {
		return err
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	if perms, ok := s.roles[oldPolicy.Role]; ok {
		delete(perms, oldPolicy.PermKey())
		if len(perms) == 0 {
			delete(s.roles, oldPolicy.Role)
		}
	}

	perms, ok := s.roles[newPolicy.Role]
	if !ok {
		perms = make(map[string]types.Policy)
		s.roles[newPolicy.Role] = perms
	}
	perms[newPolicy.PermKey()] = newPolicy
	return nil
}

// ReplaceRole 替换指定角色下的全部规则。
func (s *Store) ReplaceRole(ctx context.Context, role string, policies []types.Policy) error {
	if err := ctx.Err(); err != nil {
		return err
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	if len(policies) == 0 {
		delete(s.roles, role)
		return nil
	}

	perms := make(map[string]types.Policy, len(policies))
	for _, p := range policies {
		perms[p.PermKey()] = p
	}
	s.roles[role] = perms
	return nil
}

// RemoveRole 删除指定角色下的全部规则。
func (s *Store) RemoveRole(ctx context.Context, role string) error {
	if err := ctx.Err(); err != nil {
		return err
	}

	s.mu.Lock()
	delete(s.roles, role)
	s.mu.Unlock()
	return nil
}

// GetRolePolicies 获取指定角色下的全部规则。
func (s *Store) GetRolePolicies(ctx context.Context, role string) ([]types.Policy, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}

	s.mu.RLock()
	defer s.mu.RUnlock()

	perms, ok := s.roles[role]
	if !ok || len(perms) == 0 {
		return nil, nil
	}
	res := make([]types.Policy, 0, len(perms))
	for _, p := range perms {
		res = append(res, p)
	}
	return res, nil
}
