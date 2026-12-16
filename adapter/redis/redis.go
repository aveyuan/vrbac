package redis

import (
	"context"
	"errors"
	"strings"

	"github.com/aveyuan/vrbac/types"
	goredis "github.com/redis/go-redis/v9"
)

const defaultKeyPrefix = "vrbac"

// ErrNilClient 当传入的 Redis 客户端为 nil 时返回。
var ErrNilClient = errors.New("vrbac/adapter/redis: redis client cannot be nil")

// replaceSetScript 在单个 Key 上原子执行 DEL + 分批 SADD，
// 避免并发 Enforce 读到瞬间空集合，且仅操作单 Key，完全兼容 Redis Cluster。
var replaceSetScript = goredis.NewScript(`
redis.call('DEL', KEYS[1])
if #ARGV > 0 then
	for i = 1, #ARGV, 1000 do
		local last = i + 999
		if last > #ARGV then
			last = #ARGV
		end
		redis.call('SADD', KEYS[1], unpack(ARGV, i, last))
	end
end
return 1
`)

// Store 是基于 go-redis 的 vrbac.Store 实现，支持单节点、哨兵与集群（redis.UniversalClient）。
//
// 存储结构：
//   - {prefix}:roles       (Set) 存储所有存在权限的角色名，供 Load 全量替换时清理旧键
//   - {prefix}:role:{role} (Set) 存储该角色下的权限键（Policy.PermKey()）
type Store struct {
	client    goredis.UniversalClient
	keyPrefix string
}

var _ types.Store = (*Store)(nil)

// Option 用于配置 Redis Store。
type Option func(*Store)

// WithKeyPrefix 自定义 Redis Key 前缀（默认为 "vrbac"）。
func WithKeyPrefix(prefix string) Option {
	return func(s *Store) {
		prefix = strings.TrimRight(strings.TrimSpace(prefix), ":")
		if prefix != "" {
			s.keyPrefix = prefix
		}
	}
}

// New 创建 Redis 运行时权限存储。
func New(client goredis.UniversalClient, opts ...Option) (*Store, error) {
	if client == nil {
		return nil, ErrNilClient
	}
	s := &Store{
		client:    client,
		keyPrefix: defaultKeyPrefix,
	}
	for _, opt := range opts {
		if opt != nil {
			opt(s)
		}
	}
	return s, nil
}

func (s *Store) rolesIndexKey() string {
	return s.keyPrefix + ":roles"
}

func (s *Store) roleKey(role string) string {
	return s.keyPrefix + ":role:" + role
}

// Load 用全量规则覆盖 Redis 中的当前权限数据。
// 对仍存在的角色通过单 Key Lua 脚本原子替换，避免并发鉴权出现瞬间无权限空窗；
// 对已移除的旧角色执行删除并同步更新角色索引集合。
func (s *Store) Load(ctx context.Context, policies []types.Policy) error {
	oldRoles, err := s.client.SMembers(ctx, s.rolesIndexKey()).Result()
	if err != nil {
		return err
	}

	grouped := groupPolicies(policies)

	// 1. 原子替换每个新角色的权限集合
	newRoles := make([]any, 0, len(grouped))
	for role, members := range grouped {
		newRoles = append(newRoles, role)
		if err := replaceSetScript.Run(ctx, s.client, []string{s.roleKey(role)}, members...).Err(); err != nil {
			return err
		}
	}

	// 2. 删除已不再存在的旧角色集合
	var removedRoles []string
	for _, role := range oldRoles {
		if _, exists := grouped[role]; !exists {
			removedRoles = append(removedRoles, role)
		}
	}
	if len(removedRoles) > 0 {
		pipe := s.client.Pipeline()
		for _, role := range removedRoles {
			pipe.Del(ctx, s.roleKey(role))
		}
		if _, err := pipe.Exec(ctx); err != nil {
			return err
		}
	}

	// 3. 原子更新角色索引集合
	return replaceSetScript.Run(ctx, s.client, []string{s.rolesIndexKey()}, newRoles...).Err()
}

// Has 判断指定规则是否存在（精确匹配）。
func (s *Store) Has(ctx context.Context, policy types.Policy) (bool, error) {
	return s.client.SIsMember(ctx, s.roleKey(policy.Role), policy.PermKey()).Result()
}

// Add 新增一条或多条规则（幂等）。
func (s *Store) Add(ctx context.Context, policies ...types.Policy) error {
	if len(policies) == 0 {
		return nil
	}

	grouped := groupPolicies(policies)
	pipe := s.client.Pipeline()
	roles := make([]any, 0, len(grouped))
	for role, members := range grouped {
		roles = append(roles, role)
		pipe.SAdd(ctx, s.roleKey(role), members...)
	}
	pipe.SAdd(ctx, s.rolesIndexKey(), roles...)

	_, err := pipe.Exec(ctx)
	return err
}

// Remove 删除一条或多条规则。
func (s *Store) Remove(ctx context.Context, policies ...types.Policy) error {
	if len(policies) == 0 {
		return nil
	}

	grouped := groupPolicies(policies)
	pipe := s.client.Pipeline()
	for role, members := range grouped {
		pipe.SRem(ctx, s.roleKey(role), members...)
	}

	_, err := pipe.Exec(ctx)
	return err
}

// Update 将 oldPolicy 替换为 newPolicy。
func (s *Store) Update(ctx context.Context, oldPolicy, newPolicy types.Policy) error {
	pipe := s.client.Pipeline()
	pipe.SRem(ctx, s.roleKey(oldPolicy.Role), oldPolicy.PermKey())
	pipe.SAdd(ctx, s.roleKey(newPolicy.Role), newPolicy.PermKey())
	pipe.SAdd(ctx, s.rolesIndexKey(), newPolicy.Role)

	_, err := pipe.Exec(ctx)
	return err
}

// ReplaceRole 原子替换指定角色下的全部规则；policies 为空时清空该角色。
func (s *Store) ReplaceRole(ctx context.Context, role string, policies []types.Policy) error {
	if len(policies) == 0 {
		return s.RemoveRole(ctx, role)
	}

	members := make([]any, 0, len(policies))
	for _, p := range policies {
		members = append(members, p.PermKey())
	}
	if err := replaceSetScript.Run(ctx, s.client, []string{s.roleKey(role)}, members...).Err(); err != nil {
		return err
	}
	return s.client.SAdd(ctx, s.rolesIndexKey(), role).Err()
}

// RemoveRole 删除指定角色下的全部规则。
func (s *Store) RemoveRole(ctx context.Context, role string) error {
	pipe := s.client.Pipeline()
	pipe.Del(ctx, s.roleKey(role))
	pipe.SRem(ctx, s.rolesIndexKey(), role)

	_, err := pipe.Exec(ctx)
	return err
}

// GetRolePolicies 获取指定角色下的全部规则。
func (s *Store) GetRolePolicies(ctx context.Context, role string) ([]types.Policy, error) {
	members, err := s.client.SMembers(ctx, s.roleKey(role)).Result()
	if err != nil {
		return nil, err
	}
	if len(members) == 0 {
		return nil, nil
	}

	res := make([]types.Policy, 0, len(members))
	for _, m := range members {
		if m == "" {
			res = append(res, types.Policy{Role: role})
			continue
		}
		parts := strings.SplitN(m, ":", 3)
		res = append(res, types.NewPolicy(role, parts...))
	}
	return res, nil
}

func groupPolicies(policies []types.Policy) map[string][]any {
	grouped := make(map[string][]any)
	for _, p := range policies {
		grouped[p.Role] = append(grouped[p.Role], p.PermKey())
	}
	return grouped
}
