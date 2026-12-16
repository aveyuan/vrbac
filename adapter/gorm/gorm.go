package gorm

import (
	"context"
	"errors"

	"github.com/aveyuan/vrbac/types"
	"gorm.io/gorm"
	"gorm.io/gorm/clause"
)

// ErrNilDB 当传入的 *gorm.DB 为 nil 时返回。
var ErrNilDB = errors.New("vrbac/adapter/gorm: gorm.DB cannot be nil")

// Rbac 是 GORM 对应的数据库表模型。
type Rbac struct {
	Role string `gorm:"column:role;type:varchar(64);uniqueIndex:idx_rbac,priority:1;comment:角色ID"`
	V0   string `gorm:"column:v0;type:varchar(128);uniqueIndex:idx_rbac,priority:2;comment:权限1"`
	V1   string `gorm:"column:v1;type:varchar(128);uniqueIndex:idx_rbac,priority:3;comment:权限2"`
	V2   string `gorm:"column:v2;type:varchar(128);uniqueIndex:idx_rbac,priority:4;comment:权限3"`
}

// Adapter 是基于 GORM 的 vrbac.Adapter 持久化实现。
type Adapter struct {
	db        *gorm.DB
	tableName string
}

var _ types.Adapter = (*Adapter)(nil)

// Option 用于配置 GORM Adapter。
type Option func(*Adapter)

// WithTableName 自定义权限表名（默认使用 GORM 对 Rbac 结构体推导的表名 rbacs）。
func WithTableName(name string) Option {
	return func(a *Adapter) {
		a.tableName = name
	}
}

// New 创建 GORM 持久化适配器。
func New(db *gorm.DB, opts ...Option) (*Adapter, error) {
	if db == nil {
		return nil, ErrNilDB
	}
	a := &Adapter{db: db}
	for _, opt := range opts {
		if opt != nil {
			opt(a)
		}
	}
	return a, nil
}

func (a *Adapter) session(ctx context.Context) *gorm.DB {
	tx := a.db.WithContext(ctx)
	if a.tableName != "" {
		tx = tx.Table(a.tableName)
	}
	return tx
}

func (a *Adapter) sessionWithTx(tx *gorm.DB) *gorm.DB {
	s := tx.Session(&gorm.Session{NewDB: true})
	if a.tableName != "" {
		return s.Table(a.tableName)
	}
	return s
}

// Init 自动迁移权限表结构。
func (a *Adapter) Init(ctx context.Context) error {
	return a.session(ctx).AutoMigrate(&Rbac{})
}

// LoadPolicies 从数据库加载全部规则。
func (a *Adapter) LoadPolicies(ctx context.Context) ([]types.Policy, error) {
	var rows []Rbac
	if err := a.session(ctx).Find(&rows).Error; err != nil {
		return nil, err
	}
	policies := make([]types.Policy, 0, len(rows))
	for _, r := range rows {
		policies = append(policies, types.Policy{
			Role: r.Role,
			V0:   r.V0,
			V1:   r.V1,
			V2:   r.V2,
		})
	}
	return policies, nil
}

// AddPolicies 批量新增权限规则（遇到唯一索引冲突时忽略，保证幂等）。
func (a *Adapter) AddPolicies(ctx context.Context, policies ...types.Policy) error {
	if len(policies) == 0 {
		return nil
	}
	rows := toRows(policies)
	return a.session(ctx).
		Clauses(clause.OnConflict{DoNothing: true}).
		Create(&rows).Error
}

// RemovePolicies 批量删除权限规则。
func (a *Adapter) RemovePolicies(ctx context.Context, policies ...types.Policy) error {
	if len(policies) == 0 {
		return nil
	}
	return a.db.WithContext(ctx).Transaction(func(tx *gorm.DB) error {
		for _, p := range policies {
			if err := a.sessionWithTx(tx).
				Where("role = ? AND v0 = ? AND v1 = ? AND v2 = ?", p.Role, p.V0, p.V1, p.V2).
				Delete(&Rbac{}).Error; err != nil {
				return err
			}
		}
		return nil
	})
}

// UpdatePolicy 在事务中将 oldPolicy 替换为 newPolicy。
func (a *Adapter) UpdatePolicy(ctx context.Context, oldPolicy, newPolicy types.Policy) error {
	return a.db.WithContext(ctx).Transaction(func(tx *gorm.DB) error {
		if err := a.sessionWithTx(tx).
			Where("role = ? AND v0 = ? AND v1 = ? AND v2 = ?",
				oldPolicy.Role, oldPolicy.V0, oldPolicy.V1, oldPolicy.V2).
			Delete(&Rbac{}).Error; err != nil {
			return err
		}
		row := toRow(newPolicy)
		return a.sessionWithTx(tx).Clauses(clause.OnConflict{DoNothing: true}).Create(&row).Error
	})
}

// ReplaceRolePolicies 在事务中清空目标角色并写入新的权限规则集。
func (a *Adapter) ReplaceRolePolicies(ctx context.Context, role string, policies []types.Policy) error {
	return a.db.WithContext(ctx).Transaction(func(tx *gorm.DB) error {
		if err := a.sessionWithTx(tx).Where("role = ?", role).Delete(&Rbac{}).Error; err != nil {
			return err
		}
		if len(policies) == 0 {
			return nil
		}
		rows := toRows(policies)
		return a.sessionWithTx(tx).Clauses(clause.OnConflict{DoNothing: true}).Create(&rows).Error
	})
}

// RemoveRolePolicies 删除指定角色的全部权限规则。
func (a *Adapter) RemoveRolePolicies(ctx context.Context, role string) error {
	return a.session(ctx).Where("role = ?", role).Delete(&Rbac{}).Error
}

func toRow(p types.Policy) Rbac {
	return Rbac{
		Role: p.Role,
		V0:   p.V0,
		V1:   p.V1,
		V2:   p.V2,
	}
}

func toRows(policies []types.Policy) []Rbac {
	rows := make([]Rbac, 0, len(policies))
	for _, p := range policies {
		rows = append(rows, toRow(p))
	}
	return rows
}
