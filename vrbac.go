package vrbac


import (
	"strings"
	"sync"

	"gorm.io/gorm"
)

type VRbac struct {
	gorm *gorm.DB
	mp   map[string]struct{}
	lock sync.Mutex
}

type Rbac struct {
	Role string `gorm:"column:role;type:varchar(20);uniqueIndex:idx_rbac,priority:1;comment:角色ID"`
	V0   string `gorm:"column:v0;type:varchar(50);uniqueIndex:idx_rbac,priority:2;comment:权限1"`
	V1   string `gorm:"column:v1;type:varchar(50);uniqueIndex:idx_rbac,priority:3;comment:权限2"`
	V2   string `gorm:"column:v2;type:varchar(50);uniqueIndex:idx_rbac,priority:4;comment:权限3"`
}

// NewVRbac 初始化rbac
func NewVRbac(gorm *gorm.DB) *VRbac {
	if gorm == nil {
		panic("GORM 连接为空")
	}
	return &VRbac{
		gorm: gorm,
	}
}

// Init 初始化RBAC
func (t *VRbac) Init() error {
	return t.gorm.AutoMigrate(&Rbac{})
}

// LoadPolicy 载入规则
func (t *VRbac) LoadPolicy() error {
	var all []*Rbac
	if err := t.gorm.Find(&all).Error; err != nil {
		return err
	}
	if len(all) == 0 {
		return nil
	}
	var mp map[string]struct{} = make(map[string]struct{}, len(all))
	for _, v := range all {
		var rule []string = []string{v.Role, v.V0, v.V1}
		if v.V2 != "" {
			rule = append(rule, v.V2)
		}
		mp[strings.Join(rule, ":")] = struct{}{}
	}
	t.lock.Lock()
	t.mp = mp
	t.lock.Unlock()
	return nil
}

// Enforce 权限验证
func (t *VRbac) Enforce(role string, v ...string) bool {
	var rule []string = []string{role}
	rule = append(rule, v...)
	if _, ok := t.mp[strings.Join(rule, ":")]; ok {
		return true
	}
	return false
}

// AddRbac 添加RBAC
func (t *VRbac) AddRbac(role string, v []string) error {
	one := &Rbac{
		Role: role,
		V0: func() string {
			if len(v) > 1 {
				return v[0]
			}
			return ""
		}(),
		V1: func() string {
			if len(v) > 2 {
				return v[1]
			}
			return ""
		}(),
		V2: func() string {
			if len(v) > 3 {
				return v[2]
			}
			return ""
		}(),
	}
	var rule []string = []string{one.Role, one.V0, one.V1}
	if one.V2 != "" {
		rule = append(rule, one.V2)
	}
	t.lock.Lock()
	t.mp[strings.Join(rule, ":")] = struct{}{}
	t.lock.Unlock()

	return t.gorm.Create(&one).Error
}

// AddRbac 添加RBAC
func (t *VRbac) AddRbacs(role string, v [][]string) error {
	var all []*Rbac
	for _, v := range v {
		all = append(all, &Rbac{
			Role: role,
			V0: func() string {
				if len(v) > 1 {
					return v[0]
				}
				return ""
			}(),
			V1: func() string {
				if len(v) > 2 {
					return v[1]
				}
				return ""
			}(),
			V2: func() string {
				if len(v) > 3 {
					return v[2]
				}
				return ""
			}(),
		})
	}
	if err := t.gorm.Create(&all).Error; err != nil {
		return err
	}

	t.lock.Lock()
	defer t.lock.Unlock()
	for _, v := range all {
		var rule []string = []string{v.Role, v.V0, v.V1}
		if v.V2 != "" {
			rule = append(rule, v.V2)
		}
		t.mp[strings.Join(rule, ":")] = struct{}{}
	}

	return nil
}

func (t *VRbac) RemoveRbacRole(role string) error {
	if err := t.gorm.Delete(new(Rbac), "role = ?", role).Error; err != nil {
		return err
	}
	return t.LoadPolicy()
}

// AddRbacsCExt 添加RBAC并清空角色
func (t *VRbac) AutoAddRbacs(role string, v [][]string) error {
	tx := t.gorm.Begin()
	if err := tx.Delete(new(Rbac), "role = ?", role).Error; err != nil {
		tx.Rollback()
		return err
	}
	if v != nil || len(v) > 0 {
		var all []*Rbac
		for _, v2 := range v {
			all = append(all, &Rbac{
				Role: role,
				V0: func() string {
					if len(v2) > 0 {
						return v2[0]
					}
					return ""
				}(),
				V1: func() string {
					if len(v2) > 1 {
						return v2[1]
					}
					return ""
				}(),
				V2: func() string {
					if len(v2) > 2 {
						return v2[2]
					}
					return ""
				}(),
			})
		}

		if err := tx.Create(&all).Error; err != nil {
			tx.Rollback()
			return err
		}
	}

	tx.Commit()

	return t.LoadPolicy()

}
