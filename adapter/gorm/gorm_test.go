package gorm_test

import (
	"context"
	"database/sql"
	"errors"
	"strings"
	"sync"
	"testing"

	gormadapter "github.com/aveyuan/vrbac/adapter/gorm"
	"github.com/aveyuan/vrbac/types"
	"gorm.io/gorm"
	"gorm.io/gorm/callbacks"
	"gorm.io/gorm/clause"
	"gorm.io/gorm/logger"
	"gorm.io/gorm/schema"
)

type recordedSQL struct {
	query string
	args  []any
}

// recordingPool 实现 gorm.ConnPool 和 gorm.TxBeginner，用于在零外部驱动依赖下捕获生成的 SQL。
type recordingPool struct {
	mu      sync.Mutex
	queries []recordedSQL
}

func (p *recordingPool) record(query string, args ...any) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.queries = append(p.queries, recordedSQL{query: query, args: args})
}

func (p *recordingPool) reset() {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.queries = nil
}

func (p *recordingPool) all() []recordedSQL {
	p.mu.Lock()
	defer p.mu.Unlock()
	out := make([]recordedSQL, len(p.queries))
	copy(out, p.queries)
	return out
}

func (p *recordingPool) PrepareContext(ctx context.Context, query string) (*sql.Stmt, error) {
	return nil, nil
}

func (p *recordingPool) ExecContext(ctx context.Context, query string, args ...any) (sql.Result, error) {
	p.record(query, args...)
	return fakeResult{}, nil
}

func (p *recordingPool) QueryContext(ctx context.Context, query string, args ...any) (*sql.Rows, error) {
	p.record(query, args...)
	return nil, nil
}

func (p *recordingPool) QueryRowContext(ctx context.Context, query string, args ...any) *sql.Row {
	p.record(query, args...)
	return nil
}

type recordingTx struct {
	*recordingPool
}

func (p *recordingPool) BeginTx(ctx context.Context, opts *sql.TxOptions) (gorm.ConnPool, error) {
	return &recordingTx{recordingPool: p}, nil
}

func (t *recordingTx) Commit() error   { return nil }
func (t *recordingTx) Rollback() error { return nil }

type fakeResult struct{}

func (fakeResult) LastInsertId() (int64, error) { return 0, nil }
func (fakeResult) RowsAffected() (int64, error) { return 1, nil }

type fakeDialector struct {
	pool *recordingPool
}

func (d fakeDialector) Name() string { return "fake" }
func (d fakeDialector) Initialize(db *gorm.DB) error {
	db.ConnPool = d.pool
	callbacks.RegisterDefaultCallbacks(db, &callbacks.Config{})
	return nil
}
func (d fakeDialector) Migrator(db *gorm.DB) gorm.Migrator { return nil }
func (d fakeDialector) DataTypeOf(field *schema.Field) string {
	return string(field.DataType)
}
func (d fakeDialector) DefaultValueOf(*schema.Field) clause.Expression {
	return clause.Expr{SQL: "DEFAULT"}
}
func (d fakeDialector) BindVarTo(writer clause.Writer, stmt *gorm.Statement, v any) {
	writer.WriteByte('?')
}
func (d fakeDialector) QuoteTo(writer clause.Writer, str string) {
	writer.WriteByte('`')
	writer.WriteString(str)
	writer.WriteByte('`')
}
func (d fakeDialector) Explain(sql string, vars ...any) string {
	return logger.ExplainSQL(sql, nil, `'`, vars...)
}

func openFakeGorm(t *testing.T) (*gorm.DB, *recordingPool) {
	t.Helper()
	pool := &recordingPool{}
	db, err := gorm.Open(fakeDialector{pool: pool}, &gorm.Config{
		Logger: logger.Discard,
	})
	if err != nil {
		t.Fatalf("gorm.Open fake error: %v", err)
	}
	return db, pool
}

func TestNewNilDB(t *testing.T) {
	if _, err := gormadapter.New(nil); !errors.Is(err, gormadapter.ErrNilDB) {
		t.Fatalf("New(nil) = %v, want ErrNilDB", err)
	}
}

func TestGormAdapterCustomTableSessionIsolation(t *testing.T) {
	ctx := context.Background()
	db, pool := openFakeGorm(t)

	adapter, err := gormadapter.New(db, gormadapter.WithTableName("custom_rbacs"))
	if err != nil {
		t.Fatalf("gormadapter.New error: %v", err)
	}

	// 1. 批量删除时，每条 DELETE 必须只含自身的 4 个参数，不能累加前一条的 WHERE 条件
	if err := adapter.RemovePolicies(ctx,
		types.NewPolicy("admin", "user", "create"),
		types.NewPolicy("admin", "user", "delete"),
	); err != nil {
		t.Fatalf("RemovePolicies error: %v", err)
	}
	qs := pool.all()
	if len(qs) != 2 {
		t.Fatalf("RemovePolicies executed %d queries, want 2", len(qs))
	}
	for i, q := range qs {
		if !strings.Contains(q.query, "`custom_rbacs`") {
			t.Errorf("query[%d] missing custom table: %s", i, q.query)
		}
		if len(q.args) != 4 {
			t.Errorf("query[%d] args len = %d (%v), want 4 (possible WHERE leak): %s", i, len(q.args), q.args, q.query)
		}
	}

	// 2. UpdatePolicy：先 DELETE 旧规则，再 INSERT 新规则（INSERT 不应携带 DELETE 的 WHERE 条件）
	pool.reset()
	if err := adapter.UpdatePolicy(ctx,
		types.NewPolicy("admin", "user", "delete"),
		types.NewPolicy("admin", "user", "update"),
	); err != nil {
		t.Fatalf("UpdatePolicy error: %v", err)
	}
	qs = pool.all()
	if len(qs) != 2 {
		t.Fatalf("UpdatePolicy executed %d queries, want 2", len(qs))
	}
	if !strings.HasPrefix(qs[0].query, "DELETE FROM `custom_rbacs`") || len(qs[0].args) != 4 {
		t.Errorf("UpdatePolicy query[0] unexpected: %s (%v)", qs[0].query, qs[0].args)
	}
	if !strings.HasPrefix(qs[1].query, "INSERT INTO `custom_rbacs`") || strings.Contains(qs[1].query, "WHERE") {
		t.Errorf("UpdatePolicy query[1] unexpected: %s (%v)", qs[1].query, qs[1].args)
	}

	// 3. ReplaceRolePolicies：先按角色 DELETE，再批量 INSERT
	pool.reset()
	if err := adapter.ReplaceRolePolicies(ctx, "admin", []types.Policy{
		types.NewPolicy("admin", "sys", "config"),
		types.NewPolicy("admin", "sys", "log"),
	}); err != nil {
		t.Fatalf("ReplaceRolePolicies error: %v", err)
	}
	qs = pool.all()
	if len(qs) != 2 {
		t.Fatalf("ReplaceRolePolicies executed %d queries, want 2", len(qs))
	}
	if !strings.HasPrefix(qs[0].query, "DELETE FROM `custom_rbacs`") || len(qs[0].args) != 1 {
		t.Errorf("ReplaceRolePolicies query[0] unexpected: %s (%v)", qs[0].query, qs[0].args)
	}
	if !strings.HasPrefix(qs[1].query, "INSERT INTO `custom_rbacs`") || strings.Contains(qs[1].query, "WHERE") {
		t.Errorf("ReplaceRolePolicies query[1] unexpected: %s (%v)", qs[1].query, qs[1].args)
	}
}
