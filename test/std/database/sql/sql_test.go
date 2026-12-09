package sql_test

import (
	"context"
	"database/sql"
	"database/sql/driver"
	"errors"
	"io"
	"reflect"
	"slices"
	"sync"
	"testing"
	"time"
)

const testDriverName = "llgo_std_sql_test_driver"

var registerOnce sync.Once

func openTestDB(t *testing.T) *sql.DB {
	t.Helper()
	registerOnce.Do(func() {
		sql.Register(testDriverName, tinyDriver{})
	})
	db, err := sql.Open(testDriverName, "dsn")
	if err != nil {
		t.Fatalf("sql.Open: %v", err)
	}
	t.Cleanup(func() {
		if err := db.Close(); err != nil {
			t.Errorf("db.Close: %v", err)
		}
	})
	return db
}

type tinyDriver struct{}

func (tinyDriver) Open(name string) (driver.Conn, error) {
	_ = name
	return &tinyConn{}, nil
}

type tinyConn struct{}

func (*tinyConn) Prepare(query string) (driver.Stmt, error) {
	return &tinyStmt{query: query}, nil
}

func (*tinyConn) Close() error { return nil }

func (*tinyConn) Begin() (driver.Tx, error) { return &tinyTx{}, nil }

func (*tinyConn) BeginTx(ctx context.Context, opts driver.TxOptions) (driver.Tx, error) {
	_ = ctx
	_ = opts
	return &tinyTx{}, nil
}

func (*tinyConn) Ping(ctx context.Context) error {
	_ = ctx
	return nil
}

func (*tinyConn) ExecContext(ctx context.Context, query string, args []driver.NamedValue) (driver.Result, error) {
	_ = ctx
	_ = query
	_ = args
	return driver.RowsAffected(1), nil
}

func (*tinyConn) QueryContext(ctx context.Context, query string, args []driver.NamedValue) (driver.Rows, error) {
	_ = ctx
	_ = args
	return rowsForQuery(query), nil
}

func (*tinyConn) PrepareContext(ctx context.Context, query string) (driver.Stmt, error) {
	_ = ctx
	return &tinyStmt{query: query}, nil
}

type tinyStmt struct {
	query string
}

func (*tinyStmt) Close() error { return nil }

func (*tinyStmt) NumInput() int { return -1 }

func (*tinyStmt) Exec(args []driver.Value) (driver.Result, error) {
	_ = args
	return driver.RowsAffected(1), nil
}

func (s *tinyStmt) Query(args []driver.Value) (driver.Rows, error) {
	_ = args
	return rowsForQuery(s.query), nil
}

type tinyTx struct{}

func (*tinyTx) Commit() error   { return nil }
func (*tinyTx) Rollback() error { return nil }

type tinyRows struct {
	cols     []string
	data     [][]driver.Value
	idx      int
	secondRS bool
}

func (r *tinyRows) Columns() []string { return r.cols }

func (*tinyRows) Close() error { return nil }

func (r *tinyRows) HasNextResultSet() bool { return r.secondRS }

func (r *tinyRows) NextResultSet() error {
	if !r.secondRS {
		return io.EOF
	}
	r.secondRS = false
	r.idx = 0
	r.data = [][]driver.Value{{"second", int64(9)}}
	return nil
}

func (r *tinyRows) ColumnTypeDatabaseTypeName(index int) string { return "TEXT" }
func (r *tinyRows) ColumnTypeLength(index int) (int64, bool)     { return 64, true }
func (r *tinyRows) ColumnTypeNullable(index int) (bool, bool)    { return true, true }
func (r *tinyRows) ColumnTypePrecisionScale(index int) (int64, int64, bool) {
	return 10, 2, true
}
func (r *tinyRows) ColumnTypeScanType(index int) reflect.Type { return reflect.TypeOf("") }

func (r *tinyRows) Next(dest []driver.Value) error {
	if r.idx >= len(r.data) {
		return io.EOF
	}
	row := r.data[r.idx]
	r.idx++
	copy(dest, row)
	return nil
}

func rowsForQuery(query string) driver.Rows {
	switch query {
	case "empty":
		return &tinyRows{cols: []string{"v"}, data: nil}
	case "onecol":
		return &tinyRows{cols: []string{"v"}, data: [][]driver.Value{{"ok"}}}
	case "multi":
		return &tinyRows{cols: []string{"s", "n"}, data: [][]driver.Value{{"first", int64(1)}}, secondRS: true}
	default:
		return &tinyRows{cols: []string{"s", "n"}, data: [][]driver.Value{{"hello", int64(7)}}}
	}
}

func TestDBMainPath(t *testing.T) {
	db := openTestDB(t)

	if err := db.Ping(); err != nil {
		t.Fatalf("Ping: %v", err)
	}

	res, err := db.ExecContext(context.Background(), "update", 1)
	if err != nil {
		t.Fatalf("ExecContext: %v", err)
	}
	affected, err := res.RowsAffected()
	if err != nil {
		t.Fatalf("RowsAffected: %v", err)
	}
	if affected != 1 {
		t.Fatalf("RowsAffected = %d, want 1", affected)
	}

	var s string
	var n int64
	if err := db.QueryRowContext(context.Background(), "select").Scan(&s, &n); err != nil {
		t.Fatalf("QueryRowContext.Scan: %v", err)
	}
	if s != "hello" || n != 7 {
		t.Fatalf("row = (%q, %d), want (hello, 7)", s, n)
	}

	if err := db.QueryRowContext(context.Background(), "empty").Scan(&s); !errors.Is(err, sql.ErrNoRows) {
		t.Fatalf("empty QueryRowContext error = %v, want ErrNoRows", err)
	}

	tx, err := db.BeginTx(context.Background(), &sql.TxOptions{ReadOnly: true})
	if err != nil {
		t.Fatalf("BeginTx: %v", err)
	}
	if _, err := tx.ExecContext(context.Background(), "update"); err != nil {
		t.Fatalf("Tx.ExecContext: %v", err)
	}
	if err := tx.Commit(); err != nil {
		t.Fatalf("Tx.Commit: %v", err)
	}
}

func TestConnAndStmt(t *testing.T) {
	db := openTestDB(t)

	conn, err := db.Conn(context.Background())
	if err != nil {
		t.Fatalf("Conn: %v", err)
	}
	defer func() {
		if err := conn.Close(); err != nil {
			t.Errorf("conn.Close: %v", err)
		}
	}()

	stmt, err := conn.PrepareContext(context.Background(), "onecol")
	if err != nil {
		t.Fatalf("PrepareContext: %v", err)
	}
	defer func() {
		if err := stmt.Close(); err != nil {
			t.Errorf("stmt.Close: %v", err)
		}
	}()

	var got string
	if err := stmt.QueryRowContext(context.Background()).Scan(&got); err != nil {
		t.Fatalf("Stmt.QueryRowContext.Scan: %v", err)
	}
	if got != "ok" {
		t.Fatalf("QueryRow got = %q, want ok", got)
	}

	err = conn.Raw(func(driverConn any) error {
		if driverConn == nil {
			t.Fatal("Raw driverConn is nil")
		}
		return nil
	})
	if err != nil {
		t.Fatalf("Conn.Raw: %v", err)
	}
}

func TestNullTypes(t *testing.T) {
	var ns sql.NullString
	if err := ns.Scan("abc"); err != nil {
		t.Fatalf("NullString.Scan: %v", err)
	}
	if !ns.Valid || ns.String != "abc" {
		t.Fatalf("NullString = %+v", ns)
	}

	var ni sql.NullInt64
	if err := ni.Scan(int64(42)); err != nil {
		t.Fatalf("NullInt64.Scan: %v", err)
	}
	if !ni.Valid || ni.Int64 != 42 {
		t.Fatalf("NullInt64 = %+v", ni)
	}
	if v, err := ni.Value(); err != nil || v != int64(42) {
		t.Fatalf("NullInt64.Value = (%v, %v)", v, err)
	}
	if v, err := ns.Value(); err != nil || v != "abc" {
		t.Fatalf("NullString.Value = (%v, %v)", v, err)
	}

	var nb sql.NullBool
	if err := nb.Scan(true); err != nil || !nb.Valid || !nb.Bool {
		t.Fatalf("NullBool.Scan: %+v %v", nb, err)
	}
	if v, err := nb.Value(); err != nil || v != true {
		t.Fatalf("NullBool.Value = (%v, %v)", v, err)
	}
	var nbyte sql.NullByte
	if err := nbyte.Scan(int64(7)); err != nil || !nbyte.Valid || nbyte.Byte != 7 {
		t.Fatalf("NullByte.Scan: %+v %v", nbyte, err)
	}
	if v, err := nbyte.Value(); err != nil || v != int64(7) {
		t.Fatalf("NullByte.Value = (%v, %v)", v, err)
	}
	var nf sql.NullFloat64
	if err := nf.Scan(1.5); err != nil || !nf.Valid || nf.Float64 != 1.5 {
		t.Fatalf("NullFloat64.Scan: %+v %v", nf, err)
	}
	if v, err := nf.Value(); err != nil || v != 1.5 {
		t.Fatalf("NullFloat64.Value = (%v, %v)", v, err)
	}
	var n16 sql.NullInt16
	if err := n16.Scan(int64(16)); err != nil || !n16.Valid || n16.Int16 != 16 {
		t.Fatalf("NullInt16.Scan: %+v %v", n16, err)
	}
	if v, err := n16.Value(); err != nil || v != int64(16) {
		t.Fatalf("NullInt16.Value = (%v, %v)", v, err)
	}
	var n32 sql.NullInt32
	if err := n32.Scan(int64(32)); err != nil || !n32.Valid || n32.Int32 != 32 {
		t.Fatalf("NullInt32.Scan: %+v %v", n32, err)
	}
	if v, err := n32.Value(); err != nil || v != int64(32) {
		t.Fatalf("NullInt32.Value = (%v, %v)", v, err)
	}
	now := time.Unix(1700000000, 0).UTC()
	var nt sql.NullTime
	if err := nt.Scan(now); err != nil || !nt.Valid || !nt.Time.Equal(now) {
		t.Fatalf("NullTime.Scan: %+v %v", nt, err)
	}
	if v, err := nt.Value(); err != nil || !v.(time.Time).Equal(now) {
		t.Fatalf("NullTime.Value = (%v, %v)", v, err)
	}
	var ng sql.Null[string]
	if err := ng.Scan("gen"); err != nil || !ng.Valid || ng.V != "gen" {
		t.Fatalf("Null[string].Scan: %+v %v", ng, err)
	}
	if v, err := ng.Value(); err != nil || v != "gen" {
		t.Fatalf("Null[string].Value = (%v, %v)", v, err)
	}
}

func TestDBBehaviorFullAPI(t *testing.T) {
	db := openTestDB(t)
	if !slices.Contains(sql.Drivers(), testDriverName) {
		t.Fatalf("Drivers() missing %s: %v", testDriverName, sql.Drivers())
	}
	if db.Driver() == nil {
		t.Fatal("db.Driver() nil")
	}
	db.SetMaxOpenConns(4)
	db.SetMaxIdleConns(2)
	db.SetConnMaxLifetime(time.Minute)
	db.SetConnMaxIdleTime(time.Minute)
	if stats := db.Stats(); stats.MaxOpenConnections != 4 {
		t.Fatalf("Stats.MaxOpenConnections = %d, want 4", stats.MaxOpenConnections)
	}
	if err := db.PingContext(context.Background()); err != nil {
		t.Fatalf("PingContext: %v", err)
	}
	if _, err := db.Exec("update"); err != nil {
		t.Fatalf("Exec: %v", err)
	}

	rows, err := db.Query("multi")
	if err != nil {
		t.Fatalf("Query: %v", err)
	}
	defer rows.Close()
	cols, err := rows.Columns()
	if err != nil || len(cols) != 2 {
		t.Fatalf("Columns = %v, %v", cols, err)
	}
	cts, err := rows.ColumnTypes()
	if err != nil || len(cts) != 2 {
		t.Fatalf("ColumnTypes = %v, %v", cts, err)
	}
	if cts[0].Name() != "s" || cts[0].DatabaseTypeName() != "TEXT" {
		t.Fatalf("ColumnType Name/DBType = (%q, %q)", cts[0].Name(), cts[0].DatabaseTypeName())
	}
	if l, ok := cts[0].Length(); !ok || l != 64 {
		t.Fatalf("Length = (%d, %v)", l, ok)
	}
	if p, sc, ok := cts[0].DecimalSize(); !ok || p != 10 || sc != 2 {
		t.Fatalf("DecimalSize = (%d, %d, %v)", p, sc, ok)
	}
	if nul, ok := cts[0].Nullable(); !ok || !nul {
		t.Fatalf("Nullable = (%v, %v)", nul, ok)
	}
	if cts[0].ScanType() == nil {
		t.Fatal("ScanType nil")
	}
	if !rows.Next() {
		t.Fatal("expected row 1")
	}
	var s string
	var n int64
	if err := rows.Scan(&s, &n); err != nil || s != "first" || n != 1 {
		t.Fatalf("Scan = (%q,%d), %v", s, n, err)
	}
	if !rows.NextResultSet() || !rows.Next() {
		t.Fatal("expected second result set row")
	}
	if err := rows.Scan(&s, &n); err != nil || s != "second" || n != 9 {
		t.Fatalf("Scan rs2 = (%q,%d), %v", s, n, err)
	}
	if rows.Err() != nil {
		t.Fatalf("rows.Err: %v", rows.Err())
	}

	qrows, err := db.QueryContext(context.Background(), "onecol")
	if err != nil {
		t.Fatalf("QueryContext: %v", err)
	}
	if !qrows.Next() {
		t.Fatalf("QueryContext expected row (err=%v)", qrows.Err())
	}
	if err := qrows.Close(); err != nil {
		t.Fatalf("qrows.Close: %v", err)
	}
	if err := db.QueryRow("onecol").Scan(&s); err != nil || s != "ok" {
		t.Fatalf("QueryRow = %q, %v", s, err)
	}
	if row := db.QueryRow("empty"); row.Err() != nil {
		t.Fatalf("QueryRow.Err unexpected: %v", row.Err())
	}

	prepStmt, err := db.Prepare("onecol")
	if err != nil {
		t.Fatalf("Prepare: %v", err)
	}
	if _, err := prepStmt.Exec(); err != nil {
		t.Fatalf("Stmt.Exec: %v", err)
	}
	if _, err := prepStmt.ExecContext(context.Background()); err != nil {
		t.Fatalf("Stmt.ExecContext: %v", err)
	}
	sr, err := prepStmt.Query()
	if err != nil {
		t.Fatalf("Stmt.Query: %v", err)
	}
	if err := sr.Close(); err != nil {
		t.Fatalf("sr.Close: %v", err)
	}
	src, err := prepStmt.QueryContext(context.Background())
	if err != nil {
		t.Fatalf("Stmt.QueryContext: %v", err)
	}
	if err := src.Close(); err != nil {
		t.Fatalf("src.Close: %v", err)
	}
	if err := prepStmt.QueryRow().Scan(&s); err != nil || s != "ok" {
		t.Fatalf("Stmt.QueryRow: %q, %v", s, err)
	}
	if err := prepStmt.Close(); err != nil {
		t.Fatalf("prepStmt.Close: %v", err)
	}

	prepCtx, err := db.PrepareContext(context.Background(), "onecol")
	if err != nil {
		t.Fatalf("PrepareContext: %v", err)
	}
	if err := prepCtx.Close(); err != nil {
		t.Fatalf("prepCtx.Close: %v", err)
	}

	tx, err := db.Begin()
	if err != nil {
		t.Fatalf("Begin: %v", err)
	}
	if _, err := tx.Exec("update"); err != nil {
		t.Fatalf("Tx.Exec: %v", err)
	}
	ts, err := tx.Prepare("onecol")
	if err != nil {
		t.Fatalf("Tx.Prepare: %v", err)
	}
	if err := tx.Stmt(ts).Close(); err != nil {
		t.Fatalf("tx.Stmt.Close: %v", err)
	}
	if err := tx.StmtContext(context.Background(), ts).Close(); err != nil {
		t.Fatalf("tx.StmtContext.Close: %v", err)
	}
	if err := ts.Close(); err != nil {
		t.Fatalf("ts.Close: %v", err)
	}
	tsc, err := tx.PrepareContext(context.Background(), "onecol")
	if err != nil {
		t.Fatalf("Tx.PrepareContext: %v", err)
	}
	if err := tsc.Close(); err != nil {
		t.Fatalf("tsc.Close: %v", err)
	}
	tr, err := tx.Query("onecol")
	if err != nil {
		t.Fatalf("Tx.Query: %v", err)
	}
	if err := tr.Close(); err != nil {
		t.Fatalf("tr.Close: %v", err)
	}
	trc, err := tx.QueryContext(context.Background(), "onecol")
	if err != nil {
		t.Fatalf("Tx.QueryContext: %v", err)
	}
	if err := trc.Close(); err != nil {
		t.Fatalf("trc.Close: %v", err)
	}
	if err := tx.QueryRow("onecol").Scan(&s); err != nil {
		t.Fatalf("Tx.QueryRow: %v", err)
	}
	if err := tx.QueryRowContext(context.Background(), "onecol").Scan(&s); err != nil {
		t.Fatalf("Tx.QueryRowContext: %v", err)
	}
	if err := tx.Rollback(); err != nil {
		t.Fatalf("Tx.Rollback: %v", err)
	}

	conn, err := db.Conn(context.Background())
	if err != nil {
		t.Fatalf("Conn: %v", err)
	}
	if err := conn.PingContext(context.Background()); err != nil {
		t.Fatalf("Conn.PingContext: %v", err)
	}
	if _, err := conn.ExecContext(context.Background(), "update"); err != nil {
		t.Fatalf("Conn.ExecContext: %v", err)
	}
	cr, err := conn.QueryContext(context.Background(), "onecol")
	if err != nil {
		t.Fatalf("Conn.QueryContext: %v", err)
	}
	if err := cr.Close(); err != nil {
		t.Fatalf("cr.Close: %v", err)
	}
	if err := conn.QueryRowContext(context.Background(), "onecol").Scan(&s); err != nil {
		t.Fatalf("Conn.QueryRowContext: %v", err)
	}
	ctxTx, err := conn.BeginTx(context.Background(), nil)
	if err != nil {
		t.Fatalf("Conn.BeginTx: %v", err)
	}
	if err := ctxTx.Rollback(); err != nil {
		t.Fatalf("ctxTx.Rollback: %v", err)
	}
	if err := conn.Close(); err != nil {
		t.Fatalf("conn.Close: %v", err)
	}

	if sql.LevelReadCommitted.String() == "" || !errors.Is(sql.ErrConnDone, sql.ErrConnDone) || !errors.Is(sql.ErrTxDone, sql.ErrTxDone) {
		t.Fatal("expected IsolationLevel.String and sentinel errors")
	}
}
