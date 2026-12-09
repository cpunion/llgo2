package sql_test

import (
	"database/sql"
	"testing"
)

func TestPublicAPISymbols(t *testing.T) {
	var _ sql.ColumnType
	var _ sql.Conn
	var _ sql.DB
	var _ sql.DBStats
	var _ sql.IsolationLevel
	var _ sql.NamedArg
	var _ sql.Null[string]
	var _ sql.NullBool
	var _ sql.NullByte
	var _ sql.NullFloat64
	var _ sql.NullInt16
	var _ sql.NullInt32
	var _ sql.NullTime
	var _ sql.Out
	var _ sql.RawBytes
	var _ sql.Row
	var _ sql.Rows
	var _ sql.Scanner
	var _ sql.Stmt
	var _ sql.Tx
}
