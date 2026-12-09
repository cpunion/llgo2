package hir

// WalkExpr visits e and all nested argument expressions in pre-order.
// Returning false from fn stops the traversal immediately and causes
// WalkExpr to return false.
func WalkExpr(e *Expr, fn func(*Expr) bool) bool {
	if e == nil || e.Kind == ExprInvalid {
		return true
	}
	if fn != nil && !fn(e) {
		return false
	}
	for i := range e.Args {
		if !WalkExpr(&e.Args[i], fn) {
			return false
		}
	}
	return true
}

// WalkStmt visits s, its immediate expressions (when onExpr is non-nil), and
// all nested statements (Body, ElseBody, Post) in pre-order.
// Returning false from onStmt or onExpr stops the traversal immediately and
// causes WalkStmt to return false.
func WalkStmt(s *Stmt, onStmt func(*Stmt) bool, onExpr func(*Expr) bool) bool {
	if s == nil {
		return true
	}
	if onStmt != nil && !onStmt(s) {
		return false
	}
	if onExpr != nil {
		if !WalkExpr(&s.Target, onExpr) ||
			!WalkExpr(&s.Expr, onExpr) ||
			!WalkExpr(&s.Cond, onExpr) {
			return false
		}
	}
	if !WalkStmts(s.Body, onStmt, onExpr) ||
		!WalkStmts(s.ElseBody, onStmt, onExpr) ||
		!WalkStmts(s.Post, onStmt, onExpr) {
		return false
	}
	return true
}

// WalkStmts visits each statement in stmts via WalkStmt.
// Returns false if any callback stops traversal early.
func WalkStmts(stmts []Stmt, onStmt func(*Stmt) bool, onExpr func(*Expr) bool) bool {
	for i := range stmts {
		if !WalkStmt(&stmts[i], onStmt, onExpr) {
			return false
		}
	}
	return true
}
