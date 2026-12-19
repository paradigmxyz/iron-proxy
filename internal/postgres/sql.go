package postgres

import (
	"encoding/json"
	"fmt"
	"strings"

	// The wasilibs package is a pure-Go (wazero-based) drop-in for pg_query_go's
	// Parse function, sparing us from a CGO build dependency. AST node types
	// still come from the pganalyze package; wasilibs re-uses them.
	pg_query "github.com/pganalyze/pg_query_go/v6"
	pgparse "github.com/wasilibs/go-pgquery"
	"google.golang.org/protobuf/reflect/protoreflect"

	lru "github.com/hashicorp/golang-lru/v2"
)

// Op classifies a Postgres query string for the role-policy relay.
//
// The classifier uses the actual PostgreSQL parser (via libpg_query) to walk
// the AST, which lets it catch indirect role-change attempts that a regex
// lexer would miss — e.g. `SELECT set_config('role', 'admin', false)`,
// `WITH x AS (SELECT pg_catalog.set_config('role', ...)) SELECT * FROM x`,
// or `PREPARE p AS SET ROLE admin`.
type Op struct {
	// Kind is the classified statement kind. It captures the role-policy verdict
	// (OpSetRole and friends), DO blocks, parse errors, and empties — the cases
	// that don't depend on which custom GUCs a given upstream pins.
	Kind OpKind

	// SetGUCs is the lowercased set of GUC names the statement writes through
	// SET / RESET <name> / set_config(<name>, ...). Role and
	// session_authorization are reported here too, but those are already
	// covered by Kind; the per-upstream policy uses this for custom pinned
	// names. Nil when the statement writes no GUC.
	SetGUCs []string

	// ResetAll is true when the statement contains RESET ALL, which resets every
	// session variable — including the proxy-managed role and any pinned GUC.
	ResetAll bool

	// Discard is true when the statement contains DISCARD ALL, which (among
	// other things) resets every session variable like RESET ALL.
	Discard bool
}

// OpKind enumerates the statement classes the policy reasons about.
type OpKind int

const (
	// OpOther is any statement not matched by a more specific case.
	OpOther OpKind = iota
	// OpSetRole is `SET ROLE <ident>` or anything anywhere in the AST that
	// changes the `role` GUC through SET, including SET LOCAL and SET SESSION.
	OpSetRole
	// OpSetSessionAuthorization is the equivalent for `session_authorization`.
	OpSetSessionAuthorization
	// OpResetRole is `RESET ROLE` or any equivalent reset of the role GUC.
	OpResetRole
	// OpResetSessionAuthorization is the same for session_authorization.
	OpResetSessionAuthorization
	// OpEmpty indicates a whitespace/comment-only input or no statements.
	OpEmpty
	// OpDoBlock is a DO $$ ... $$ block. The plpgsql body is opaque to our
	// AST walker (the SQL parser produces a single DoStmt with the body as a
	// string literal; analyzing plpgsql requires a separate parser), so we
	// reject DO blocks rather than risk missing an embedded role change.
	OpDoBlock
	// OpParseError indicates pg_query rejected the input. The policy rejects
	// it: the upstream may accept syntax the bundled grammar does not, and
	// forwarding would skip inspection entirely.
	OpParseError
	// OpSetConfig is any call to set_config, regardless of schema qualification
	// or whether its target setting is a string literal. Dynamic targets cannot
	// be proven safe at Parse time, so the policy rejects the function wholesale.
	OpSetConfig
	// OpOpaqueSQLFunction is a call to a function that may execute SQL outside
	// the inspected statement. That SQL is opaque to the AST walker and may
	// change the role or a pinned setting.
	OpOpaqueSQLFunction
	// OpUninspectableRoutine is a CREATE FUNCTION / CREATE PROCEDURE statement
	// whose body cannot be inspected. Dynamic PL/pgSQL and unsupported languages
	// can hide role or GUC changes, so the policy rejects their definitions.
	OpUninspectableRoutine
	// OpSettingsCatalogWrite is an UPDATE or INSERT targeting pg_settings, or a
	// view or rule definition referencing it. pg_settings' update rule calls
	// set_config with the row's name, and an auto-updatable view over it
	// forwards updates the same way, so these reach any listed setting —
	// including pinned built-in ones — without a set_config call in the SQL.
	OpSettingsCatalogWrite
	// OpCallbackDefinition is a statement that binds existing functions by
	// name into catalog metadata that PostgreSQL later invokes implicitly:
	// CREATE AGGREGATE (SFUNC, FINALFUNC, ...), CREATE OPERATOR, CREATE TYPE,
	// CREATE CAST WITH FUNCTION, operator class support functions, and
	// similar. Such definitions create executable aliases (e.g. an aggregate
	// whose SFUNC is pg_catalog.set_config) that the FuncCall-based
	// classifier cannot see at call time, so the policy rejects them.
	OpCallbackDefinition
)

// GUC names whose mutation we treat as a role change for policy purposes.
// Case-insensitive comparison; Postgres treats GUC names case-insensitively.
var roleGUCs = map[string]OpKind{
	"role":                  OpSetRole,
	"session_authorization": OpSetSessionAuthorization,
}

// classifyCache memoizes Classify results so repeated queries (the common
// case in ORM workloads where the same parameterized SQL fires hundreds of
// times per connection) don't re-parse on the hot path. Bounded so a
// pathological client sending unique SQL per query can't exhaust memory.
var classifyCache *lru.Cache[string, Op]

func init() {
	c, err := lru.New[string, Op](1024)
	if err != nil {
		// lru.New only errors on size <= 0; 1024 is fixed and safe.
		panic(err)
	}
	classifyCache = c
}

// Classify returns the Op describing sql.
func Classify(sql string) Op {
	if op, ok := classifyCache.Get(sql); ok {
		return op
	}
	op := classifyUncached(sql)
	classifyCache.Add(sql, op)
	return op
}

// callParser invokes a wasilibs/go-pgquery entrypoint and converts any panic
// (such as a wazero trap or wasm stack overflow on deeply nested SQL) into an
// error so malformed or adversarial queries fail closed instead of crashing
// the proxy process.
func callParser[T any](fn func() (T, error)) (res T, err error) {
	defer func() {
		if r := recover(); r != nil {
			var zero T
			res = zero
			err = fmt.Errorf("sql parser panicked: %v", r)
		}
	}()
	return fn()
}

func parseSQL(sql string) (*pg_query.ParseResult, error) {
	return callParser(func() (*pg_query.ParseResult, error) {
		return pgparse.Parse(sql)
	})
}

func scanSQL(sql string) (*pg_query.ScanResult, error) {
	return callParser(func() (*pg_query.ScanResult, error) {
		return pgparse.Scan(sql)
	})
}

func parsePLpgSQLToJSON(sql string) (string, error) {
	return callParser(func() (string, error) {
		return pgparse.ParsePlPgSqlToJSON(sql)
	})
}

func classifyUncached(sql string) Op {
	if strings.TrimSpace(sql) == "" {
		return Op{Kind: OpEmpty}
	}

	result, err := parseSQL(sql)
	if err != nil {
		return Op{Kind: OpParseError}
	}
	stmts := result.GetStmts()
	if len(stmts) == 0 {
		return Op{Kind: OpEmpty}
	}

	// Multi-statement Simple Queries are classified per statement and the batch
	// carries the union of what its statements do. Kind takes the first
	// role-changing or DO-block statement (so the relay can reject it as before);
	// the GUC-mutation facts accumulate across the batch so the per-upstream
	// policy can reject a batch touching any pinned setting wherever it appears.
	op := Op{Kind: OpOther}
	for _, s := range stmts {
		root := s.GetStmt()
		if root == nil {
			continue
		}
		m := classifyStmt(root, rawStatementSQL(sql, s))
		if op.Kind == OpOther {
			op.Kind = m.kind
		}
		op.SetGUCs = append(op.SetGUCs, m.setGUCs...)
		op.ResetAll = op.ResetAll || m.resetAll
		op.Discard = op.Discard || m.discard
	}
	return op
}

// mutations is what a single statement does that the policy cares about: its
// role-policy kind (OpSetRole and friends, or OpDoBlock), the GUC names it
// writes, and whether it resets every variable via RESET ALL / DISCARD ALL.
type mutations struct {
	kind     OpKind
	setGUCs  []string
	resetAll bool
	discard  bool
}

// classifyStmt classifies a single statement's root node.
func classifyStmt(root *pg_query.Node, statementSQL string) mutations {
	// Top-level shape gives us a fast path for the common DDL/DML cases.
	switch n := root.Node.(type) {
	case *pg_query.Node_TransactionStmt:
		// BEGIN / COMMIT / ROLLBACK / SAVEPOINT etc. — no GUC mutation.
		return mutations{kind: OpOther}
	case *pg_query.Node_DoStmt:
		// The plpgsql body is opaque to the SQL AST walker; we can't see GUC
		// writes inside it, so the statement is rejected wholesale via Kind.
		return mutations{kind: OpDoBlock}
	case *pg_query.Node_CreateFunctionStmt:
		return classifyRoutineDefinition(root, n.CreateFunctionStmt, statementSQL)
	}
	return scanMutations(root)
}

func rawStatementSQL(sql string, stmt *pg_query.RawStmt) string {
	start := int(stmt.GetStmtLocation())
	if start < 0 || start > len(sql) {
		return sql
	}
	end := len(sql)
	if stmt.GetStmtLen() > 0 {
		end = start + int(stmt.GetStmtLen())
		if end > len(sql) {
			return sql
		}
	}
	return sql[start:end]
}

// classifyRoutineDefinition inspects CREATE FUNCTION and CREATE PROCEDURE
// bodies submitted by clients. SQL-standard bodies are already represented as
// AST nodes under SqlBody. String-form LANGUAGE sql bodies need a second parse.
// Other languages are rejected because their bodies are opaque to the SQL AST.
func classifyRoutineDefinition(root *pg_query.Node, stmt *pg_query.CreateFunctionStmt, statementSQL string) mutations {
	m := scanMutations(root)
	if m.kind != OpOther {
		return m
	}

	language, ok := routineStringOption(stmt.GetOptions(), "language")
	if !ok {
		m.kind = OpUninspectableRoutine
		return m
	}
	if strings.EqualFold(language, "plpgsql") {
		if _, hasBody := routineStringOption(stmt.GetOptions(), "as"); !hasBody {
			m.kind = OpUninspectableRoutine
			return m
		}
		return mergeMutations(m, classifyPLpgSQL(statementSQL))
	}
	if !strings.EqualFold(language, "sql") {
		m.kind = OpUninspectableRoutine
		return m
	}

	if stmt.GetSqlBody() != nil {
		return m
	}

	body, ok := routineStringOption(stmt.GetOptions(), "as")
	if !ok {
		m.kind = OpUninspectableRoutine
		return m
	}
	bodyOp := Classify(body)
	if bodyOp.Kind == OpParseError || bodyOp.Kind == OpEmpty {
		m.kind = OpUninspectableRoutine
		return m
	}
	return mergeMutations(m, mutationsFromOp(bodyOp))
}

// classifyPLpgSQL parses a PL/pgSQL definition, recursively classifies every
// static SQL statement and expression, and rejects dynamic execution. Dynamic
// SQL cannot be resolved at Parse time, even when its current text is a literal.
func classifyPLpgSQL(statementSQL string) mutations {
	parsed, err := parsePLpgSQLToJSON(statementSQL)
	if err != nil {
		return mutations{kind: OpUninspectableRoutine}
	}
	var tree any
	if err := json.Unmarshal([]byte(parsed), &tree); err != nil {
		return mutations{kind: OpUninspectableRoutine}
	}
	m := mutations{kind: OpOther}
	if !scanPLpgSQL(tree, &m) {
		m.kind = OpUninspectableRoutine
	}
	return m
}

func scanPLpgSQL(value any, m *mutations) bool {
	switch value := value.(type) {
	case []any:
		for _, item := range value {
			if !scanPLpgSQL(item, m) {
				return false
			}
		}
	case map[string]any:
		for key, item := range value {
			switch key {
			case "PLpgSQL_stmt_dynexecute", "PLpgSQL_stmt_dynfors", "dynquery":
				return false
			case "PLpgSQL_expr":
				expr, ok := item.(map[string]any)
				if !ok {
					return false
				}
				op, ok := classifyPLpgSQLExpression(expr)
				if !ok {
					return false
				}
				*m = mergeMutations(*m, mutationsFromOp(op))
			default:
				if !scanPLpgSQL(item, m) {
					return false
				}
			}
		}
	}
	return true
}

func classifyPLpgSQLExpression(expr map[string]any) (Op, bool) {
	query, ok := expr["query"].(string)
	if !ok || strings.TrimSpace(query) == "" {
		return Op{}, false
	}
	parseMode, ok := expr["parseMode"].(float64)
	if !ok {
		parseMode = 0
	}

	switch {
	case parseMode == 0:
		// A complete SQL statement such as SELECT, PERFORM's synthesized
		// SELECT, CALL, or SET.
	case parseMode == 2:
		query = "SELECT " + query
	case parseMode >= 3:
		// Assignment: "target := expr" or "target = expr". The target may
		// carry subscripts that PostgreSQL evaluates as SQL, so both sides
		// must be classified.
		target, rhs, ok := splitPLpgSQLAssignment(query)
		if !ok || !isAssignmentTarget(target) {
			return Op{}, false
		}
		query = "SELECT " + target + ", " + rhs
	default:
		// Type-name parse modes cannot execute SQL or mutate a setting.
		return Op{Kind: OpOther}, true
	}

	op := Classify(query)
	if op.Kind == OpParseError || op.Kind == OpEmpty {
		return Op{}, false
	}
	return op, true
}

// splitPLpgSQLAssignment splits a PL/pgSQL assignment at its first top-level
// ":=" or "=" token. Tokens inside parentheses or brackets (e.g. a
// comparison inside a subscript) are skipped.
func splitPLpgSQLAssignment(query string) (target, rhs string, ok bool) {
	scanned, err := scanSQL(query)
	if err != nil {
		return "", "", false
	}
	depth := 0
	for _, tok := range scanned.GetTokens() {
		switch tok.GetToken() {
		case pg_query.Token_ASCII_40, pg_query.Token_ASCII_91:
			depth++
		case pg_query.Token_ASCII_41, pg_query.Token_ASCII_93:
			depth--
		case pg_query.Token_COLON_EQUALS, pg_query.Token_ASCII_61:
			if depth != 0 {
				continue
			}
			start, end := int(tok.GetStart()), int(tok.GetEnd())
			if start < 0 || end > len(query) || start > end {
				return "", "", false
			}
			target, rhs = query[:start], query[end:]
			if strings.TrimSpace(target) == "" || strings.TrimSpace(rhs) == "" {
				return "", "", false
			}
			return target, rhs, true
		}
	}
	return "", "", false
}

// isAssignmentTarget reports whether target parses as a single variable
// reference, optionally with field selection or subscripts. Anything else is
// not a shape PostgreSQL would accept as an assignment target, so treating it
// as one could diverge from the server's interpretation.
func isAssignmentTarget(target string) bool {
	result, err := parseSQL("SELECT " + target)
	if err != nil || len(result.GetStmts()) != 1 {
		return false
	}
	sel := result.GetStmts()[0].GetStmt().GetSelectStmt()
	if sel == nil || len(sel.GetTargetList()) != 1 || sel.GetFromClause() != nil ||
		sel.GetWhereClause() != nil || sel.GetWithClause() != nil {
		return false
	}
	res := sel.GetTargetList()[0].GetResTarget()
	if res == nil || res.GetName() != "" {
		return false
	}
	val := res.GetVal()
	if ind := val.GetAIndirection(); ind != nil {
		val = ind.GetArg()
	}
	return val.GetColumnRef() != nil
}

// routineStringOption returns a single string value from a CREATE FUNCTION /
// CREATE PROCEDURE option. LANGUAGE stores a String directly; AS stores its
// body in a one-item List. Native functions use two AS strings and are not
// considered inspectable.
func routineStringOption(options []*pg_query.Node, name string) (string, bool) {
	for _, option := range options {
		defNode, ok := option.Node.(*pg_query.Node_DefElem)
		if !ok || !strings.EqualFold(defNode.DefElem.GetDefname(), name) {
			continue
		}
		if value, ok := nodeString(defNode.DefElem.GetArg()); ok {
			return value, true
		}
		arg := defNode.DefElem.GetArg()
		if arg == nil {
			return "", false
		}
		listNode, ok := arg.Node.(*pg_query.Node_List)
		if !ok || len(listNode.List.GetItems()) != 1 {
			return "", false
		}
		return nodeString(listNode.List.GetItems()[0])
	}
	return "", false
}

func nodeString(node *pg_query.Node) (string, bool) {
	if node == nil {
		return "", false
	}
	strNode, ok := node.Node.(*pg_query.Node_String_)
	if !ok {
		return "", false
	}
	return strNode.String_.GetSval(), true
}

func mutationsFromOp(op Op) mutations {
	return mutations{
		kind:     op.Kind,
		setGUCs:  op.SetGUCs,
		resetAll: op.ResetAll,
		discard:  op.Discard,
	}
}

func mergeMutations(dst, src mutations) mutations {
	if dst.kind == OpOther {
		dst.kind = src.kind
	}
	dst.setGUCs = append(dst.setGUCs, src.setGUCs...)
	dst.resetAll = dst.resetAll || src.resetAll
	dst.discard = dst.discard || src.discard
	return dst
}

// scanMutations walks the AST rooted at node and reports every GUC-affecting
// construct it finds: SET / RESET / RESET ALL, DISCARD ALL, and set_config(...)
// calls, wherever they're nested (CTEs, subqueries, PREPARE bodies, function
// arguments, ...).
//
// The walk uses protoreflect for generic descent so we don't have to maintain a
// hand-rolled case statement for every Node subtype as Postgres adds syntax.
func scanMutations(node *pg_query.Node) mutations {
	var m mutations
	walkProto(node.ProtoReflect(), func(msg protoreflect.Message) bool {
		switch n := msg.Interface().(type) {
		case *pg_query.VariableSetStmt:
			if n.GetKind() == pg_query.VariableSetKind_VAR_RESET_ALL {
				m.resetAll = true
				break
			}
			// SET, SET LOCAL, and RESET <name> all name a single GUC.
			name := strings.ToLower(n.GetName())
			if name != "" {
				m.setGUCs = append(m.setGUCs, name)
			}
			if rk := roleKindFor(name, n.GetKind()); rk != 0 && m.kind == 0 {
				m.kind = rk
			}
		case *pg_query.DiscardStmt:
			// Only DISCARD ALL resets session variables; the PLANS / SEQUENCES /
			// TEMP variants leave GUCs (and the role) intact.
			if n.GetTarget() == pg_query.DiscardMode_DISCARD_ALL {
				m.discard = true
			}
		case *pg_query.VariableShowStmt:
			// SHOW is read-only; ignore.
		case *pg_query.UpdateStmt:
			if isPgSettings(n.GetRelation()) && m.kind == 0 {
				m.kind = OpSettingsCatalogWrite
			}
		case *pg_query.InsertStmt:
			if isPgSettings(n.GetRelation()) && m.kind == 0 {
				m.kind = OpSettingsCatalogWrite
			}
		case *pg_query.ViewStmt, *pg_query.RuleStmt:
			if referencesPgSettings(msg) && m.kind == 0 {
				m.kind = OpSettingsCatalogWrite
			}
		case *pg_query.DefineStmt:
			if definesCallbacks(n.GetKind()) && m.kind == 0 {
				m.kind = OpCallbackDefinition
			}
		case *pg_query.CreateRangeStmt, *pg_query.CreateCastStmt,
			*pg_query.CreateOpClassStmt, *pg_query.AlterOpFamilyStmt,
			*pg_query.AlterOperatorStmt, *pg_query.AlterTypeStmt,
			*pg_query.CreateConversionStmt, *pg_query.CreatePLangStmt,
			*pg_query.CreateFdwStmt, *pg_query.AlterFdwStmt,
			*pg_query.CreateAmStmt, *pg_query.CreateTransformStmt,
			*pg_query.CreateEventTrigStmt:
			if m.kind == 0 {
				m.kind = OpCallbackDefinition
			}
		case *pg_query.FuncCall:
			if name, ok := setConfigTarget(n); ok {
				if name != "" {
					m.setGUCs = append(m.setGUCs, name)
				}
				if m.kind == 0 {
					m.kind = OpSetConfig
				}
			} else if isOpaqueSQLFunction(n) && m.kind == 0 {
				m.kind = OpOpaqueSQLFunction
			}
		}
		return true
	})
	return m
}

// definesCallbacks reports whether a DefineStmt of the given kind can bind
// functions by name. Collations and text search dictionaries and
// configurations reference no functions directly; every other kind
// (aggregates, operators, types, text search parsers and templates) does.
func definesCallbacks(kind pg_query.ObjectType) bool {
	switch kind {
	case pg_query.ObjectType_OBJECT_COLLATION,
		pg_query.ObjectType_OBJECT_TSDICTIONARY,
		pg_query.ObjectType_OBJECT_TSCONFIGURATION:
		return false
	}
	return true
}

// isPgSettings reports whether rv names pg_settings. Any schema qualifier is
// matched: a user relation of that name is a harmless false positive, while
// schema-matching would have to track search_path.
func isPgSettings(rv *pg_query.RangeVar) bool {
	return rv != nil && rv.GetRelname() == "pg_settings"
}

// referencesPgSettings reports whether any relation reference in the tree
// rooted at m names pg_settings.
func referencesPgSettings(m protoreflect.Message) bool {
	found := false
	walkProto(m, func(msg protoreflect.Message) bool {
		if rv, ok := msg.Interface().(*pg_query.RangeVar); ok && isPgSettings(rv) {
			found = true
		}
		return !found
	})
	return found
}

// roleKindFor returns the role-policy OpKind for a SET/RESET of the named GUC,
// or 0 when the GUC is not role-affecting. kind distinguishes a write
// (OpSetRole) from a reset (OpResetRole).
func roleKindFor(name string, kind pg_query.VariableSetKind) OpKind {
	base, ok := roleGUCs[name]
	if !ok {
		return 0
	}
	if kind == pg_query.VariableSetKind_VAR_RESET {
		if base == OpSetRole {
			return OpResetRole
		}
		return OpResetSessionAuthorization
	}
	return base
}

// setConfigTarget inspects fc and reports whether it is a call to set_config,
// including schema-qualified forms. When the first argument is a string
// literal, name is its lowercased value; dynamic targets return an empty name
// with ok=true so the policy can still reject the call.
func setConfigTarget(fc *pg_query.FuncCall) (name string, ok bool) {
	if !strings.EqualFold(functionName(fc), "set_config") {
		return "", false
	}
	args := fc.GetArgs()
	if len(args) < 1 {
		return "", true
	}
	param, isConst := stringConst(args[0])
	if !isConst {
		return "", true
	}
	return strings.ToLower(param), true
}

func isOpaqueSQLFunction(fc *pg_query.FuncCall) bool {
	name := strings.ToLower(functionName(fc))
	// pg_cron functions can be reached without a schema qualifier through
	// search_path, so the ambiguous names must also be denied.
	switch name {
	case "query_to_xml", "query_to_xmlschema", "query_to_xml_and_xmlschema",
		"cursor_to_xml", "cursor_to_xmlschema",
		"table_to_xml", "table_to_xmlschema", "table_to_xml_and_xmlschema",
		"schema_to_xml", "schema_to_xmlschema", "schema_to_xml_and_xmlschema",
		"database_to_xml", "database_to_xmlschema", "database_to_xml_and_xmlschema",
		"ts_stat", "ts_rewrite", "connectby",
		"schedule", "schedule_in_database", "alter_job", "run_job":
		return true
	}
	if strings.HasPrefix(name, "dblink") || strings.HasPrefix(name, "pg_background_") {
		return true
	}
	if !strings.HasPrefix(name, "crosstab") {
		return false
	}
	for _, digit := range strings.TrimPrefix(name, "crosstab") {
		if digit < '0' || digit > '9' {
			return false
		}
	}
	return true
}

func functionName(fc *pg_query.FuncCall) string {
	names := fc.GetFuncname()
	if len(names) == 0 {
		return ""
	}
	// Funcname is a list of String nodes. The final node names the function,
	// whether or not the call is schema-qualified.
	last := names[len(names)-1]
	lastStr, isString := last.Node.(*pg_query.Node_String_)
	if !isString {
		return ""
	}
	return lastStr.String_.GetSval()
}

// stringConst returns the string value of node if it's an A_Const with a
// string value, else ("", false). set_config's first argument is the GUC
// name. Literal targets are retained for mutation metadata; non-literal
// targets are still classified as OpSetConfig and rejected by policy.
func stringConst(node *pg_query.Node) (string, bool) {
	if node == nil {
		return "", false
	}
	c, ok := node.Node.(*pg_query.Node_AConst)
	if !ok {
		return "", false
	}
	sval, ok := c.AConst.Val.(*pg_query.A_Const_Sval)
	if !ok {
		return "", false
	}
	return sval.Sval.GetSval(), true
}

// walkProto invokes visit on every message in the tree rooted at m, including
// m itself, descending through any singular message or list-of-message fields.
// Returning false from visit short-circuits the walk.
func walkProto(m protoreflect.Message, visit func(protoreflect.Message) bool) bool {
	if !visit(m) {
		return false
	}
	var stop bool
	m.Range(func(fd protoreflect.FieldDescriptor, v protoreflect.Value) bool {
		if fd.Kind() != protoreflect.MessageKind {
			return true
		}
		switch {
		case fd.IsList():
			list := v.List()
			for i := 0; i < list.Len(); i++ {
				if !walkProto(list.Get(i).Message(), visit) {
					stop = true
					return false
				}
			}
		case fd.IsMap():
			// pg_query has no map-of-message fields; skip for simplicity.
		default:
			if !walkProto(v.Message(), visit) {
				stop = true
				return false
			}
		}
		return true
	})
	return !stop
}
