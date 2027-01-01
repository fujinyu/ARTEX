package expr

import (
	"fmt"
	"regexp"
	"strconv"
	"strings"
)

// Eval compiles and evaluates an expression in one go (fine for low call rates;
// for hot paths use Compile and reuse the Program).
func Eval(src string, vars map[string]any) (any, error) {
	prog, err := Compile(src)
	if err != nil {
		return nil, err
	}
	return prog.Eval(vars)
}

// EvalBool evaluates an expression and requires the result to be bool.
func EvalBool(src string, vars map[string]any) (bool, error) {
	v, err := Eval(src, vars)
	if err != nil {
		return false, err
	}
	b, ok := v.(bool)
	if !ok {
		return false, fmt.Errorf("expression result is not bool, but %s", TypeName(v))
	}
	return b, nil
}

// Eval evaluates the program against the given variable table.
//
// The contract is "evaluation failures return an error, never panic": expressions come from
// external PoC templates, and a single template must not be able to take the whole scanning
// process down. The recover below is a backstop that turns leaked runtime panics (divide by
// zero, out of range, failed type assertions, ...) into an error, which callers treat as
// "no match".
func (p *Program) Eval(vars map[string]any) (v any, err error) {
	if p == nil || p.root == nil {
		return nil, fmt.Errorf("empty expression")
	}
	defer func() {
		if r := recover(); r != nil {
			v, err = nil, fmt.Errorf("expression %q evaluation panicked: %v", p.src, r)
		}
	}()
	ev := &evaluator{vars: vars}
	v, err = ev.eval(p.root)
	if err != nil {
		return nil, fmt.Errorf("expression %q evaluation failed: %w", p.src, err)
	}
	return v, nil
}

type evaluator struct {
	vars map[string]any
}

func (e *evaluator) eval(n node) (any, error) {
	switch x := n.(type) {
	case *litNode:
		return x.v, nil
	case *identNode:
		if e.vars != nil {
			if v, ok := e.vars[x.name]; ok {
				return v, nil
			}
		}
		return nil, fmt.Errorf("position %d: unknown variable %q", x.pos(), x.name)
	case *memberNode:
		obj, err := e.eval(x.obj)
		if err != nil {
			return nil, err
		}
		return fieldOf(obj, x.name)
	case *methodNode:
		obj, err := e.eval(x.obj)
		if err != nil {
			return nil, err
		}
		args := make([]any, 0, len(x.args)+1)
		args = append(args, obj)
		for _, a := range x.args {
			v, err := e.eval(a)
			if err != nil {
				return nil, err
			}
			args = append(args, v)
		}
		return callMethod(obj, x.name, args)
	case *callNode:
		args := make([]any, 0, len(x.args))
		for _, a := range x.args {
			v, err := e.eval(a)
			if err != nil {
				return nil, err
			}
			args = append(args, v)
		}
		return e.call(x.name, args, x.pos())
	case *indexNode:
		obj, err := e.eval(x.obj)
		if err != nil {
			return nil, err
		}
		idx, err := e.eval(x.idx)
		if err != nil {
			return nil, err
		}
		return indexOf(obj, idx)
	case *unaryNode:
		v, err := e.eval(x.x)
		if err != nil {
			return nil, err
		}
		switch x.op {
		case tokBang:
			b, ok := v.(bool)
			if !ok {
				return nil, fmt.Errorf("position %d: ! only applies to bool, got %s", x.pos(), TypeName(v))
			}
			return !b, nil
		case tokMinus:
			switch n := v.(type) {
			case int64:
				return -n, nil
			case float64:
				return -n, nil
			default:
				return nil, fmt.Errorf("position %d: - only applies to a number, got %s", x.pos(), TypeName(v))
			}
		case tokPlus:
			switch v.(type) {
			case int64, float64:
				return v, nil
			default:
				return nil, fmt.Errorf("position %d: unary + only applies to a number", x.pos())
			}
		}
		return nil, fmt.Errorf("position %d: unknown unary operator", x.pos())
	case *binaryNode:
		return e.evalBinary(x)
	case *condNode:
		c, err := e.eval(x.cond)
		if err != nil {
			return nil, err
		}
		b, ok := c.(bool)
		if !ok {
			return nil, fmt.Errorf("position %d: ?: condition must be bool, got %s", x.pos(), TypeName(c))
		}
		if b {
			return e.eval(x.a)
		}
		return e.eval(x.b)
	case *listNode:
		out := make([]any, 0, len(x.items))
		for _, it := range x.items {
			v, err := e.eval(it)
			if err != nil {
				return nil, err
			}
			out = append(out, v)
		}
		return out, nil
	case *mapNode:
		out := make(map[string]any, len(x.keys))
		for i, k := range x.keys {
			kv, err := e.eval(k)
			if err != nil {
				return nil, err
			}
			vv, err := e.eval(x.vals[i])
			if err != nil {
				return nil, err
			}
			out[ToString(kv)] = vv
		}
		return out, nil
	default:
		return nil, fmt.Errorf("internal error: unknown node type %T", n)
	}
}

func (e *evaluator) evalBinary(x *binaryNode) (any, error) {
	switch x.op {
	case tokAnd:
		l, err := e.eval(x.l)
		if err != nil {
			return nil, err
		}
		lb, ok := l.(bool)
		if !ok {
			return nil, fmt.Errorf("position %d: && left operand must be bool, got %s", x.pos(), TypeName(l))
		}
		if !lb {
			return false, nil
		}
		r, err := e.eval(x.r)
		if err != nil {
			return nil, err
		}
		rb, ok := r.(bool)
		if !ok {
			return nil, fmt.Errorf("position %d: && right operand must be bool, got %s", x.pos(), TypeName(r))
		}
		return rb, nil
	case tokOr:
		l, err := e.eval(x.l)
		if err != nil {
			return nil, err
		}
		lb, ok := l.(bool)
		if !ok {
			return nil, fmt.Errorf("position %d: || left operand must be bool, got %s", x.pos(), TypeName(l))
		}
		if lb {
			return true, nil
		}
		r, err := e.eval(x.r)
		if err != nil {
			return nil, err
		}
		rb, ok := r.(bool)
		if !ok {
			return nil, fmt.Errorf("position %d: || right operand must be bool, got %s", x.pos(), TypeName(r))
		}
		return rb, nil
	}

	l, err := e.eval(x.l)
	if err != nil {
		return nil, err
	}
	r, err := e.eval(x.r)
	if err != nil {
		return nil, err
	}

	switch x.op {
	case tokEq:
		return equalValues(l, r), nil
	case tokNe:
		return !equalValues(l, r), nil
	case tokMatch, tokNotMatch:
		ok, err := regexSearch(l, r)
		if err != nil {
			return nil, fmt.Errorf("position %d: %v", x.pos(), err)
		}
		if x.op == tokNotMatch {
			return !ok, nil
		}
		return ok, nil
	case tokIn:
		return inValues(l, r)
	case tokPlus:
		return plusValues(l, r)
	case tokMinus, tokStar, tokSlash, tokPercent:
		return arithValues(x.op, l, r)
	case tokLt, tokLe, tokGt, tokGe:
		cmp, err := compareValues(l, r)
		if err != nil {
			return nil, fmt.Errorf("position %d: %v", x.pos(), err)
		}
		switch x.op {
		case tokLt:
			return cmp < 0, nil
		case tokLe:
			return cmp <= 0, nil
		case tokGt:
			return cmp > 0, nil
		default:
			return cmp >= 0, nil
		}
	}
	return nil, fmt.Errorf("position %d: unknown operator", x.pos())
}

// call looks up built-in functions first, then a function value in the variable table
// (that is how rule functions such as r0() are wired in).
func (e *evaluator) call(name string, args []any, pos int) (any, error) {
	if fn, ok := builtins[name]; ok {
		return fn(args)
	}
	if e.vars != nil {
		if v, ok := e.vars[name]; ok {
			switch f := v.(type) {
			case func() bool:
				if len(args) != 0 {
					return nil, fmt.Errorf("position %d: function %s takes no arguments", pos, name)
				}
				return f(), nil
			case func() (bool, error):
				if len(args) != 0 {
					return nil, fmt.Errorf("position %d: function %s takes no arguments", pos, name)
				}
				return f()
			case func(...any) (any, error):
				return f(args...)
			case func([]any) (any, error):
				return f(args)
			}
		}
	}
	return nil, fmt.Errorf("position %d: unknown function %q", pos, name)
}

// callMethod calls the function of that name with recv as the first argument, so
// s.contains(x) and contains(s, x) are equivalent.
func callMethod(recv any, name string, args []any) (any, error) {
	fn, ok := builtins[name]
	if !ok {
		return nil, fmt.Errorf("unknown method or function %q (receiver type %s)", name, TypeName(recv))
	}
	return fn(args)
}

// TypeName returns the type name of an expression value, used in error messages.
func TypeName(v any) string {
	switch v.(type) {
	case nil:
		return "null"
	case bool:
		return "bool"
	case int:
		return "int"
	case int64:
		return "int"
	case float64:
		return "float"
	case string:
		return "string"
	case []byte:
		return "bytes"
	case []any:
		return "list"
	case []string:
		return "list"
	case map[string]any:
		return "map"
	case map[string]string:
		return "map"
	case map[string][]string:
		return "map"
	default:
		return fmt.Sprintf("%T", v)
	}
}

// MapLike lets a custom type take part in field/index access with map semantics.
//
// Why it exists: request.url has to render as a URL string through {{hosturl}} (by implementing
// fmt.Stringer) and at the same time support field access such as hosturl.host. Returning a plain
// map[string]any would be flattened by ToString into "map[...]", while returning a named type makes
// every type branch below miss it. This interface achieves both at once.
type MapLike interface {
	MapValue(key string) (any, bool)
}

func fieldOf(obj any, name string) (any, error) {
	if ml, ok := obj.(MapLike); ok {
		if v, ok := ml.MapValue(name); ok {
			return v, nil
		}
		return nil, fmt.Errorf("field %q does not exist", name)
	}
	switch m := obj.(type) {
	case map[string]any:
		if v, ok := m[name]; ok {
			return v, nil
		}
		if v, ok := lookupFoldString(m, name); ok {
			return v, nil
		}
		return nil, fmt.Errorf("field %q does not exist", name)
	case map[string]string:
		if v, ok := m[name]; ok {
			return v, nil
		}
		for k, v := range m {
			if strings.EqualFold(k, name) {
				return v, nil
			}
		}
		return nil, fmt.Errorf("field %q does not exist", name)
	case map[string][]string:
		if v, ok := m[name]; ok {
			return toAnySlice(v), nil
		}
		for k, v := range m {
			if strings.EqualFold(k, name) {
				return toAnySlice(v), nil
			}
		}
		return nil, fmt.Errorf("field %q does not exist", name)
	default:
		return nil, fmt.Errorf("type %s has no field %q", TypeName(obj), name)
	}
}

func lookupFoldString(m map[string]any, name string) (any, bool) {
	for k, v := range m {
		if strings.EqualFold(k, name) {
			return v, true
		}
	}
	return nil, false
}

func indexOf(obj, idx any) (any, error) {
	if ml, ok := obj.(MapLike); ok {
		key := ToString(idx)
		if v, ok := ml.MapValue(key); ok {
			return v, nil
		}
		return nil, fmt.Errorf("key %q not found in map", key)
	}
	switch o := obj.(type) {
	case map[string]any:
		key := ToString(idx)
		if v, ok := o[key]; ok {
			return v, nil
		}
		if v, ok := lookupFoldString(o, key); ok {
			return v, nil
		}
		return nil, fmt.Errorf("key %q not found in map", key)
	case map[string]string:
		key := ToString(idx)
		if v, ok := o[key]; ok {
			return v, nil
		}
		for k, v := range o {
			if strings.EqualFold(k, key) {
				return v, nil
			}
		}
		return nil, fmt.Errorf("key %q not found in map", key)
	case map[string][]string:
		key := ToString(idx)
		if v, ok := o[key]; ok {
			return toAnySlice(v), nil
		}
		for k, v := range o {
			if strings.EqualFold(k, key) {
				return toAnySlice(v), nil
			}
		}
		return nil, fmt.Errorf("key %q not found in map", key)
	case []any:
		i, err := ToInt(idx)
		if err != nil {
			return nil, fmt.Errorf("list index must be an integer: %v", err)
		}
		if i < 0 || int(i) >= len(o) {
			return nil, fmt.Errorf("list index out of range: %d (length %d)", i, len(o))
		}
		return o[i], nil
	case []string:
		i, err := ToInt(idx)
		if err != nil {
			return nil, fmt.Errorf("list index must be an integer: %v", err)
		}
		if i < 0 || int(i) >= len(o) {
			return nil, fmt.Errorf("list index out of range: %d (length %d)", i, len(o))
		}
		return o[i], nil
	case string:
		i, err := ToInt(idx)
		if err != nil {
			return nil, fmt.Errorf("string index must be an integer: %v", err)
		}
		rs := []rune(o)
		if i < 0 || int(i) >= len(rs) {
			return nil, fmt.Errorf("string index out of range: %d", i)
		}
		return string(rs[i]), nil
	case []byte:
		i, err := ToInt(idx)
		if err != nil {
			return nil, fmt.Errorf("bytes index must be an integer: %v", err)
		}
		if i < 0 || int(i) >= len(o) {
			return nil, fmt.Errorf("bytes index out of range: %d", i)
		}
		return int64(o[i]), nil
	default:
		return nil, fmt.Errorf("type %s does not support index access", TypeName(obj))
	}
}

// ToString converts an expression value into a string (used for {{...}} rendering and concatenation).
func ToString(v any) string {
	switch x := v.(type) {
	case nil:
		return ""
	case string:
		return x
	case []byte:
		return string(x)
	case bool:
		if x {
			return "true"
		}
		return "false"
	case fmt.Stringer:
		// A custom type keeps its own string form: values such as request.url, which are "both a map
		// and a URL", land here. Otherwise they would fall through to the %v branch below and turn
		// into "map[...]".
		return x.String()
	case int:
		return fmt.Sprintf("%d", x)
	case int64:
		return fmt.Sprintf("%d", x)
	case float64:
		return strings.TrimSuffix(strings.TrimSuffix(fmt.Sprintf("%f", x), "0"), ".")
	case []any, []string, map[string]any, map[string]string, map[string][]string:
		return fmt.Sprintf("%v", x)
	default:
		return fmt.Sprintf("%v", x)
	}
}

// ToBytes converts an expression value into a byte slice.
func ToBytes(v any) ([]byte, error) {
	switch x := v.(type) {
	case []byte:
		return x, nil
	case string:
		return []byte(x), nil
	default:
		return nil, fmt.Errorf("cannot convert %s to bytes", TypeName(v))
	}
}

// ToInt converts an expression value into an int64.
func ToInt(v any) (int64, error) {
	switch x := v.(type) {
	case int:
		return int64(x), nil
	case int64:
		return x, nil
	case float64:
		return int64(x), nil
	case string:
		// strconv rather than Sscanf("%d"): Sscanf stops at the first non-digit and
		// reports success, so a version string like "Apache/2.4.49" came back as 2.
		// An expression comparing that number then matched on a value the target
		// never stated. Refusing to parse is the safe direction: the rule does not
		// match instead of matching on a prefix nobody asked for.
		n, err := strconv.ParseInt(strings.TrimSpace(x), 10, 64)
		if err != nil {
			return 0, fmt.Errorf("cannot convert %q to an integer", x)
		}
		return n, nil
	case bool:
		if x {
			return 1, nil
		}
		return 0, nil
	default:
		return 0, fmt.Errorf("cannot convert %s to an integer", TypeName(v))
	}
}

func toAnySlice(in []string) []any {
	out := make([]any, len(in))
	for i, s := range in {
		out[i] = s
	}
	return out
}

func equalValues(a, b any) bool {
	// numbers: int and float compare against each other
	if an, aok := asFloat(a); aok {
		if bn, bok := asFloat(b); bok {
			return an == bn
		}
	}
	// lenient cross-comparison between string and bytes
	if as, ok := asStringLike(a); ok {
		if bs, ok := asStringLike(b); ok {
			return as == bs
		}
	}
	switch av := a.(type) {
	case nil:
		return b == nil
	case bool:
		bv, ok := b.(bool)
		return ok && av == bv
	case []any:
		bv, ok := b.([]any)
		if !ok || len(av) != len(bv) {
			return false
		}
		for i := range av {
			if !equalValues(av[i], bv[i]) {
				return false
			}
		}
		return true
	case []string:
		bv, ok := b.([]string)
		if !ok || len(av) != len(bv) {
			return false
		}
		for i := range av {
			if av[i] != bv[i] {
				return false
			}
		}
		return true
	}
	return fmt.Sprintf("%v", a) == fmt.Sprintf("%v", b)
}

func asFloat(v any) (float64, bool) {
	switch x := v.(type) {
	case int:
		return float64(x), true
	case int64:
		return float64(x), true
	case float64:
		return x, true
	default:
		return 0, false
	}
}

func asStringLike(v any) (string, bool) {
	switch x := v.(type) {
	case string:
		return x, true
	case []byte:
		return string(x), true
	default:
		return "", false
	}
}

func compareValues(a, b any) (int, error) {
	if an, ok := asFloat(a); ok {
		if bn, ok := asFloat(b); ok {
			switch {
			case an < bn:
				return -1, nil
			case an > bn:
				return 1, nil
			default:
				return 0, nil
			}
		}
	}
	if as, ok := asStringLike(a); ok {
		if bs, ok := asStringLike(b); ok {
			return strings.Compare(as, bs), nil
		}
	}
	return 0, fmt.Errorf("cannot compare %s with %s", TypeName(a), TypeName(b))
}

func regexSearch(a, b any) (bool, error) {
	// supports both spellings: text =~ pattern and pattern.bmatches(bytes)
	text, ok := asStringLike(a)
	pat, ok2 := asStringLike(b)
	if !ok || !ok2 {
		return false, fmt.Errorf("regex match needs string arguments, got %s and %s", TypeName(a), TypeName(b))
	}
	re, err := regexp.Compile(pat)
	if err != nil {
		return false, fmt.Errorf("regex compile failed: %v", err)
	}
	return re.MatchString(text), nil
}

func inValues(a, b any) (any, error) {
	switch bv := b.(type) {
	case map[string]any:
		_, ok := bv[ToString(a)]
		return ok, nil
	case map[string]string:
		_, ok := bv[ToString(a)]
		return ok, nil
	case map[string][]string:
		_, ok := bv[ToString(a)]
		return ok, nil
	case []any:
		for _, it := range bv {
			if equalValues(a, it) {
				return true, nil
			}
		}
		return false, nil
	case []string:
		s, _ := asStringLike(a)
		for _, it := range bv {
			if it == s {
				return true, nil
			}
		}
		return false, nil
	case string:
		s, ok := asStringLike(a)
		if !ok {
			return nil, fmt.Errorf("in left operand must be a string")
		}
		return strings.Contains(bv, s), nil
	case []byte:
		s, ok := asStringLike(a)
		if !ok {
			return nil, fmt.Errorf("in left operand must be a string")
		}
		return strings.Contains(string(bv), s), nil
	default:
		return nil, fmt.Errorf("in right operand type %s is not supported", TypeName(b))
	}
}

func plusValues(a, b any) (any, error) {
	if an, ok := asFloat(a); ok {
		if bn, ok := asFloat(b); ok {
			if _, isInt := a.(int64); isInt {
				if _, isInt2 := b.(int64); isInt2 {
					return int64(an + bn), nil
				}
			}
			return an + bn, nil
		}
	}
	if as, ok := a.(string); ok {
		if bs, ok := asStringLike(b); ok {
			return as + bs, nil
		}
	}
	if as, ok := a.([]byte); ok {
		if bs, ok := asStringLike(b); ok {
			return append(append([]byte{}, as...), []byte(bs)...), nil
		}
	}
	if al, ok := a.([]any); ok {
		if bl, ok := b.([]any); ok {
			return append(append([]any{}, al...), bl...), nil
		}
	}
	return nil, fmt.Errorf("+ does not support %s and %s", TypeName(a), TypeName(b))
}

func arithValues(op tokenKind, a, b any) (any, error) {
	an, ok := asFloat(a)
	if !ok {
		return nil, fmt.Errorf("arithmetic needs a number, got %s", TypeName(a))
	}
	bn, ok := asFloat(b)
	if !ok {
		return nil, fmt.Errorf("arithmetic needs a number, got %s", TypeName(b))
	}
	switch op {
	case tokMinus:
		if isIntLike(a) && isIntLike(b) {
			return int64(an) - int64(bn), nil
		}
		return an - bn, nil
	case tokStar:
		if isIntLike(a) && isIntLike(b) {
			return int64(an) * int64(bn), nil
		}
		return an * bn, nil
	case tokSlash:
		if bn == 0 {
			return nil, fmt.Errorf("division by zero")
		}
		if isIntLike(a) && isIntLike(b) {
			return int64(an) / int64(bn), nil
		}
		return an / bn, nil
	case tokPercent:
		// % always computes the remainder as integers, so the divide-by-zero guard has to inspect the
		// TRUNCATED integer: for 0 % 0.1 the float bn is 0.1 (!= 0) while int64(bn) is 0, so checking
		// only bn == 0 would go straight into int64 % int64 and panic: integer divide by zero.
		bi := int64(bn)
		if bn == 0 || bi == 0 {
			return nil, fmt.Errorf("modulo divisor is 0")
		}
		return int64(an) % bi, nil
	}
	return nil, fmt.Errorf("unknown arithmetic operator")
}

func isIntLike(v any) bool {
	switch v.(type) {
	case int, int64:
		return true
	}
	return false
}
