// Package expr implements a compatible subset of the xray v2 PoC expression DSL.
//
// Design goals:
//  1. Syntax stays very close to CEL: response.status == 200 && response.body.bcontains(b"xxx")
//  2. No third-party dependencies (the aim of this package is to stay small, controllable and
//     compilable offline);
//  3. Evaluation failures always return an error, so the caller decides between "no match" and
//     "bad template"; never panic.
//
// Divergences from CEL (all intentional):
//   - no type-checking phase: dynamic types plus runtime checks, and every error carries a source position;
//   - string/bytes comparison is lenient (a string and a bytes value may be compared), old PoCs mix them freely;
//   - no CEL macros, no time types, no dyn type system.
package expr

import (
	"fmt"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"
)

// tokenKind is the kind of a lexical token.
type tokenKind int

const (
	tokEOF tokenKind = iota
	tokIdent
	tokString
	tokBytes
	tokInt
	tokFloat
	tokLParen
	tokRParen
	tokLBracket
	tokRBracket
	tokLBrace
	tokRBrace
	tokComma
	tokColon
	tokDot
	tokQuestion
	tokPlus
	tokMinus
	tokStar
	tokSlash
	tokPercent
	tokBang
	tokEq
	tokNe
	tokLt
	tokLe
	tokGt
	tokGe
	tokAnd
	tokOr
	tokMatch    // =~
	tokNotMatch // !~
	tokIn
)

func (k tokenKind) String() string {
	switch k {
	case tokEOF:
		return "EOF"
	case tokIdent:
		return "identifier"
	case tokString:
		return "string"
	case tokBytes:
		return "bytes"
	case tokInt, tokFloat:
		return "number"
	case tokLParen:
		return "("
	case tokRParen:
		return ")"
	case tokLBracket:
		return "["
	case tokRBracket:
		return "]"
	case tokLBrace:
		return "{"
	case tokRBrace:
		return "}"
	case tokComma:
		return ","
	case tokColon:
		return ":"
	case tokDot:
		return "."
	case tokQuestion:
		return "?"
	case tokPlus:
		return "+"
	case tokMinus:
		return "-"
	case tokStar:
		return "*"
	case tokSlash:
		return "/"
	case tokPercent:
		return "%"
	case tokBang:
		return "!"
	case tokEq:
		return "=="
	case tokNe:
		return "!="
	case tokLt:
		return "<"
	case tokLe:
		return "<="
	case tokGt:
		return ">"
	case tokGe:
		return ">="
	case tokAnd:
		return "&&"
	case tokOr:
		return "||"
	case tokMatch:
		return "=~"
	case tokNotMatch:
		return "!~"
	case tokIn:
		return "in"
	default:
		return "unknown"
	}
}

// token is one lexical token; pos is a byte offset used for error reporting.
type token struct {
	kind tokenKind
	text string
	val  any // actual value of a string/bytes/number literal
	pos  int
}

// lexError is a lexical error.
type lexError struct {
	pos int
	msg string
}

func (e *lexError) Error() string { return fmt.Sprintf("position %d: %s", e.pos, e.msg) }

// lex splits the source into a token sequence.
func lex(src string) ([]token, error) {
	var out []token
	i := 0
	n := len(src)
	for i < n {
		c := src[i]
		// whitespace
		if c == ' ' || c == '\t' || c == '\r' || c == '\n' {
			i++
			continue
		}
		// comment: # or // up to end of line (occasionally seen in PoCs)
		if c == '#' || (c == '/' && i+1 < n && src[i+1] == '/') {
			for i < n && src[i] != '\n' {
				i++
			}
			continue
		}
		// Invalid UTF-8 has to be rejected before the switch: a lone continuation byte such as
		// 0xE4 is treated as a letter by isIdentStart(rune(c)) (rune(0xE4) = 'ä'), but scanIdent
		// decodes RuneError/size=1 via DecodeRuneInString and breaks immediately, so the returned
		// next still equals i -- the loop spins in place, burning CPU while appending tokens
		// forever until OOM. Template expressions come entirely from external YAML, so this path
		// must return an error instead of spinning.
		if c >= utf8.RuneSelf {
			if r, size := utf8.DecodeRuneInString(src[i:]); r == utf8.RuneError && size == 1 {
				return nil, &lexError{pos: i, msg: "invalid UTF-8 byte"}
			}
		}
		start := i
		switch {
		case c == '(':
			out = append(out, token{kind: tokLParen, text: "(", pos: start})
			i++
		case c == ')':
			out = append(out, token{kind: tokRParen, text: ")", pos: start})
			i++
		case c == '[':
			out = append(out, token{kind: tokLBracket, text: "[", pos: start})
			i++
		case c == ']':
			out = append(out, token{kind: tokRBracket, text: "]", pos: start})
			i++
		case c == '{':
			out = append(out, token{kind: tokLBrace, text: "{", pos: start})
			i++
		case c == '}':
			out = append(out, token{kind: tokRBrace, text: "}", pos: start})
			i++
		case c == ',':
			out = append(out, token{kind: tokComma, text: ",", pos: start})
			i++
		case c == ':':
			out = append(out, token{kind: tokColon, text: ":", pos: start})
			i++
		case c == '.':
			out = append(out, token{kind: tokDot, text: ".", pos: start})
			i++
		case c == '?':
			out = append(out, token{kind: tokQuestion, text: "?", pos: start})
			i++
		case c == '+':
			out = append(out, token{kind: tokPlus, text: "+", pos: start})
			i++
		case c == '-':
			out = append(out, token{kind: tokMinus, text: "-", pos: start})
			i++
		case c == '*':
			out = append(out, token{kind: tokStar, text: "*", pos: start})
			i++
		case c == '/':
			out = append(out, token{kind: tokSlash, text: "/", pos: start})
			i++
		case c == '%':
			out = append(out, token{kind: tokPercent, text: "%", pos: start})
			i++
		case c == '&':
			if i+1 < n && src[i+1] == '&' {
				out = append(out, token{kind: tokAnd, text: "&&", pos: start})
				i += 2
			} else {
				return nil, &lexError{pos: start, msg: "single & is not a valid operator (expected &&)"}
			}
		case c == '|':
			if i+1 < n && src[i+1] == '|' {
				out = append(out, token{kind: tokOr, text: "||", pos: start})
				i += 2
			} else {
				return nil, &lexError{pos: start, msg: "single | is not a valid operator (expected ||)"}
			}
		case c == '!':
			if i+1 < n && src[i+1] == '=' {
				out = append(out, token{kind: tokNe, text: "!=", pos: start})
				i += 2
			} else if i+1 < n && src[i+1] == '~' {
				out = append(out, token{kind: tokNotMatch, text: "!~", pos: start})
				i += 2
			} else {
				out = append(out, token{kind: tokBang, text: "!", pos: start})
				i++
			}
		case c == '=':
			if i+1 < n && src[i+1] == '=' {
				out = append(out, token{kind: tokEq, text: "==", pos: start})
				i += 2
			} else if i+1 < n && src[i+1] == '~' {
				out = append(out, token{kind: tokMatch, text: "=~", pos: start})
				i += 2
			} else {
				return nil, &lexError{pos: start, msg: "single = is not a valid operator (expected ==)"}
			}
		case c == '<':
			if i+1 < n && src[i+1] == '=' {
				out = append(out, token{kind: tokLe, text: "<=", pos: start})
				i += 2
			} else {
				out = append(out, token{kind: tokLt, text: "<", pos: start})
				i++
			}
		case c == '>':
			if i+1 < n && src[i+1] == '=' {
				out = append(out, token{kind: tokGe, text: ">=", pos: start})
				i += 2
			} else {
				out = append(out, token{kind: tokGt, text: ">", pos: start})
				i++
			}
		case c == '"' || c == '\'':
			s, next, err := scanString(src, i, false)
			if err != nil {
				return nil, err
			}
			out = append(out, token{kind: tokString, text: src[start:next], val: s, pos: start})
			i = next
		case c == 'b' || c == 'B':
			// b"..." / b'...' byte-string literal
			if i+1 < n && (src[i+1] == '"' || src[i+1] == '\'') {
				s, next, err := scanString(src, i+1, true)
				if err != nil {
					return nil, err
				}
				out = append(out, token{kind: tokBytes, text: src[start:next], val: []byte(s), pos: start})
				i = next
			} else {
				id, next := scanIdent(src, i)
				out = append(out, token{kind: tokIdent, text: id, pos: start})
				i = next
			}
		case c == 'r' || c == 'R':
			// r"..." / r'...' raw string literal (CEL syntax, very common in regexes)
			if i+1 < n && (src[i+1] == '"' || src[i+1] == '\'') {
				var raw string
				var next int
				var err error
				if src[i+1] == '"' {
					raw, next, err = scanRawString(src, i+1, '"')
				} else {
					raw, next, err = scanRawString(src, i+1, '\'')
				}
				if err != nil {
					return nil, err
				}
				out = append(out, token{kind: tokString, text: src[start:next], val: raw, pos: start})
				i = next
			} else {
				id, next := scanIdent(src, i)
				out = append(out, token{kind: tokIdent, text: id, pos: start})
				i = next
			}
		case c >= '0' && c <= '9':
			tok, next, err := scanNumber(src, i)
			if err != nil {
				return nil, err
			}
			out = append(out, tok)
			i = next
		case isIdentStart(rune(c)):
			id, next := scanIdent(src, i)
			switch id {
			case "in":
				out = append(out, token{kind: tokIn, text: id, pos: start})
			case "true":
				out = append(out, token{kind: tokIdent, text: id, val: true, pos: start})
			case "false":
				out = append(out, token{kind: tokIdent, text: id, val: false, pos: start})
			case "null", "nil":
				out = append(out, token{kind: tokIdent, text: id, val: nil, pos: start})
			default:
				out = append(out, token{kind: tokIdent, text: id, pos: start})
			}
			i = next
		default:
			r, _ := utf8.DecodeRuneInString(src[i:])
			return nil, &lexError{pos: start, msg: fmt.Sprintf("unrecognized character %q", r)}
		}
		// Forward-progress guarantee: every branch must consume at least one byte, otherwise the
		// outer for loop never terminates. This is a backstop assertion that normal paths can never
		// hit; overlooking it is exactly what caused the UTF-8 hang described above.
		if i <= start {
			return nil, &lexError{pos: start, msg: "lexer failed to advance at this position"}
		}
	}
	out = append(out, token{kind: tokEOF, pos: n})
	return out, nil
}

func isIdentStart(r rune) bool {
	return r == '_' || r == '$' || unicode.IsLetter(r)
}

func isIdentPart(r rune) bool {
	return r == '_' || r == '$' || unicode.IsLetter(r) || unicode.IsDigit(r)
}

func scanIdent(src string, i int) (string, int) {
	start := i
	for i < len(src) {
		r, size := utf8.DecodeRuneInString(src[i:])
		if !isIdentPart(r) {
			break
		}
		i += size
	}
	return src[start:i], i
}

func scanNumber(src string, i int) (token, int, error) {
	start := i
	isFloat := false
	for i < len(src) && src[i] >= '0' && src[i] <= '9' {
		i++
	}
	if i < len(src) && src[i] == '.' && i+1 < len(src) && src[i+1] >= '0' && src[i+1] <= '9' {
		isFloat = true
		i++
		for i < len(src) && src[i] >= '0' && src[i] <= '9' {
			i++
		}
	}
	text := src[start:i]
	if isFloat {
		f, err := strconv.ParseFloat(text, 64)
		if err != nil {
			return token{}, i, &lexError{pos: start, msg: "invalid number " + text}
		}
		return token{kind: tokFloat, text: text, val: f, pos: start}, i, nil
	}
	v, err := strconv.ParseInt(text, 10, 64)
	if err != nil {
		return token{}, i, &lexError{pos: start, msg: "invalid number " + text}
	}
	return token{kind: tokInt, text: text, val: v, pos: start}, i, nil
}

// scanRawString parses a raw string (backslash escapes are not processed).
func scanRawString(src string, quote int, q byte) (string, int, error) {
	i := quote + 1
	for i < len(src) {
		if src[i] == q {
			return src[quote+1 : i], i + 1, nil
		}
		i++
	}
	return "", 0, &lexError{pos: quote, msg: "unterminated raw string"}
}

// scanString parses a quoted string. quote is the index of the quote character itself;
// asBytes only affects the error message.
func scanString(src string, quote int, asBytes bool) (string, int, error) {
	q := src[quote]
	var b strings.Builder
	i := quote + 1
	for i < len(src) {
		c := src[i]
		if c == q {
			return b.String(), i + 1, nil
		}
		if c == '\\' {
			if i+1 >= len(src) {
				break
			}
			esc := src[i+1]
			switch esc {
			case 'n':
				b.WriteByte('\n')
			case 'r':
				b.WriteByte('\r')
			case 't':
				b.WriteByte('\t')
			case '0':
				b.WriteByte(0)
			case '\\':
				b.WriteByte('\\')
			case '\'':
				b.WriteByte('\'')
			case '"':
				b.WriteByte('"')
			case '/':
				b.WriteByte('/')
			case 'x':
				if i+3 >= len(src) {
					return "", 0, &lexError{pos: i, msg: "incomplete \\x escape"}
				}
				v, err := strconv.ParseUint(src[i+2:i+4], 16, 8)
				if err != nil {
					return "", 0, &lexError{pos: i, msg: "invalid \\x escape"}
				}
				b.WriteByte(byte(v))
				i += 4
				continue
			case 'u':
				if i+5 >= len(src) {
					return "", 0, &lexError{pos: i, msg: "incomplete \\u escape"}
				}
				v, err := strconv.ParseUint(src[i+2:i+6], 16, 32)
				if err != nil {
					return "", 0, &lexError{pos: i, msg: "invalid \\u escape"}
				}
				b.WriteRune(rune(v))
				i += 6
				continue
			default:
				// unknown escape: keep the character itself (lenient, so one odd escape does not
				// fail the whole expression)
				b.WriteByte(esc)
			}
			i += 2
			continue
		}
		b.WriteByte(c)
		i++
	}
	kind := "string"
	if asBytes {
		kind = "bytes"
	}
	return "", 0, &lexError{pos: quote, msg: "unterminated " + kind}
}
