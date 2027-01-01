// Derived from Lscan's pkg/webtech/prefilter.go (MIT License, Copyright (c)
// 2026 Lscan contributors). Aho-Corasick candidate prefilter; see the notes on
// minLiteral below for why it exists and why it is exact rather than approximate.

package webtech

import (
	"sort"
	"strconv"
	"strings"
	"sync"
)

// The merged library holds ~16k rules and ~20k regexes. Running all of them
// against a few hundred KB of material costs 20k regex scans per page, which
// burns the whole budget after a few hundred URLs.
//
// Instead each match condition contributes a mandatory literal (literalHint),
// all literals go into one Aho-Corasick automaton, and one pass over the
// material says which literals actually occur. Only those rules get a regex;
// rules without a usable literal land in `always`, and those are mostly
// cookie/meta/header map lookups, i.e. nearly free.
//
// A shorter structure (3-byte window bitmaps) is only a superset: on a large
// page it admits hundreds of false candidates, each needing a full-page literal
// check — measured 7 s per page. The automaton gives the exact set, typically a
// few dozen candidates, ~1 ms per page.
//
// A third-party AC library is not worth it: only "does it occur" is needed, this
// is a little over a hundred lines, and a few MB of memory.
const minLiteral = 3

// prefilter is the candidate index. Read-only after construction, so it is safe
// for concurrent use.
type prefilter struct {
	// CSR layout: node v's edges are [edgeStart[v], edgeStart[v+1])
	edgeChar   []byte
	edgeTarget []int32
	edgeStart  []int32
	fail       []int32
	// Output chains: outHead holds a node's own literals, outLink points at the
	// nearest output node on the fail chain.
	outHead []int32
	outLink []int32
	// outNext links literals on the same node (indexed by literal number).
	outNext []int32
	// patternRule maps literal number -> rule index
	patternRule []int32
	// always holds rules with no usable literal; they are checked on every page.
	always []int32
	nodes  int32
}

func buildPrefilter(rules []*Rule) *prefilter {
	pf := &prefilter{}
	// 1) Collect literals; every match condition of a rule counts separately,
	// since any one of them makes the rule a candidate.
	var literals []string
	for i, r := range rules {
		always := len(r.Match) == 0
		for j := range r.Match {
			m := &r.Match[j]
			if !m.hasPattern || !m.hasLit || len(m.literal) < minLiteral {
				always = true
				continue
			}
			literals = append(literals, strings.ToLower(m.literal))
			pf.patternRule = append(pf.patternRule, int32(i))
		}
		if always {
			pf.always = append(pf.always, int32(i))
		}
	}

	// 2) Build the trie. One global (node, byte) -> child map is far cheaper than
	// a map per node.
	type key struct {
		node int32
		ch   byte
	}
	children := make(map[key]int32, len(literals)*4)
	pf.nodes = 1 // node 0 is the root
	terminal := make(map[int32][]int32, len(literals))
	for pid, lit := range literals {
		state := int32(0)
		for i := 0; i < len(lit); i++ {
			k := key{state, lit[i]}
			next, ok := children[k]
			if !ok {
				next = pf.nodes
				pf.nodes++
				children[k] = next
			}
			state = next
		}
		terminal[state] = append(terminal[state], int32(pid))
	}

	// 3) Convert to CSR with each node's edges sorted by byte, so step() can
	// binary search.
	type edge struct {
		ch byte
		to int32
	}
	edges := make([][]edge, pf.nodes)
	for k, to := range children {
		edges[k.node] = append(edges[k.node], edge{k.ch, to})
	}
	pf.edgeStart = make([]int32, pf.nodes+1)
	pf.edgeChar = make([]byte, 0, len(children))
	pf.edgeTarget = make([]int32, 0, len(children))
	for n := int32(0); n < pf.nodes; n++ {
		pf.edgeStart[n] = int32(len(pf.edgeChar))
		list := edges[n]
		sort.Slice(list, func(a, b int) bool { return list[a].ch < list[b].ch })
		for _, e := range list {
			pf.edgeChar = append(pf.edgeChar, e.ch)
			pf.edgeTarget = append(pf.edgeTarget, e.to)
		}
	}
	pf.edgeStart[pf.nodes] = int32(len(pf.edgeChar))

	// 4) fail links and output links
	pf.fail = make([]int32, pf.nodes)
	pf.outHead = make([]int32, pf.nodes)
	pf.outLink = make([]int32, pf.nodes)
	pf.outNext = make([]int32, len(pf.patternRule))
	for n := int32(0); n < pf.nodes; n++ {
		pf.outHead[n] = -1
		pf.outLink[n] = -1
	}
	for i := range pf.outNext {
		pf.outNext[i] = -1
	}
	for node, pids := range terminal {
		for i, pid := range pids {
			if i == 0 {
				pf.outHead[node] = pid
			} else {
				pf.outNext[pids[i-1]] = pid
			}
		}
	}
	pf.buildFail()
	return pf
}

func (pf *prefilter) buildFail() {
	queue := make([]int32, 0, 1024)
	for e := pf.edgeStart[0]; e < pf.edgeStart[1]; e++ {
		pf.fail[pf.edgeTarget[e]] = 0
		queue = append(queue, pf.edgeTarget[e])
	}
	for len(queue) > 0 {
		v := queue[0]
		queue = queue[1:]
		// Output link: nearest node on the fail chain that has output. The root
		// has none, so the chain terminates there.
		if fv := pf.fail[v]; fv != 0 {
			if pf.outHead[fv] != -1 {
				pf.outLink[v] = fv
			} else {
				pf.outLink[v] = pf.outLink[fv]
			}
		}
		for e := pf.edgeStart[v]; e < pf.edgeStart[v+1]; e++ {
			ch := pf.edgeChar[e]
			u := pf.edgeTarget[e]
			// Each edge restarts from fail[v]. Reusing a mutated f across siblings
			// makes the second child inherit the first child's fail and corrupts the
			// whole automaton.
			f := pf.fail[v]
			for {
				if next, ok := pf.step(f, ch); ok {
					pf.fail[u] = next
					break
				}
				if f == 0 {
					pf.fail[u] = 0
					break
				}
				f = pf.fail[f]
			}
			queue = append(queue, u)
		}
	}
}

// step follows one CSR edge by binary search.
func (pf *prefilter) step(state int32, ch byte) (int32, bool) {
	lo, hi := pf.edgeStart[state], pf.edgeStart[state+1]
	for lo < hi {
		mid := (lo + hi) / 2
		switch c := pf.edgeChar[mid]; {
		case c < ch:
			lo = mid + 1
		case c > ch:
			hi = mid
		default:
			return pf.edgeTarget[mid], true
		}
	}
	return 0, false
}

// Candidate masks are fixed-length []bool, pooled to avoid one allocation per page.
var candPool = sync.Pool{New: func() any { return new([]bool) }}

func getCandidateBuf(n int) []bool {
	ptr := candPool.Get().(*[]bool)
	buf := *ptr
	if cap(buf) < n {
		buf = make([]bool, n)
	}
	buf = buf[:n]
	for i := range buf {
		buf[i] = false
	}
	return buf
}

func putCandidateBuf(buf []bool) {
	if cap(buf) < 1024 {
		return
	}
	candPool.Put(&buf)
}

// candidates returns the mask of rules whose regex must be checked.
// blob must already be lower-cased; n is the total rule count (mask length).
func (pf *prefilter) candidates(blob []byte, n int) []bool {
	out := getCandidateBuf(n)
	for _, i := range pf.always {
		out[i] = true
	}
	if pf.nodes == 0 || len(pf.edgeStart) == 0 {
		return out
	}
	state := int32(0)
	for i := 0; i < len(blob); i++ {
		ch := blob[i]
		for {
			if next, ok := pf.step(state, ch); ok {
				state = next
				break
			}
			if state == 0 {
				break
			}
			state = pf.fail[state]
		}
		for v := state; v >= 0; v = pf.outLink[v] {
			if pf.outHead[v] == -1 {
				continue
			}
			for pid := pf.outHead[v]; pid >= 0; pid = pf.outNext[pid] {
				out[pf.patternRule[pid]] = true
			}
		}
	}
	return out
}

// blob concatenates every material of a response, lower-cased, for one
// prefilter pass.
//
// Concatenation is safe: the prefilter only asks whether bytes occurred, so a
// literal present in any material is present in the blob. A literal spanning two
// materials is at worst a false candidate that costs one extra regex; it cannot
// cause a false positive. Lower-casing is equally safe because literals are
// registered lower-cased, so a case-sensitive rule merely joins the candidate
// set and the regex still decides.
func (db *DB) blob(m Material) []byte {
	var b strings.Builder
	size := len(m.Body) + len(m.HeaderBlock) + len(m.Title) + len(m.ScriptSrc) +
		len(m.Scripts) + len(m.CSS) + 64
	for _, v := range m.Header {
		size += len(v) + 8
	}
	for _, v := range m.Cookies {
		size += len(v) + 8
	}
	for k, v := range m.Meta {
		size += len(k) + len(v) + 8
	}
	b.Grow(size)

	b.WriteString(m.HeaderBlock)
	b.WriteByte('\n')
	b.Write(m.Body)
	b.WriteByte('\n')
	b.WriteString(m.Title)
	b.WriteByte('\n')
	b.WriteString(m.ScriptSrc)
	b.WriteByte('\n')
	b.WriteString(m.Scripts)
	b.WriteByte('\n')
	b.WriteString(m.CSS)
	b.WriteByte('\n')
	b.WriteString(m.URL)
	for k, v := range m.Header {
		b.WriteByte('\n')
		b.WriteString(k)
		b.WriteByte(':')
		b.WriteString(v)
	}
	for k, v := range m.Cookies {
		b.WriteByte('\n')
		b.WriteString(k)
		b.WriteByte('=')
		b.WriteString(v)
	}
	for k, v := range m.Meta {
		b.WriteByte('\n')
		b.WriteString(k)
		b.WriteByte('=')
		b.WriteString(v)
	}
	if m.HasFavicon {
		b.WriteByte('\n')
		b.WriteString(strconv.FormatInt(m.FaviconHash, 10))
	}
	raw := b.String()

	// One ASCII-only lower-case pass: cheaper than strings.ToLower (no Unicode
	// scan) and it leaves non-ASCII bytes intact, so regexes over non-Latin
	// titles still match.
	out := make([]byte, len(raw))
	changed := false
	for i := 0; i < len(raw); i++ {
		c := raw[i]
		if c >= 'A' && c <= 'Z' {
			c += 'a' - 'A'
			changed = true
		}
		out[i] = c
	}
	if !changed {
		return []byte(raw)
	}
	return out
}
