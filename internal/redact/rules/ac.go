package rules

// A small Aho-Corasick automaton over lower-cased ASCII keywords: one pass over the
// text finds every keyword occurrence for every rule at once.

type acNode struct {
	next [128]int32 // -1 = none; filled to a full DFA after build
	fail int32
	out  []int32 // keyword indexes ending here
}

type ac struct {
	nodes []acNode
	lens  []int
}

func newAC(keywords []string) *ac {
	a := &ac{nodes: []acNode{newNode()}}
	for i, k := range keywords {
		cur := int32(0)
		for j := 0; j < len(k); j++ {
			c := k[j] & 0x7f
			if a.nodes[cur].next[c] < 0 {
				a.nodes = append(a.nodes, newNode())
				a.nodes[cur].next[c] = int32(len(a.nodes) - 1)
			}
			cur = a.nodes[cur].next[c]
		}
		a.nodes[cur].out = append(a.nodes[cur].out, int32(i))
		a.lens = append(a.lens, len(k))
	}
	// BFS to set failure links and complete the transition table.
	queue := []int32{}
	for c := 0; c < 128; c++ {
		if n := a.nodes[0].next[c]; n >= 0 {
			a.nodes[n].fail = 0
			queue = append(queue, n)
		} else {
			a.nodes[0].next[c] = 0
		}
	}
	for len(queue) > 0 {
		u := queue[0]
		queue = queue[1:]
		for c := 0; c < 128; c++ {
			v := a.nodes[u].next[c]
			if v >= 0 {
				f := a.nodes[a.nodes[u].fail].next[c]
				a.nodes[v].fail = f
				a.nodes[v].out = append(a.nodes[v].out, a.nodes[f].out...)
				queue = append(queue, v)
			} else {
				a.nodes[u].next[c] = a.nodes[a.nodes[u].fail].next[c]
			}
		}
	}
	return a
}

func newNode() acNode {
	var n acNode
	for i := range n.next {
		n.next[i] = -1
	}
	return n
}

// scan calls hit(keyword, start) for each occurrence in text, matching ASCII letters
// case-insensitively. Non-ASCII bytes reset the automaton (keywords are ASCII).
func (a *ac) scan(text string, hit func(kw int32, start int)) {
	cur := int32(0)
	for i := 0; i < len(text); i++ {
		c := text[i]
		if c >= 0x80 {
			cur = 0
			continue
		}
		if c >= 'A' && c <= 'Z' {
			c += 'a' - 'A'
		}
		cur = a.nodes[cur].next[c]
		for _, k := range a.nodes[cur].out {
			hit(k, i+1-a.lens[k])
		}
	}
}
