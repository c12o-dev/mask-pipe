package engine

// keywordSet finds which rules have a keyword in a line. It is an Aho-Corasick
// automaton: one pass over the line however many rules there are.
type keywordSet struct {
	next  [][256]int32
	hits  []bitset // rules completed on entering each state, suffixes included
	any   []bool
	words int // length of a bitset
}

type bitset []uint64

func (b bitset) set(i int)      { b[i/64] |= 1 << (i % 64) }
func (b bitset) has(i int) bool { return b[i/64]&(1<<(i%64)) != 0 }

func lower(c byte) byte {
	if c >= 'A' && c <= 'Z' {
		return c + 'a' - 'A'
	}
	return c
}

// lowerASCII keeps offsets intact, which bytes.ToLower does not: it widens
// bytes that are not valid UTF-8.
func lowerASCII(b []byte) []byte {
	out := make([]byte, len(b))
	for i, c := range b {
		out[i] = lower(c)
	}
	return out
}

func newKeywordSet(keywords [][]string) *keywordSet {
	k := &keywordSet{words: (len(keywords) + 63) / 64}
	add := func() int32 {
		k.next = append(k.next, [256]int32{})
		k.hits = append(k.hits, make(bitset, k.words))
		return int32(len(k.next) - 1)
	}
	add()
	for rule, words := range keywords {
		for _, w := range words {
			s := int32(0)
			for i := range len(w) {
				c := lower(w[i])
				if k.next[s][c] == 0 {
					n := add()
					k.next[s][c] = n
				}
				s = k.next[s][c]
			}
			k.hits[s].set(rule)
		}
	}
	// Breadth-first: fill in failure transitions so every state has all 256.
	fail := make([]int32, len(k.next))
	var queue []int32
	for _, s := range k.next[0] {
		if s != 0 {
			queue = append(queue, s)
		}
	}
	for len(queue) > 0 {
		s := queue[0]
		queue = queue[1:]
		for i, w := range k.hits[fail[s]] {
			k.hits[s][i] |= w
		}
		for c := range 256 {
			t := k.next[s][c]
			if t == 0 {
				k.next[s][c] = k.next[fail[s]][c]
				continue
			}
			fail[t] = k.next[fail[s]][c]
			queue = append(queue, t)
		}
	}
	for s := range k.next {
		for c := 'A'; c <= 'Z'; c++ {
			k.next[s][c] = k.next[s][c+'a'-'A']
		}
		found := false
		for _, w := range k.hits[s] {
			found = found || w != 0
		}
		k.any = append(k.any, found)
	}
	return k
}

// scan sets in found every rule with a keyword in line.
func (k *keywordSet) scan(line []byte, found bitset) (hit bool) {
	s := int32(0)
	for _, c := range line {
		s = k.next[s][c]
		if k.any[s] {
			hit = true
			for i, w := range k.hits[s] {
				found[i] |= w
			}
		}
	}
	return hit
}
