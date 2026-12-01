package common

// MaxNGramOrder is the largest supported sequence length. The fixed array keeps
// token boundaries unambiguous without delimiter encoding or hash collisions.
const MaxNGramOrder = 10

type NGramKey [MaxNGramOrder]string
