package sniff

// Aliases for internal first-packet classification and light ClientHello
// parsing, exercised by the sniff_test package.

var (
	SnifferSkip         = snifferSkip
	HTTPPrefixState     = httpPrefixState
	ParseClientHelloSNI = parseClientHelloSNI
)

const (
	GateHeadLen = gateHeadLen

	HTTPIncomplete = httpIncomplete
	HTTPComplete   = httpComplete
	HTTPInvalid    = httpInvalid

	HelloComplete  = helloComplete
	HelloNeedMore  = helloNeedMore
	HelloUncertain = helloUncertain
)
