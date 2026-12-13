package rule

import "fmt"

// MatchLogTail renders the "] <description> => " tail of rule match debug log
// lines lazily. rule.String() only runs when the log entry is actually
// formatted, so a disabled debug level costs nothing.
func MatchLogTail(rule fmt.Stringer) fmt.Stringer {
	return matchLogTail{rule}
}

type matchLogTail struct {
	rule fmt.Stringer
}

func (t matchLogTail) String() string {
	if description := t.rule.String(); description != "" {
		return "] " + description + " => "
	}
	return "] => "
}
