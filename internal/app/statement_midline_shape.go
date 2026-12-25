package app

import (
	"regexp"
	"strings"
)

// Statement shapes behind ordinary words and a number on the same line
// (issue #524). A verb and any following word is normal English, so a
// statement behind words and a number must show the verb's statement shape
// before its weight counts. Where the shape cannot tell an ordinary phrase
// from a statement, such as an object word behind CREATE or DROP, the shared
// task check treats the value as text.
var (
	midlineObjectShape = regexp.MustCompile(`(?is)^(?:create(?:[\s\x0b]+or[\s\x0b]+replace)?|drop|alter|truncate)\b[\s\x0b]+([a-z_][a-z0-9_]*)[\s\x0b]+([a-z0-9_$#]+)`)
	midlineDeleteShape = regexp.MustCompile(`(?is)^delete\b[\s\x0b]+from[\s\x0b]+([a-z0-9_$#]+)`)
	midlineInsertInto  = regexp.MustCompile(`(?is)^insert\b[\s\x0b]+into[\s\x0b]+([a-z0-9_$#]+)`)
	midlineInsertRows  = regexp.MustCompile(`(?is)^insert\b[\s\x0b]+([a-z0-9_$#]+)[\s\x0b]*(?:values|select)\b`)
	midlineInsertCols  = regexp.MustCompile(`(?is)^insert\b[\s\x0b]+([a-z0-9_$#]+)[ \t]*\(`)
	midlineUpdateShape = regexp.MustCompile(`(?is)^update\b[\s\x0b]+([a-z0-9_$#.]+)[\s\x0b]+set[\s\x0b]+[a-z0-9_$#.]+(?:[ 	]*=|[\s\x0b]+[^\s])`)
	midlineSelectFrom  = regexp.MustCompile(`(?is)^select\b.*\bfrom[\s\x0b]+([a-z0-9_$#]+)`)
	midlineSelectCall  = regexp.MustCompile(`(?is)^select\b[\s\x0b]+(?:[a-z0-9_$#]+[ \t]*\(|@@?[a-z0-9_$#]+)`)
	midlineUnionShape  = regexp.MustCompile(`(?is)^union\b[\s\x0b]*(?:all|select|distinct)\b`)
	midlineGrantHead   = regexp.MustCompile(`(?is)^grant\b[\s\x0b]+([a-z0-9_$#]+)\b`)
	midlineGrantTarget = regexp.MustCompile(`(?is)\b(?:on|to)\b`)
	midlineMergeShape  = regexp.MustCompile(`(?is)^merge\b[\s\x0b]+(?:into[\s\x0b]+)?([a-z0-9_$#]+)\b.*\busing[\s\x0b]+([a-z0-9_$#]+)\b`)
	midlineBackupShape = regexp.MustCompile(`(?is)^backup\b[\s\x0b]+(?:database|log)\b`)
	midlineExecShape   = regexp.MustCompile(`(?is)^exec(?:ute)?\b[\s\x0b]*(?:\([\s\x0b]*)?(?:sp_[a-z0-9_]+|xp_[a-z0-9_]+|[a-z0-9_$#]+\.[a-z0-9_$#.]+|@@?[a-z0-9_$#]+|['"])`)
	midlineLoadShape   = regexp.MustCompile(`(?is)^load\b[\s\x0b]+data\b`)
	midlineRenameShape = regexp.MustCompile(`(?is)^rename\b[\s\x0b]+table[\s\x0b]+([a-z0-9_$#]+)`)

	// midlineObjectTypes are the object words CREATE, DROP, ALTER and TRUNCATE
	// take before a name.
	midlineObjectTypes = wordSet(`table database view index user role procedure function trigger schema`)
	// midlineNotNames are words that cannot be an object name in a statement;
	// they keep ordinary phrases such as "drop table by the door" and "create
	// table of contents" text.
	midlineNotNames = wordSet(`a an the and or but of by for in on at to from with as is are was were be been it this that these those your my our their his her its no not new old`)
	// midlineGrantPrivileges lists the words GRANT takes before ON or TO.
	midlineGrantPrivileges = wordSet(`all alter any authenticate backup checkpoint connect control create delete drop event exec execute function impersonate index insert lock privileges process receive references reload replication role routine schema select server showplan shutdown table take trigger update usage user view`)
)

// midlineStatementShape reports whether a verb behind words and a number on the
// same line begins a statement of its own, not ordinary prose.
func midlineStatementShape(text string) bool {
	return midlineObjectDeleteShape(text) || midlineInsertShape(text) ||
		midlineRowShape(text) || midlineAccessShape(text) ||
		midlineAdminShape(text)
}

func midlineObjectDeleteShape(text string) bool {
	if m := midlineObjectShape.FindStringSubmatch(text); m != nil {
		return midlineObjectTypes[strings.ToLower(m[1])] && !midlineNotNames[strings.ToLower(m[2])]
	}
	if m := midlineDeleteShape.FindStringSubmatch(text); m != nil {
		return !midlineNotNames[strings.ToLower(m[1])]
	}
	return false
}

func midlineInsertShape(text string) bool {
	if m := midlineInsertInto.FindStringSubmatch(text); m != nil {
		return !midlineNotNames[strings.ToLower(m[1])]
	}
	if m := midlineInsertRows.FindStringSubmatch(text); m != nil {
		return !midlineNotNames[strings.ToLower(m[1])]
	}
	if m := midlineInsertCols.FindStringSubmatch(text); m != nil {
		return !midlineNotNames[strings.ToLower(m[1])]
	}
	return false
}

func midlineRowShape(text string) bool {
	if m := midlineUpdateShape.FindStringSubmatch(text); m != nil {
		return !midlineNotNames[strings.ToLower(m[1])]
	}
	if m := midlineSelectFrom.FindStringSubmatch(text); m != nil {
		return !midlineNotNames[strings.ToLower(m[1])]
	}
	return midlineSelectCall.MatchString(text)
}

func midlineAccessShape(text string) bool {
	if midlineUnionShape.MatchString(text) || midlineBackupShape.MatchString(text) || midlineLoadShape.MatchString(text) {
		return true
	}
	if m := midlineRenameShape.FindStringSubmatch(text); m != nil {
		return !midlineNotNames[strings.ToLower(m[1])]
	}
	return false
}

func midlineAdminShape(text string) bool {
	if m := midlineGrantHead.FindStringSubmatch(text); m != nil {
		return midlineGrantPrivileges[strings.ToLower(m[1])] && midlineGrantTarget.MatchString(text)
	}
	if m := midlineMergeShape.FindStringSubmatch(text); m != nil {
		return !midlineNotNames[strings.ToLower(m[1])] && !midlineNotNames[strings.ToLower(m[2])]
	}
	return midlineExecShape.MatchString(text)
}
