package tokenregistry

import "strings"

// ReferencePrefix selects the current Provider's in-memory credential.
// The Gateway supplies the workspace, Provider ID, name and environment key.
const ReferencePrefix = "bridge:"

// ValidReference accepts a credential name or an explicit logical path.
// Identifiers are opaque and case-sensitive. Never normalize path segments.
func ValidReference(value string) bool {
	path, ok := strings.CutPrefix(value, ReferencePrefix)
	if !ok || len(path) == 0 || len(path) > 256 {
		return false
	}
	for part := range strings.SplitSeq(path, "/") {
		if part == "" || part == "." || part == ".." {
			return false
		}
		for _, r := range part {
			switch {
			case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9', r == '_', r == '-', r == '.':
			default:
				return false
			}
		}
	}
	return true
}
