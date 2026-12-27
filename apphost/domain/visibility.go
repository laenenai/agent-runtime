package domain

// Caller is the authenticated caller context used for tenant and visibility
// scoping. Usable/Search require a non-empty Tenant before calling this logic.
type Caller struct {
	Tenant Tenant
	Space  string
	Sub    string
}

// Visible applies qualified-name visibility without consulting a registry or
// treating a personal id as a space id.
func Visible(n QualifiedName, c Caller) bool {
	level, id := n.Level()
	switch level {
	case NamePlatform, NameOrg:
		return true
	case NameSpace:
		return id != "" && c.Space != "" && id == c.Space
	case NamePersonal:
		return id != "" && c.Sub != "" && id == c.Sub
	default:
		return false
	}
}
