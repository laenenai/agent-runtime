package config

import (
	"strconv"
	"strings"
)

// Role is one issuer-scoped administrative right.
type Role string

// The four administrative rights.
const (
	RolePublish Role = "publish"
	RoleApprove Role = "approve"
	RoleStop    Role = "stop"
	RoleKeys    Role = "keys"
)

// Admin is a named certificate pin and its per-app grants.
type Admin struct {
	Name             string
	ClientCertSHA256 string
	Grants           map[string][]Role
}

type adminsDocument struct {
	Admins []adminEntry `yaml:"admins"`
}

type adminEntry struct {
	Name             string            `yaml:"name"`
	ClientCertSHA256 string            `yaml:"client_cert_sha256"`
	Grants           map[string][]Role `yaml:"grants"`
}

// LoadAdmins decodes admins, normalises certificate pins and resolves every
// grant against the already validated app list.
func LoadAdmins(raw []byte, apps []App) ([]Admin, error) {
	var document adminsDocument
	if err := decodeKnownYAML(raw, &document, "admins"); err != nil {
		return nil, err
	}
	knownApps := make(map[string]bool, len(apps))
	for _, app := range apps {
		knownApps[app.Name] = true
	}
	knownRoles := map[Role]bool{
		RolePublish: true, RoleApprove: true, RoleStop: true, RoleKeys: true,
	}
	admins := make([]Admin, 0, len(document.Admins))
	names := map[string]int{}
	pins := map[string]int{}
	for i, entry := range document.Admins {
		if previous, ok := names[entry.Name]; ok {
			return nil, invalidAdminField(i, "name", "duplicates admins["+strconv.Itoa(previous)+"]")
		}
		pin := strings.ToLower(strings.ReplaceAll(entry.ClientCertSHA256, ":", ""))
		if !lowerHex64Pattern.MatchString(pin) {
			return nil, invalidAdminField(i, "client_cert_sha256", "must contain exactly 64 hexadecimal characters after removing colons")
		}
		if previous, ok := pins[pin]; ok {
			return nil, invalidAdminField(i, "client_cert_sha256", "duplicates admins["+strconv.Itoa(previous)+"]")
		}
		if len(entry.Grants) == 0 {
			return nil, invalidAdminField(i, "grants", "must not be empty")
		}
		grants := make(map[string][]Role, len(entry.Grants))
		roleCount := 0
		for app, roles := range entry.Grants {
			if !knownApps[app] {
				return nil, invalidAdminField(i, "grants", "names an unknown app")
			}
			if len(roles) == 0 {
				return nil, invalidAdminField(i, "grants", "must not be empty")
			}
			for _, role := range roles {
				if !knownRoles[role] {
					return nil, invalidAdminField(i, "grants", "contains an unknown role")
				}
				roleCount++
			}
			grants[app] = append([]Role(nil), roles...)
		}
		if roleCount == 0 {
			return nil, invalidAdminField(i, "grants", "must not be empty")
		}
		admins = append(admins, Admin{Name: entry.Name, ClientCertSHA256: pin, Grants: grants})
		names[entry.Name] = i
		pins[pin] = i
	}
	return admins, nil
}

func invalidAdminField(index int, field, reason string) error {
	return invalidField("admins["+strconv.Itoa(index)+"]."+field, reason)
}
