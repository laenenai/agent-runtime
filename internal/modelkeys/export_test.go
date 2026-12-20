package modelkeys

// DeriveKeyForTest exposes deriveKey to the external tests.
func DeriveKeyForTest(secret, info string) []byte {
	k, err := deriveKey(secret, info)
	if err != nil {
		return nil
	}
	return k
}
