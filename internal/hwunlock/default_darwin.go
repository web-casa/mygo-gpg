//go:build darwin && !ios

package hwunlock

// DefaultRegistry returns the platform-native hardware unlock registry for macOS.
func DefaultRegistry() *Registry {
	return NewRegistry(
		NewMacOSTouchIDProvider(),
	)
}
