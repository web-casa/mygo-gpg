//go:build windows

package hwunlock

// DefaultRegistry returns the platform-native hardware unlock registry for Windows.
func DefaultRegistry() *Registry {
	return NewRegistry(
		NewWindowsHelloPRFProvider(),
		NewWindowsFIDO2Provider(),
		NewWindowsDPAPIProvider(),
	)
}
