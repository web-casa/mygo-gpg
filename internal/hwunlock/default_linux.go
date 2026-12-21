//go:build linux

package hwunlock

// DefaultRegistry returns the platform-native hardware unlock registry for Linux.
func DefaultRegistry() *Registry {
	return NewRegistry(
		NewFIDO2Provider(LinuxHIDRAWOpener{}),
		NewLinuxSecretServiceProvider(),
	)
}
