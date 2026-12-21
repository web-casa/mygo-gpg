//go:build !darwin && !windows && !linux

package hwunlock

// DefaultRegistry returns an empty hardware unlock registry on unsupported platforms.
func DefaultRegistry() *Registry {
	return NewRegistry()
}
