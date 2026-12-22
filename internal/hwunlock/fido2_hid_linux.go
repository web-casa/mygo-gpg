//go:build linux

package hwunlock

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"time"

	"golang.org/x/sys/unix"
)

const fidoUsagePage = uint16(0xF1D0)

// LinuxHIDRAWOpener discovers FIDO2 CTAP2 authenticators exposed via /dev/hidraw*
// without CGO or external binaries by inspecting the kernel HID report descriptor for Usage Page 0xF1D0.
type LinuxHIDRAWOpener struct{}

func (LinuxHIDRAWOpener) Probe() (bool, string) {
	paths := findLinuxFIDODevices()
	if len(paths) == 0 {
		return false, "no FIDO2 /dev/hidraw security key detected (check USB connection and udev permissions)"
	}
	for _, p := range paths {
		f, err := os.OpenFile(p, os.O_RDWR, 0)
		if err == nil {
			_ = f.Close()
			return true, "FIDO2 CTAP2 security key detected at " + p
		}
	}
	return false, fmt.Sprintf("FIDO2 security key detected at %s but permission denied (configure udev rules for hidraw)", paths[0])
}

func (LinuxHIDRAWOpener) Open(ctx context.Context) (HIDDevice, error) {
	paths := findLinuxFIDODevices()
	if len(paths) == 0 {
		return nil, errors.New("no FIDO2 /dev/hidraw device found")
	}
	var lastErr error
	for _, p := range paths {
		if ctx != nil && ctx.Err() != nil {
			return nil, ctx.Err()
		}
		fd, err := unix.Open(p, unix.O_RDWR|unix.O_CLOEXEC|unix.O_NONBLOCK, 0)
		if err != nil {
			lastErr = err
			continue
		}
		return &linuxHIDDevice{fd: fd, path: p}, nil
	}
	if lastErr != nil {
		return nil, fmt.Errorf("open FIDO2 hidraw device: %w", lastErr)
	}
	return nil, errors.New("unable to open any FIDO2 hidraw device")
}

// Enumerate returns lazy openers for all discovered FIDO2 /dev/hidraw devices so Unlock can try each authenticator sequentially.
func (LinuxHIDRAWOpener) Enumerate(ctx context.Context) ([]func(context.Context) (HIDDevice, error), error) {
	if ctx != nil && ctx.Err() != nil {
		return nil, ctx.Err()
	}
	paths := findLinuxFIDODevices()
	if len(paths) == 0 {
		return nil, errors.New("no FIDO2 /dev/hidraw device found")
	}
	openers := make([]func(context.Context) (HIDDevice, error), 0, len(paths))
	for _, p := range paths {
		devPath := p
		openers = append(openers, func(openCtx context.Context) (HIDDevice, error) {
			if openCtx != nil && openCtx.Err() != nil {
				return nil, openCtx.Err()
			}
			fd, err := unix.Open(devPath, unix.O_RDWR|unix.O_CLOEXEC|unix.O_NONBLOCK, 0)
			if err != nil {
				return nil, fmt.Errorf("open FIDO2 hidraw device %s: %w", devPath, err)
			}
			return &linuxHIDDevice{fd: fd, path: devPath}, nil
		})
	}
	return openers, nil
}

type linuxHIDDevice struct {
	fd   int
	path string
}

func (d *linuxHIDDevice) WritePacket(ctx context.Context, pkt []byte) error {
	if len(pkt) != ctaphidPacketSize {
		return fmt.Errorf("expected %d-byte CTAPHID packet, got %d", ctaphidPacketSize, len(pkt))
	}
	// Linux hidraw expects a leading 0x00 report ID byte when writing 64-byte HID reports.
	buf := make([]byte, 1+ctaphidPacketSize)
	buf[0] = 0x00
	copy(buf[1:], pkt)

	for {
		if ctx != nil && ctx.Err() != nil {
			return ctx.Err()
		}
		n, err := unix.Write(d.fd, buf)
		if err == nil {
			if n != len(buf) {
				return fmt.Errorf("short write to %s: wrote %d of %d bytes", d.path, n, len(buf))
			}
			return nil
		}
		if errors.Is(err, unix.EAGAIN) || errors.Is(err, unix.EINTR) {
			if pErr := pollFD(ctx, d.fd, unix.POLLOUT, 200*time.Millisecond); pErr != nil {
				if errors.Is(pErr, errPollTimeout) {
					continue
				}
				return pErr
			}
			continue
		}
		return err
	}
}

func (d *linuxHIDDevice) ReadPacket(ctx context.Context) ([]byte, error) {
	buf := make([]byte, ctaphidPacketSize)
	for {
		if ctx != nil && ctx.Err() != nil {
			return nil, ctx.Err()
		}
		if err := pollFD(ctx, d.fd, unix.POLLIN, 250*time.Millisecond); err != nil {
			if errors.Is(err, errPollTimeout) {
				continue
			}
			return nil, err
		}
		n, err := unix.Read(d.fd, buf)
		if err != nil {
			if errors.Is(err, unix.EAGAIN) || errors.Is(err, unix.EINTR) {
				continue
			}
			return nil, err
		}
		if n > 0 {
			return buf[:n], nil
		}
	}
}

func (d *linuxHIDDevice) Close() error {
	if d.fd >= 0 {
		err := unix.Close(d.fd)
		d.fd = -1
		return err
	}
	return nil
}

var errPollTimeout = errors.New("poll timeout")

func pollFD(ctx context.Context, fd int, events int16, timeout time.Duration) error {
	if ctx != nil && ctx.Err() != nil {
		return ctx.Err()
	}
	fds := []unix.PollFd{{Fd: int32(fd), Events: events}}
	n, err := unix.Poll(fds, int(timeout.Milliseconds()))
	if err != nil {
		if errors.Is(err, unix.EINTR) {
			return errPollTimeout
		}
		return err
	}
	if n == 0 {
		return errPollTimeout
	}
	if fds[0].Revents&(unix.POLLERR|unix.POLLHUP|unix.POLLNVAL) != 0 {
		return errors.New("FIDO2 HID device disconnected")
	}
	return nil
}

func findLinuxFIDODevices() []string {
	entries, err := os.ReadDir("/sys/class/hidraw")
	if err != nil {
		return nil
	}
	var found []string
	for _, e := range entries {
		name := e.Name()
		descPath := filepath.Join("/sys/class/hidraw", name, "device", "report_descriptor")
		raw, err := os.ReadFile(descPath)
		if err != nil {
			continue
		}
		if hidReportHasFIDOUsagePage(raw) {
			found = append(found, filepath.Join("/dev", name))
		}
	}
	sort.Strings(found)
	return found
}

// hidReportHasFIDOUsagePage parses a USB HID Report Descriptor looking for Usage Page 0xF1D0 (FIDO Alliance).
func hidReportHasFIDOUsagePage(desc []byte) bool {
	for i := 0; i < len(desc); {
		b := desc[i]
		i++
		if b == 0xFE { // Long item
			if i+1 >= len(desc) {
				break
			}
			dataSize := int(desc[i])
			i += 2 + dataSize
			continue
		}
		sizeCode := b & 0x03
		dataSize := int(sizeCode)
		if sizeCode == 3 {
			dataSize = 4
		}
		if i+dataSize > len(desc) {
			break
		}
		itemType := (b >> 2) & 0x03 // 1 = Global
		itemTag := (b >> 4) & 0x0F  // 0 = Usage Page
		if itemType == 1 && itemTag == 0 && dataSize == 2 {
			page := uint16(desc[i]) | (uint16(desc[i+1]) << 8)
			if page == fidoUsagePage {
				return true
			}
		}
		i += dataSize
	}
	return false
}
