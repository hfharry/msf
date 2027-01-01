//go:build windows

package cloudflareredirect

func acquireDaemonLock(dataDir string) (func(), error) {
	return func() {}, nil
}
