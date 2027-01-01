package cloudflareredirect

import "testing"

func TestAcquireDaemonLockRejectsSecondHolder(t *testing.T) {
	dataDir := t.TempDir()

	release1, err := acquireDaemonLock(dataDir)
	if err != nil {
		t.Fatalf("first acquireDaemonLock failed: %v", err)
	}
	if release2, err := acquireDaemonLock(dataDir); err == nil {
		release2()
		release1()
		t.Fatal("expected second concurrent acquireDaemonLock to fail")
	}

	release1()

	release3, err := acquireDaemonLock(dataDir)
	if err != nil {
		t.Fatalf("acquireDaemonLock after release failed: %v", err)
	}
	release3()
}
