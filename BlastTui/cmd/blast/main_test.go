package main

import "testing"

func TestIsDaemonCommandLine(t *testing.T) {
	if !isDaemonCommandLine([]byte("/usr/local/bin/blast\x00--daemon\x00--config\x00/etc/blast.yaml\x00")) {
		t.Fatal("daemon flag was not detected")
	}
	if isDaemonCommandLine([]byte("/usr/local/bin/blast\x00status\x00")) {
		t.Fatal("status process was mistaken for a daemon")
	}
}
