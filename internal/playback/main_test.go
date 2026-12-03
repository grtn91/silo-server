package playback

import (
	"context"
	"os"
	"testing"
)

// TestMain stubs FFmpeg filter capability probes as supported, and the NVENC
// source size probe as unknown: argument tests build graphs for fake FFmpeg
// paths and inputs the real probes cannot run. Tests that
// exercise probe behavior or fallbacks override the relevant seam and restore
// it.
func TestMain(m *testing.M) {
	scaleReferenceSupported = func(string) bool { return true }
	overlayCUDASupported = func(context.Context, string, string) bool { return true }
	nvencSourceVideoSize = func(string, string) (int, int, bool) { return 0, 0, false }
	hardwareDeinterlaceFilter = defaultHardwareDeinterlaceFilterForTest
	os.Exit(m.Run())
}
