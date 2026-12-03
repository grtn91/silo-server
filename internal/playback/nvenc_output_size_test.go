package playback

import (
	"strings"
	"testing"
)

// A CUDA-decoded NVENC graph must end at a fixed size with FFmpeg's automatic
// scale off, or a mid-stream frames-context change kills the transcode (or,
// with the scale off and no fixed size, crops a reshaped frame). CPU decode
// rotates frames by the source's display matrix, so it keeps the automatic
// scale, as does a source whose size the probe cannot read.
func TestNVENCOutputSizePin(t *testing.T) {
	probe := nvencSourceVideoSize
	t.Cleanup(func() { nvencSourceVideoSize = probe })
	nvencSourceVideoSize = func(_, input string) (int, int, bool) {
		if input == "/media/unreadable.mkv" {
			return 0, 0, false
		}
		return 3840, 1600, true
	}

	base := TranscodeOpts{
		InputPath: "/media/movie.mkv", OutputDir: "/tmp/out", SessionID: "session-pin", SourceVideoCodec: "hevc",
		SourceVideoProfile: "main10", SourceVideoBitDepth: 10, SourceVideoProgressive: true,
		TargetCodecVideo: "h264", TargetCodecAudio: "aac", SegmentDuration: 2, HWAccel: transcodeHWNVENC,
		TargetResolution: "1080p",
	}
	tests := []struct {
		name   string
		edit   func(*TranscodeOpts)
		want   []string
		forbid []string
	}{
		{
			name: "target height keeps the source aspect, as w=-2 does",
			want: []string{",scale_cuda=w=-2:h=1080:format=nv12,scale_cuda=w=2592:h=1080 ", "-noautoscale"},
		},
		{
			name: "no target keeps the source size",
			edit: func(o *TranscodeOpts) { o.TargetResolution = "" },
			want: []string{",scale_cuda=format=nv12,scale_cuda=w=3840:h=1600 ", "-noautoscale"},
		},
		{
			name:   "an unreadable source keeps the automatic scale",
			edit:   func(o *TranscodeOpts) { o.InputPath = "/media/unreadable.mkv" },
			forbid: []string{"-noautoscale", "scale_cuda=w=2592"},
		},
		{
			name:   "CPU decode keeps the automatic scale",
			edit:   func(o *TranscodeOpts) { o.SoftwareVideoDecode = true },
			forbid: []string{"-noautoscale", "scale_cuda=w=2592"},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			opts := base
			if tt.edit != nil {
				tt.edit(&opts)
			}
			joined := strings.Join(buildFFmpegArgs(opts), " ")
			for _, token := range tt.want {
				if !strings.Contains(joined, token) {
					t.Errorf("args missing %q: %s", token, joined)
				}
			}
			for _, token := range tt.forbid {
				if strings.Contains(joined, token) {
					t.Errorf("args contain %q: %s", token, joined)
				}
			}
		})
	}

	t.Run("filter_complex pins before the encoder pad", func(t *testing.T) {
		args := pinNVENCOutputSize([]string{"-filter_complex", "[0:v:0][sub]overlay_cuda" + nvencFilterComplexOutput}, 0, base)
		want := []string{"-filter_complex", "[0:v:0][sub]overlay_cuda,scale_cuda=w=2592:h=1080[vout]", "-noautoscale"}
		if strings.Join(args, " ") != strings.Join(want, " ") {
			t.Fatalf("args = %q, want %q", args, want)
		}
	})
}

func TestParseProbedVideoSize(t *testing.T) {
	for _, tc := range []struct {
		out  string
		w, h int
		ok   bool
	}{
		{out: "3840,2160\n", w: 3840, h: 2160, ok: true},
		{out: "3840,2160\n\n3840,2160\n", w: 3840, h: 2160, ok: true}, // MPEG-TS: program, then stream
		{out: "", ok: false},
		{out: "0,0\n", ok: false},
	} {
		w, h, ok := parseProbedVideoSize([]byte(tc.out))
		if w != tc.w || h != tc.h || ok != tc.ok {
			t.Errorf("parseProbedVideoSize(%q) = %d, %d, %v; want %d, %d, %v", tc.out, w, h, ok, tc.w, tc.h, tc.ok)
		}
	}
}
