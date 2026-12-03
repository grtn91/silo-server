package playback

import (
	"context"
	"fmt"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/Silo-Server/silo-server/internal/fspath"
)

// nvencFilterComplexOutput is the label every NVENC filter_complex graph
// gives the frames it hands to the encoder.
const nvencFilterComplexOutput = "[vout]"

// pinNVENCOutputSize ends a CUDA-decoded NVENC graph, built from args[start:],
// at a fixed output size and turns off FFmpeg's automatic output scale.
//
// When the CUDA decoder replaces its frames context mid-stream (a switch
// between 8- and 10-bit HEVC, or a new resolution), FFmpeg rebuilds the graph
// and, to keep the first frame's size, appends a software scale filter. That
// filter cannot take CUDA frames, so FFmpeg exits with "Error reinitializing
// filters!" at the same frame on every restart. -noautoscale leaves it out,
// and the final scale_cuda takes its place on the GPU: every frame reaches the
// encoder at the size it was opened with, even when the new frames have a
// different shape. When the frames already have that size, scale_cuda passes
// them through untouched.
//
// The size comes from probing the input this command reads (see
// nvencSourceVideoSize). When the probe gives no answer, and on the routes
// this does not cover, FFmpeg keeps its automatic scale: CPU decode, where
// FFmpeg rotates frames by the source's display matrix, and a software encode,
// which downloads its frames first.
func pinNVENCOutputSize(args []string, start int, opts TranscodeOpts) []string {
	if opts.HWAccel != transcodeHWNVENC || opts.SoftwareVideoDecode || opts.softwareEncode {
		return args
	}
	graph := -1
	for i := start; i+1 < len(args); i++ {
		if args[i] == videoFilterOption || args[i] == videoFilterComplexOption {
			graph = i
			break
		}
	}
	if graph < 0 {
		return args
	}
	sourceWidth, sourceHeight, known := nvencSourceVideoSize(ffprobePathFromFFmpeg(ResolveFFmpegPath(opts.FFmpegPath)), opts.InputPath)
	if !known {
		return args
	}
	width, height, ok := nvencOutputSize(sourceWidth, sourceHeight, opts.TargetResolution)
	if !ok {
		return args
	}
	pin := fmt.Sprintf("scale_cuda=w=%d:h=%d", width, height)
	if args[graph] == videoFilterOption {
		args[graph+1] += "," + pin
	} else {
		body, found := strings.CutSuffix(args[graph+1], nvencFilterComplexOutput)
		if !found {
			return args
		}
		args[graph+1] = body + "," + pin + nvencFilterComplexOutput
	}
	return append(args, "-noautoscale")
}

// nvencOutputSize returns the size an NVENC graph gives a source of the given
// size: the target height with the width FFmpeg's w=-2 derives from the
// source aspect, or the source size when there is no target height. It
// reports false for an odd source size, which 4:2:0 output cannot take.
func nvencOutputSize(sourceWidth, sourceHeight int, targetResolution string) (width, height int, ok bool) {
	if sourceWidth <= 0 || sourceHeight <= 0 {
		return 0, 0, false
	}
	if target, scaled := scaleTargetHeight(targetResolution); scaled {
		// w=-2 rounds target*sourceWidth/sourceHeight to the nearest even
		// width, rounding halves up, as FFmpeg's av_rescale does.
		return (target*sourceWidth + sourceHeight) / (2 * sourceHeight) * 2, target, true
	}
	if sourceWidth%2 != 0 || sourceHeight%2 != 0 {
		return 0, 0, false
	}
	return sourceWidth, sourceHeight, true
}

// nvencSourceSizeProbeTimeout bounds the size probe. FFmpeg opens the same
// input right after it, so a source too slow for this would stall the
// transcode anyway.
const nvencSourceSizeProbeTimeout = 5 * time.Second

// nvencSourceSizeCacheLimit bounds the probe cache; it starts over when full.
const nvencSourceSizeCacheLimit = 1024

var (
	nvencSourceSizeMu    sync.Mutex
	nvencSourceSizeCache = map[nvencSourceSizeKey][2]int{}

	// nvencSourceVideoSize reports the coded size of the first video stream
	// of input, the stream every transcode maps. Tests replace it because
	// they build arguments for inputs that do not exist.
	nvencSourceVideoSize = probeSourceVideoSize
)

// nvencSourceSizeKey names one version of an input: a file replaced at the
// same path, or a relay granting a new revision, is probed again.
type nvencSourceSizeKey struct {
	input   string
	size    int64
	modTime time.Time
}

// probeSourceVideoSize runs ffprobe on input's header and caches a definite
// answer per input version. A failed probe is not cached, so the next start
// tries again. The probe reads what FFmpeg reads, local file or relay URL, so
// the size matches the bytes this command encodes.
func probeSourceVideoSize(ffprobePath, input string) (width, height int, ok bool) {
	ctx, cancel := context.WithTimeout(context.Background(), nvencSourceSizeProbeTimeout)
	defer cancel()
	info, err := fspath.StatContext(ctx, input)
	if err != nil {
		return 0, 0, false
	}
	key := nvencSourceSizeKey{input: input, size: info.Size(), modTime: info.ModTime()}
	nvencSourceSizeMu.Lock()
	size, cached := nvencSourceSizeCache[key]
	nvencSourceSizeMu.Unlock()
	if cached {
		return size[0], size[1], true
	}
	out, err := fspath.CommandContext(ctx, ffprobePath,
		"-v", "error",
		"-select_streams", "v:0",
		"-show_entries", "stream=width,height",
		"-of", "csv=p=0",
		input,
	).Output()
	if err != nil {
		return 0, 0, false
	}
	width, height, ok = parseProbedVideoSize(out)
	if !ok {
		return 0, 0, false
	}
	nvencSourceSizeMu.Lock()
	if len(nvencSourceSizeCache) >= nvencSourceSizeCacheLimit {
		clear(nvencSourceSizeCache)
	}
	nvencSourceSizeCache[key] = [2]int{width, height}
	nvencSourceSizeMu.Unlock()
	return width, height, true
}

// parseProbedVideoSize reads the first "width,height" line ffprobe prints.
// MPEG-TS input lists the stream once under its program and once on its own.
func parseProbedVideoSize(out []byte) (width, height int, ok bool) {
	line, _, _ := strings.Cut(strings.TrimSpace(string(out)), "\n")
	w, h, found := strings.Cut(strings.TrimSpace(line), ",")
	if !found {
		return 0, 0, false
	}
	width, errW := strconv.Atoi(w)
	height, errH := strconv.Atoi(strings.TrimSuffix(h, ","))
	if errW != nil || errH != nil || width <= 0 || height <= 0 {
		return 0, 0, false
	}
	return width, height, true
}
