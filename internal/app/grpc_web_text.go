package app

import (
	"bytes"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"io"

	"github.com/corazawaf/coraza/v3/experimental/plugins"
	"github.com/corazawaf/coraza/v3/experimental/plugins/plugintypes"
	"github.com/corazawaf/coraza/v3/types"
)

// gRPC-Web text frames (issue #663). A browser that speaks gRPC-Web with the
// text encoding sends application/grpc-web-text and a Base64 body of
// length-prefixed frames. With text_media_types on (the setting that covers
// the browser-initiated types, #286) and no explicit allowed_content_types
// list, the media type is accepted and each frame payload is exposed to the
// CRS detectors as an argument. The body is Base64 text around frame headers,
// so a payload inside a frame is only visible after decoding.

const (
	// grpcWebTextRefusedRule denies a body still marked with the refused
	// processor: malformed, compressed or over a frame bound. Its ID is in
	// the engine band, so it is reported like the engine's own refusals.
	grpcWebTextRefusedRule = 200101
	// grpcWebTextRefusedProcessor is what the media-type rule selects, so a
	// request that skips selectGrpcWebTextProcessor is refused.
	grpcWebTextRefusedProcessor = "AEGIS_GRPC_WEB_REFUSED"
	grpcWebTextProcessor        = "AEGIS_GRPC_WEB_TEXT"
	// grpcWebTextArgument is the POST argument that carries each frame
	// payload, one value per frame, so every payload reaches the CRS
	// argument detectors like a form field.
	grpcWebTextArgument = "grpc_frame"
	// Each frame is a 5-byte header (one flag byte, a 4-byte big-endian
	// length) and its payload. The bounds cap the work a request can cause
	// before the policy's body limit applies.
	grpcWebFrameHeaderBytes = 5
	grpcWebMaxFrames        = 64
	grpcWebMaxFrameBytes    = 64 << 10
	grpcWebMaxDecodedBytes  = 512 << 10
)

var errGrpcWebText = errors.New("gRPC-Web text body is malformed, compressed or over a bound")

// grpcWebTextDirectives defines the engine rule installed when text media
// types are accepted: the media type joins tx.allowed_request_content_type so
// 920420 does not refuse it, and the phase-1 rule selects the refused
// processor until selectGrpcWebTextProcessor confirms the frames. A media-type
// list set by the operator is final, so with one the rules are left out.
func grpcWebTextDirectives(options managedSignatureOptions) string {
	if options.TextMediaTypes != "on" || len(options.AllowedContentTypes) > 0 {
		return ""
	}
	return fmt.Sprintf(`
SecRule REQUEST_HEADERS:Content-Type "@rx ^(application/grpc-web-text)(?:\s*;.*)?$" "id:100006,phase:1,pass,capture,t:none,t:lowercase,nolog,noauditlog,msg:'Accepting gRPC-Web text frames for inspection',ctl:requestBodyProcessor=%[1]s,setvar:'tx.allowed_request_content_type=%%{tx.allowed_request_content_type} |%%{tx.1}|'"
SecRule REQBODY_PROCESSOR "@streq %[1]s" "id:%[2]d,phase:2,deny,status:403,t:none,log,msg:'gRPC-Web text body is malformed, compressed or over a bound'"`,
		grpcWebTextRefusedProcessor, grpcWebTextRefusedRule)
}

// decodeGrpcWebText strict Base64-decodes a gRPC-Web text body and returns the
// payload of each frame. Each frame is a 5-byte header (one flag byte, then a
// 4-byte big-endian length) and its payload. Any flag other than zero (a
// compressed or trailer frame), a length that disagrees with the bytes
// present, more than grpcWebMaxFrames frames, a frame past
// grpcWebMaxFrameBytes or a decoded body past grpcWebMaxDecodedBytes is an
// error.
func decodeGrpcWebText(body []byte) ([][]byte, error) {
	if len(body) == 0 {
		return nil, nil
	}
	// DecodedLen rounds a padded encoding up by the padding bytes, so the
	// allocation guard allows those two bytes before the exact check below.
	if base64.StdEncoding.DecodedLen(len(body)) > grpcWebMaxDecodedBytes+2 || bytes.ContainsAny(body, "\r\n") {
		return nil, errGrpcWebText
	}
	decoded := make([]byte, base64.StdEncoding.DecodedLen(len(body)))
	read, err := base64.StdEncoding.Strict().Decode(decoded, body)
	if err != nil || read > grpcWebMaxDecodedBytes {
		return nil, errGrpcWebText
	}
	return splitGrpcWebFrames(decoded[:read])
}

// splitGrpcWebFrames walks the decoded frames, enforcing the frame count and
// frame size bounds before slicing each payload.
func splitGrpcWebFrames(decoded []byte) ([][]byte, error) {
	frames := [][]byte{}
	for offset := 0; offset < len(decoded); {
		if len(frames) == grpcWebMaxFrames {
			return nil, errGrpcWebText
		}
		payload, next, e := grpcWebFrameAt(decoded, offset)
		if e != nil {
			return nil, e
		}
		frames = append(frames, payload)
		offset = next
	}
	return frames, nil
}

// grpcWebFrameAt reads one frame at offset and returns its payload and the
// offset of the next frame. The declared length must fit the bytes present
// and the frame size bound, and the flag byte must be zero.
func grpcWebFrameAt(decoded []byte, offset int) ([]byte, int, error) {
	if len(decoded)-offset < grpcWebFrameHeaderBytes {
		return nil, 0, errGrpcWebText
	}
	flag := decoded[offset]
	length := binary.BigEndian.Uint32(decoded[offset+1 : offset+grpcWebFrameHeaderBytes])
	if flag != 0 || length > grpcWebMaxFrameBytes || int(length) > len(decoded)-offset-grpcWebFrameHeaderBytes {
		return nil, 0, errGrpcWebText
	}
	start := offset + grpcWebFrameHeaderBytes
	end := start + int(length)
	return decoded[start:end], end, nil
}

// grpcWebTextBodyProcessor exposes every frame payload as a value of the
// grpc_frame POST argument, so every payload reaches the CRS argument
// detectors.
type grpcWebTextBodyProcessor struct{}

func (grpcWebTextBodyProcessor) ProcessRequest(reader io.Reader, v plugintypes.TransactionVariables, _ plugintypes.BodyProcessorOptions) error {
	body, e := io.ReadAll(reader)
	if e != nil {
		return e
	}
	frames, e := decodeGrpcWebText(body)
	if e != nil {
		return e
	}
	arguments := v.ArgsPost()
	for _, frame := range frames {
		arguments.Add(grpcWebTextArgument, string(frame))
	}
	return nil
}

func (grpcWebTextBodyProcessor) ProcessResponse(io.Reader, plugintypes.TransactionVariables, plugintypes.BodyProcessorOptions) error {
	return nil
}

// selectGrpcWebTextProcessor switches a gRPC-Web text request whose body is a
// well-formed, bounded sequence of frames to the frame body processor. A body
// that is malformed, compressed or over a bound stays on the refused
// processor, so the body-phase rule denies it. It has to run before the body
// is written.
func selectGrpcWebTextProcessor(tx types.Transaction, body []byte) {
	accessor, ok := tx.(interface {
		Variables() plugintypes.TransactionVariables
	})
	if !ok {
		return
	}
	processor := accessor.Variables().RequestBodyProcessor()
	if processor.Get() != grpcWebTextRefusedProcessor {
		return
	}
	if _, e := decodeGrpcWebText(body); e != nil {
		return
	}
	setter, ok := processor.(interface{ Set(string) })
	if !ok {
		return
	}
	setter.Set(grpcWebTextProcessor)
}

func init() {
	plugins.RegisterBodyProcessor("aegis_grpc_web_refused", func() plugintypes.BodyProcessor {
		// The rule refuses a body the frame check rejected. Nothing is
		// exposed: there are no confirmed frames to inspect.
		return grpcWebRefusedBodyProcessor{}
	})
	plugins.RegisterBodyProcessor("aegis_grpc_web_text", func() plugintypes.BodyProcessor {
		return grpcWebTextBodyProcessor{}
	})
}

// grpcWebRefusedBodyProcessor leaves the body unparsed; the phase-2 rule
// denies the request and the reason names the refusal without request values.
type grpcWebRefusedBodyProcessor struct{}

func (grpcWebRefusedBodyProcessor) ProcessRequest(io.Reader, plugintypes.TransactionVariables, plugintypes.BodyProcessorOptions) error {
	return nil
}

func (grpcWebRefusedBodyProcessor) ProcessResponse(io.Reader, plugintypes.TransactionVariables, plugintypes.BodyProcessorOptions) error {
	return nil
}
