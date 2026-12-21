package app

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"path"
	"regexp"
	"sort"
	"strconv"

	"github.com/corazawaf/coraza/v3"
	"github.com/corazawaf/coraza/v3/debuglog"
	"github.com/corazawaf/coraza/v3/experimental"
	"github.com/corazawaf/coraza/v3/types"
	"github.com/jackc/pgx/v5"
)

// Detection packs are SecLang files shipped as a feed artifact type. They are
// compiled next to the curated CRS set for policies that enable
// managed_signatures.detection_pack, run before the CRS blocking evaluation,
// and contribute to the same inbound anomaly score, so the operator's mode
// (observe/block) and threshold keep deciding. Pack rule IDs occupy the
// dedicated 600000-609999 band.
const detectionPackIDBase = 600000
const detectionPackIDLimit = 610000
const maxDetectionPackFiles = 32
const maxDetectionPackFileBytes = 64 << 10
const detectionPackMount = "@aegis_detections/"

type detectionPack struct {
	Digest string
	Files  signatureFS
}

// detectionFile is one SecLang member of a feed package.
type detectionFile struct {
	Name    string `json:"name"`
	Digest  string `json:"digest"`
	Content []byte `json:"-"`
}

var detectionName = regexp.MustCompile(`^[a-z0-9][a-z0-9-]*\.conf$`)
var detectionDirective = regexp.MustCompile(`(?m)^\s*Sec(Rule|Action)\b`)
var detectionActions = regexp.MustCompile(`"((?:[^"\\]|\\.)*)"\s*$`)
var detectionDisruptive = regexp.MustCompile(`(?:^|[\s,])(deny|drop|redirect|exec|allow|pause)(?:$|[\s,:])`)

// validateDetectionFile compiles the file in isolation and rejects anything
// that would not compose with the managed-signature engine: rules outside the
// pack ID band, missing messages (the reportable observer and the
// request-details inventory depend on msg), response phases, or disruptive
// actions that would bypass the anomaly-scoring decision.
func validateDetectionFile(name string, content []byte) error {
	if len(name) < 6 || len(name) > 128 || !detectionName.MatchString(name) {
		return invalid("detection file names must be lowercase kebab-case .conf names")
	}
	if len(content) == 0 || len(content) > maxDetectionPackFileBytes {
		return invalid("detection file must be 1–64 KiB")
	}
	if !detectionDirective.Match(content) {
		return invalid("detection file must contain SecRule directives")
	}
	files := signatureFS{detectionPackMount + name: content}
	configuration := coraza.NewWAFConfig().WithRootFS(files).WithDebugLogger(debuglog.Noop()).
		WithErrorCallback(func(types.MatchedRule) {}).WithDirectives("SecRuleEngine DetectionOnly").
		WithDirectivesFromFile(detectionPackMount + name)
	var violation error
	var seen int
	configuration = experimental.WAFConfigWithRuleObserver(configuration, func(rule types.RuleMetadata) {
		if violation != nil {
			return
		}
		seen++
		id := rule.ID()
		if id < detectionPackIDBase || id >= detectionPackIDLimit {
			violation = invalid("detection rule IDs must stay in the 600000–609999 band")
			return
		}
		if int(rule.Phase()) != 2 {
			violation = invalid("detection rules must be phase 2: they score after CRS initialization and before the blocking evaluation")
			return
		}
		if !signatureMessage.MatchString(rule.Raw()) {
			violation = invalid("detection rules must carry a msg action")
			return
		}
		// The action list is the last quoted segment of the raw directive;
		// detection patterns live in earlier quoted segments.
		actions := detectionActions.FindStringSubmatch(rule.Raw())
		if actions != nil && detectionDisruptive.MatchString(actions[1]) {
			violation = invalid("detection files must not carry disruptive or engine actions; they feed the anomaly score and the policy decides")
		}
	})
	waf, e := coraza.NewWAF(configuration)
	if e != nil {
		return invalid("detection file does not compile: " + name)
	}
	if closer, ok := waf.(experimental.WAFCloser); ok {
		closer.Close()
	}
	if violation != nil {
		return violation
	}
	if seen == 0 {
		return invalid("detection file carries no rules")
	}
	return nil
}

// detectionPackDigest is order-independent and covers member identity and bytes.
func detectionPackDigest(files []detectionFile) string {
	names := make([]string, 0, len(files))
	byName := map[string]detectionFile{}
	for _, file := range files {
		names = append(names, file.Name)
		byName[file.Name] = file
	}
	sort.Strings(names)
	hash := sha256.New()
	for _, name := range names {
		hash.Write([]byte(name))
		hash.Write([]byte{0})
		hash.Write([]byte(byName[name].Digest))
		hash.Write([]byte{0})
	}
	return hex.EncodeToString(hash.Sum(nil))
}

// loadDetectionPack merges every feed's pack rows into one flat mount. File
// names are prefixed with the feed ID so two feeds cannot collide.
func loadDetectionPack(ctx context.Context, tx pgx.Tx) (detectionPack, error) {
	pack := detectionPack{Files: signatureFS{}}
	rows, e := tx.Query(ctx, "SELECT f.id,p.files FROM detection_packs p JOIN rule_feeds f ON f.id=p.feed_id ORDER BY f.id")
	if e != nil {
		return pack, e
	}
	defer rows.Close()
	var contributions []string
	for rows.Next() {
		var feed int64
		var raw []byte
		if e = rows.Scan(&feed, &raw); e != nil {
			return pack, e
		}
		var files map[string]string
		if e = json.Unmarshal(raw, &files); e != nil {
			return pack, e
		}
		for name, content := range files {
			pack.Files[fmt.Sprintf("%s%d-%s", detectionPackMount, feed, name)] = []byte(content)
		}
		contributions = append(contributions, strconv.FormatInt(feed, 10))
		var names []string
		for name := range files {
			names = append(names, name)
		}
		sort.Strings(names)
		contributions = append(contributions, names...)
	}
	if e = rows.Err(); e != nil {
		return pack, e
	}
	sort.Strings(contributions)
	hash := sha256.New()
	for _, part := range contributions {
		hash.Write([]byte(part))
		hash.Write([]byte{0})
	}
	pack.Digest = hex.EncodeToString(hash.Sum(nil))
	return pack, nil
}

// detectionPackInventory renders pack rules in the same inventory shape as the
// curated set so request details can attribute matched pack IDs.
func detectionPackInventory(pack detectionPack) ([]signatureEntry, error) {
	entries := []signatureEntry{}
	configuration := coraza.NewWAFConfig().WithRootFS(pack.Files).WithDebugLogger(debuglog.Noop()).
		WithErrorCallback(func(types.MatchedRule) {}).WithDirectives("SecRuleEngine DetectionOnly").
		WithDirectivesFromFile(detectionPackMount + "*.conf")
	configuration = experimental.WAFConfigWithRuleObserver(configuration, func(rule types.RuleMetadata) {
		name := "Aegis detection pack rule"
		if match := signatureMessage.FindStringSubmatch(rule.Raw()); len(match) > 1 {
			name = match[1]
		}
		paranoia := 0
		for _, tag := range rule.Tags() {
			if len(tag) > 14 && tag[:14] == "paranoia-level/" {
				paranoia, _ = strconv.Atoi(tag[14:])
			}
		}
		entries = append(entries, signatureEntry{ID: rule.ID(), Name: name, HasMessage: true,
			Category: "aegis detection pack", Severity: rule.Severity().String(), Phase: int(rule.Phase()),
			Paranoia: paranoia, Tags: rule.Tags(), Source: path.Base(rule.File()), Scope: "request", Selectable: false})
	})
	waf, e := coraza.NewWAF(configuration)
	if e != nil {
		return nil, errors.New("could not read detection pack inventory")
	}
	if closer, ok := waf.(experimental.WAFCloser); ok {
		defer closer.Close()
	}
	if len(entries) > maxDetectionPackFiles*256 {
		return nil, errors.New("detection pack inventory exceeds supported bounds")
	}
	sort.Slice(entries, func(i, j int) bool { return entries[i].ID < entries[j].ID })
	return entries, nil
}

func detectionPackBand(id int) bool {
	return id >= detectionPackIDBase && id < detectionPackIDLimit
}
