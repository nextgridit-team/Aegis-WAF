package app

import (
	"archive/zip"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"io"
	"path"
	"slices"
	"strings"
)

const maxCataloguePackageBytes = 8 << 20
const maxPackedCatalogueRules = 2000

// selectionMemberName is the archive member carrying the curated default
// selection. It travels inside the signed package so the release signature
// covers the selection a following policy adopts.
const selectionMemberName = "selection.json"

type cataloguePackage struct {
	Path       string             `json:"path"`
	SHA256     string             `json:"sha256"`
	RuleCount  int                `json:"rule_count"`
	SizeBytes  int64              `json:"size_bytes"`
	Detections *packageDetections `json:"detections,omitempty"`
}

// packageDetections describes the SecLang detection files a schema-4 package
// carries next to its rule JSON members.
type packageDetections struct {
	FileCount int `json:"file_count"`
}

// findZipEnd locates the end-of-central-directory record within the last
// 64 KiB + 22 bytes of the archive.
func findZipEnd(raw []byte) int {
	for i := len(raw) - 22; i >= 0 && i >= len(raw)-65557; i-- {
		if binary.LittleEndian.Uint32(raw[i:i+4]) == 0x06054b50 && int(binary.LittleEndian.Uint16(raw[i+20:i+22])) == len(raw)-i-22 {
			return i
		}
	}
	return -1
}

// checkZipDirectoryCounts validates the disk fields and the central
// directory's entry count against the manifest's declared rule and detection
// file counts plus extra allowed notices and documents. It returns the entry
// count.
func checkZipDirectoryCounts(raw []byte, end, ruleCount, detectionCount, extra int) (int, error) {
	u16 := func(offset int) uint16 { return binary.LittleEndian.Uint16(raw[end+offset : end+offset+2]) }
	count := int(u16(10))
	expected := ruleCount + detectionCount
	if u16(4) != 0 || u16(6) != 0 || int(u16(8)) != count || count < expected || count > expected+extra || count > maxPackedCatalogueRules+maxDetectionPackFiles+3 {
		return 0, invalid("catalogue ZIP entry count or disk format is unsupported")
	}
	return count, nil
}

// checkZipEntryHeader validates one central-directory record at pos and
// returns its name, extra and comment lengths with its expanded size.
func checkZipEntryHeader(raw []byte, pos, end int) (name, extra, comment int, expanded uint32, e error) {
	if pos+46 > end || binary.LittleEndian.Uint32(raw[pos:pos+4]) != 0x02014b50 {
		return 0, 0, 0, 0, invalid("invalid catalogue ZIP entry")
	}
	flags := binary.LittleEndian.Uint16(raw[pos+8 : pos+10])
	method := binary.LittleEndian.Uint16(raw[pos+10 : pos+12])
	expanded = binary.LittleEndian.Uint32(raw[pos+24 : pos+28])
	name = int(binary.LittleEndian.Uint16(raw[pos+28 : pos+30]))
	extra = int(binary.LittleEndian.Uint16(raw[pos+30 : pos+32]))
	comment = int(binary.LittleEndian.Uint16(raw[pos+32 : pos+34]))
	if flags&1 != 0 || (method != zip.Store && method != zip.Deflate) || expanded > 64<<10 || name < 1 || name > 240 || binary.LittleEndian.Uint16(raw[pos+34:pos+36]) != 0 {
		return 0, 0, 0, 0, invalid("unsupported or oversized catalogue ZIP member")
	}
	return name, extra, comment, expanded, nil
}

// Check the central directory before archive/zip can allocate for its records.
// Packages use a single disk, no ZIP64, and only stored/deflated regular files.
func boundedZipDirectory(raw []byte, ruleCount, detectionCount, extra int) error {
	end := findZipEnd(raw)
	if end < 0 {
		return invalid("invalid catalogue ZIP directory")
	}
	count, e := checkZipDirectoryCounts(raw, end, ruleCount, detectionCount, extra)
	if e != nil {
		return e
	}
	start := uint64(binary.LittleEndian.Uint32(raw[end+16 : end+20]))
	size := uint64(binary.LittleEndian.Uint32(raw[end+12 : end+16]))
	if start+size != uint64(end) {
		return invalid("invalid catalogue ZIP directory bounds")
	}
	pos := int(start) //nolint:gosec // G115: start is a 32-bit ZIP offset bounded by end, which is a valid slice index
	total := uint64(0)
	for n := 0; n < count; n++ {
		name, extra, comment, expanded, e := checkZipEntryHeader(raw, pos, end)
		if e != nil {
			return e
		}
		total += uint64(expanded)
		if total > maxCataloguePackageBytes {
			return invalid("expanded catalogue exceeds 8 MiB")
		}
		pos += 46 + name + extra + comment
		if pos > end {
			return invalid("invalid catalogue ZIP member bounds")
		}
	}
	if pos != end {
		return invalid("catalogue ZIP directory count does not match contents")
	}
	return nil
}

// validateCataloguePackage checks the package against its descriptor and
// returns the descriptor with the declared detection file count.
func validateCataloguePackage(manifest ruleManifest, raw []byte) (*cataloguePackage, int, error) {
	descriptor := manifest.Package
	if descriptor == nil || len(raw) > maxCataloguePackageBytes || int64(len(raw)) != descriptor.SizeBytes {
		return nil, 0, invalid("catalogue package size mismatch")
	}
	digest := sha256.Sum256(raw)
	if hex.EncodeToString(digest[:]) != descriptor.SHA256 {
		return nil, 0, invalid("catalogue package checksum mismatch")
	}
	detectionCount := 0
	if descriptor.Detections != nil {
		detectionCount = descriptor.Detections.FileCount
	}
	return descriptor, detectionCount, nil
}

// packageSeen tracks per-package member, rule ID and detection name
// uniqueness across the archive.
type packageSeen struct {
	names      map[string]bool
	ids        map[string]bool
	detections map[string]bool
}

// validatePackageMemberPath rejects unsafe member paths; the detections
// directory and named-key segments are allowed, traversal is not.
func validatePackageMemberPath(name string) error {
	for _, segment := range strings.Split(name, "/") {
		if segment == "." || segment == ".." || (segment != "detections" && !namedKey.MatchString(segment)) {
			return invalid("unsafe package member path")
		}
	}
	return nil
}

// readPackageMember reads one member, bounding it at 64 KiB and checking it
// against its declared size.
func readPackageMember(member *zip.File) ([]byte, error) {
	reader, e := member.Open()
	if e != nil {
		return nil, invalid("catalogue member could not be opened")
	}
	content, readErr := io.ReadAll(io.LimitReader(reader, (64<<10)+1))
	closeErr := reader.Close()
	if readErr != nil || closeErr != nil || len(content) > 64<<10 || uint64(len(content)) != member.UncompressedSize64 {
		return nil, invalid("catalogue member is truncated, corrupt or oversized")
	}
	return content, nil
}

// packageMemberKind classifies one archive member by what it contributes.
type packageMemberKind int

const (
	memberLicense packageMemberKind = iota
	memberDetection
	memberSelection
	memberRule
)

// memberKind classifies a member as a license notice, detection file,
// selection document or rule JSON file, rejecting every other kind. Only a
// schema-5 package may carry the selection document.
func memberKind(member *zip.File, descriptor *cataloguePackage, schemaVersion int) (packageMemberKind, error) {
	name := member.Name
	if name == "LICENSE" || name == "LICENSES/nuclei-templates.txt" {
		return memberLicense, nil
	}
	if name == selectionMemberName {
		if schemaVersion != 5 {
			return 0, invalid("package members must be rule JSON files, detection files or supported license notices")
		}
		return memberSelection, nil
	}
	if descriptor.Detections != nil && strings.HasPrefix(name, "detections/") {
		return memberDetection, nil
	}
	if strings.HasPrefix(name, "rules/") && strings.HasSuffix(name, ".json") {
		return memberRule, nil
	}
	return 0, invalid("package members must be rule JSON files, detection files or supported license notices")
}

// readValidatedMember checks a member's kind and path, returning its content
// and kind.
func readValidatedMember(member *zip.File, descriptor *cataloguePackage, seen *packageSeen, schemaVersion int) (content []byte, kind packageMemberKind, e error) {
	if seen.names[member.Name] || !member.Mode().IsRegular() || member.UncompressedSize64 > 64<<10 {
		return nil, 0, invalid("duplicate, nonregular or oversized package member")
	}
	seen.names[member.Name] = true
	kind, e = memberKind(member, descriptor, schemaVersion)
	if e != nil {
		return nil, 0, e
	}
	if e := validatePackageMemberPath(member.Name); e != nil {
		return nil, 0, e
	}
	content, e = readPackageMember(member)
	return content, kind, e
}

// parseDetectionMember validates one packaged detection file and returns its
// catalogue entry.
func parseDetectionMember(memberName string, content []byte, descriptor *cataloguePackage, seenDetections map[string]bool) (detectionFile, error) {
	name := path.Base(memberName)
	if descriptor.Detections == nil || !strings.HasSuffix(memberName, ".conf") || seenDetections[name] {
		return detectionFile{}, invalid("invalid or duplicate packaged detection file")
	}
	seenDetections[name] = true
	if e := validateDetectionFile(name, content); e != nil {
		return detectionFile{}, e
	}
	hash := sha256.Sum256(content)
	return detectionFile{Name: name, Digest: hex.EncodeToString(hash[:]), Content: content}, nil
}

// parseRuleMember validates one packaged rule JSON file and returns its
// catalogue candidate.
func parseRuleMember(ctx context.Context, id string, content []byte, seenIDs map[string]bool) (catalogueCandidate, error) {
	if len(id) > 64 || !namedKey.MatchString(id) || seenIDs[id] {
		return catalogueCandidate{}, invalid("invalid or duplicate packaged rule ID")
	}
	seenIDs[id] = true
	hash := sha256.Sum256(content)
	sum := hex.EncodeToString(hash[:])
	file, e := parseCatalogueRule(ctx, content, manifestEntry{ID: id, SHA256: sum})
	if e != nil {
		return catalogueCandidate{}, e
	}
	return catalogueCandidate{File: file, Digest: sum}, nil
}

// parsedPackageMember carries what one archive member contributed.
type parsedPackageMember struct {
	items      []catalogueCandidate
	detections []detectionFile
	selection  *releaseSelection
	bytes      int
}

// parseSelectionMember decodes the packaged curated selection document.
func parseSelectionMember(content []byte) (*releaseSelection, error) {
	var sel releaseSelection
	if e := strictFeedJSON(content, &sel); e != nil {
		return nil, invalid("invalid selection document in catalogue package")
	}
	return &sel, nil
}

// parsePackageMember processes one archive member: license notices are read
// and skipped, while detection files, the selection document and rule JSON
// files are validated and returned.
func parsePackageMember(ctx context.Context, member *zip.File, descriptor *cataloguePackage, seen *packageSeen, schemaVersion int) (parsedPackageMember, error) {
	var out parsedPackageMember
	content, kind, e := readValidatedMember(member, descriptor, seen, schemaVersion)
	if e != nil {
		return out, e
	}
	out.bytes = len(content)
	switch kind {
	case memberLicense:
		return out, nil
	case memberSelection:
		out.selection, e = parseSelectionMember(content)
		return out, e
	case memberDetection:
		file, e := parseDetectionMember(member.Name, content, descriptor, seen.detections)
		if e != nil {
			return out, e
		}
		out.detections = []detectionFile{file}
		return out, nil
	default:
		id := strings.TrimSuffix(path.Base(member.Name), ".json")
		item, e := parseRuleMember(ctx, id, content, seen.ids)
		if e != nil {
			return out, e
		}
		out.items = []catalogueCandidate{item}
		return out, nil
	}
}

// validatePackageSelection requires the signed archive's selection document
// to equal the descriptor's selection, so a descriptor rewritten to curate a
// different subset cannot pass the release signature check.
func validatePackageSelection(declared, archived *releaseSelection) error {
	if archived == nil {
		return invalid("catalogue package is missing its selection document")
	}
	if e := validateReleaseSelection(archived); e != nil {
		return e
	}
	if declared == nil || declared.Rationale != archived.Rationale || !slices.Equal(declared.Recommended, archived.Recommended) {
		return invalid("catalogue selection does not match the selection inside the signed package")
	}
	return nil
}

func parseCataloguePackage(ctx context.Context, manifest ruleManifest, raw []byte) ([]catalogueCandidate, []detectionFile, error) {
	descriptor, detectionCount, e := validateCataloguePackage(manifest, raw)
	if e != nil {
		return nil, nil, e
	}
	extra := 2
	if manifest.SchemaVersion == 5 {
		extra++
	}
	if e := boundedZipDirectory(raw, descriptor.RuleCount, detectionCount, extra); e != nil {
		return nil, nil, e
	}
	archive, e := zip.NewReader(bytes.NewReader(raw), int64(len(raw)))
	if e != nil {
		return nil, nil, invalid("invalid catalogue ZIP")
	}
	seen := packageSeen{names: map[string]bool{}, ids: map[string]bool{}, detections: map[string]bool{}}
	items := []catalogueCandidate{}
	detections := []detectionFile{}
	var selection *releaseSelection
	total := 0
	for _, member := range archive.File {
		if e = ctx.Err(); e != nil {
			return nil, nil, e
		}
		memberOut, e := parsePackageMember(ctx, member, descriptor, &seen, manifest.SchemaVersion)
		if e != nil {
			return nil, nil, e
		}
		total += memberOut.bytes
		if total > maxCataloguePackageBytes {
			return nil, nil, invalid("expanded catalogue exceeds 8 MiB")
		}
		if memberOut.selection != nil {
			selection = memberOut.selection
		}
		items = append(items, memberOut.items...)
		detections = append(detections, memberOut.detections...)
	}
	if len(items) != descriptor.RuleCount {
		return nil, nil, invalid("catalogue package rule count mismatch")
	}
	if len(detections) != detectionCount {
		return nil, nil, invalid("catalogue package detection file count mismatch")
	}
	if manifest.SchemaVersion == 5 {
		if e := validatePackageSelection(manifest.Selection, selection); e != nil {
			return nil, nil, e
		}
	}
	if e := validateCatalogueRetirement(manifest, items); e != nil {
		return nil, nil, e
	}
	return items, detections, nil
}
