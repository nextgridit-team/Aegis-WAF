package app

import (
	"archive/zip"
	"bytes"
	"context"
	"errors"
	"io/fs"
	"net/http"
	"strings"

	"github.com/modelcontextprotocol/go-sdk/mcp"
	bundled "github.com/nextgridit-team/Aegis-WAF/skills"
)

type agentSkillFile struct {
	Path    string `json:"path"`
	Content string `json:"content"`
}

func agentSkillFiles() ([]agentSkillFile, error) {
	files := []agentSkillFile{}
	e := fs.WalkDir(bundled.Files, "aegis-waf", func(path string, entry fs.DirEntry, e error) error {
		if e != nil {
			return e
		}
		if entry.IsDir() {
			return nil
		}
		data, e := bundled.Files.ReadFile(path)
		if e != nil {
			return e
		}
		files = append(files, agentSkillFile{path, string(data)})
		return nil
	})
	return files, e
}
func (a *App) downloadAgentSkill(w http.ResponseWriter, r *http.Request, _ identity) error {
	files, e := agentSkillFiles()
	if e != nil {
		return e
	}
	var archive bytes.Buffer
	writer := zip.NewWriter(&archive)
	for _, file := range files {
		entry, e := writer.Create(file.Path)
		if e != nil {
			return e
		}
		if _, e = entry.Write([]byte(file.Content)); e != nil {
			return e
		}
	}
	if e = writer.Close(); e != nil {
		return e
	}
	w.Header().Set("Content-Type", "application/zip")
	w.Header().Set("Content-Disposition", `attachment; filename="aegis-waf.zip"`)
	w.WriteHeader(200)
	_, e = w.Write(archive.Bytes())
	return e
}

type agentSkillInput struct {
	File           string `json:"file,omitempty"`
	IncludeLicense bool   `json:"include_license,omitempty"`
}

// selectAgentSkillFiles returns the start text by default and one named
// reference on request, so the recommended start stays small.
func selectAgentSkillFiles(files []agentSkillFile, input agentSkillInput) ([]agentSkillFile, error) {
	if input.File != "" {
		wanted := strings.TrimPrefix(strings.TrimSpace(input.File), "aegis-waf/")
		for _, file := range files {
			rel := strings.TrimPrefix(file.Path, "aegis-waf/")
			if rel == wanted || strings.HasSuffix(rel, "/"+wanted) {
				return []agentSkillFile{file}, nil
			}
		}
		return nil, errors.New("unknown skill file: use SKILL.md, references/permissions.md, references/playbooks.md or LICENSE")
	}
	docs := make([]agentSkillFile, 0, 2)
	for _, file := range files {
		rel := strings.TrimPrefix(file.Path, "aegis-waf/")
		if rel == "SKILL.md" || (input.IncludeLicense && rel == "LICENSE") {
			docs = append(docs, file)
		}
	}
	return docs, nil
}

func (a *App) addAgentSkill(server *mcp.Server) {
	mcp.AddTool(server, &mcp.Tool{Name: "get_agent_skill", Description: "Read the bundled portable Aegis WAF skill start text (SKILL.md). Pass file references/permissions.md for connection setup and error handling, or file references/playbooks.md for task templates when a task needs one; the start text names them. Pass include_license true for the bundled LICENSE text. Import into a skill-capable agent, or adapt to its operator's own playbook. Documentation grants no permissions and contains no credentials or executable scripts.", Annotations: &mcp.ToolAnnotations{ReadOnlyHint: true}}, func(_ context.Context, _ *mcp.CallToolRequest, input agentSkillInput) (*mcp.CallToolResult, any, error) {
		files, e := agentSkillFiles()
		if e != nil {
			return agentError("skill bundle unavailable"), nil, nil //nolint:nilerr // MCP tool failure is reported in the CallToolResult, not as a protocol error
		}
		docs, e := selectAgentSkillFiles(files, input)
		if e != nil {
			return agentError(e.Error()), nil, nil
		}
		return nil, map[string]any{"name": "aegis-waf", "version": "1.0.0", "files": docs}, nil
	})
}
