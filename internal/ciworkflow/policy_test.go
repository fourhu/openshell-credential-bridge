package ciworkflow

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"go.yaml.in/yaml/v3"
)

const mainPushGate = "github.event_name == 'push' && github.ref == 'refs/heads/main'"

func TestDevelopmentCIEventMatrix(t *testing.T) {
	t.Parallel()
	workflow := loadWorkflow(t, ".github/workflows/ci.yml")

	on, _ := workflow["on"].(map[string]any)
	if on == nil {
		t.Fatal("ci.yml is missing on:")
	}
	if got := stringSlice(mapValue(on["push"])["branches"]); !contains(got, "main") {
		t.Fatalf("ci.yml push branches = %v, want main", got)
	}
	if mapValue(on["pull_request"]) == nil {
		t.Fatal("ci.yml must keep pull_request so quality checks run on PRs")
	}
	if _, ok := on["workflow_dispatch"]; !ok {
		t.Fatal("ci.yml must keep workflow_dispatch for manual quality checks")
	}

	jobs := mapValue(workflow["jobs"])
	quality := mapValue(jobs["go-quality"])
	docker := mapValue(jobs["docker"])
	publish := mapValue(jobs["publish"])
	if quality == nil || docker == nil || publish == nil {
		t.Fatal("ci.yml must define go-quality, docker, and publish jobs")
	}
	if _, ok := quality["if"]; ok {
		t.Fatal("go-quality must run on every workflow event")
	}
	if got := compactExpr(docker["if"]); got != mainPushGate {
		t.Fatalf("docker if = %q, want %q", got, mainPushGate)
	}
	if got := compactExpr(publish["if"]); got != mainPushGate {
		t.Fatalf("publish if = %q, want %q", got, mainPushGate)
	}
	if strings.Contains(compactExpr(docker["if"]), "workflow_dispatch") || strings.Contains(compactExpr(publish["if"]), "workflow_dispatch") {
		t.Fatal("docker and publish must not run on workflow_dispatch")
	}
	needs := stringSlice(publish["needs"])
	if !contains(needs, "go-quality") || !contains(needs, "docker") {
		t.Fatalf("publish needs = %v, want go-quality and docker", needs)
	}

	for _, event := range []struct {
		name, ref                string
		quality, docker, publish bool
		workflowTriggered        bool
	}{
		{name: "pull_request", ref: "refs/heads/feature", quality: true, workflowTriggered: true},
		{name: "workflow_dispatch", ref: "refs/heads/main", quality: true, workflowTriggered: true},
		{name: "push", ref: "refs/heads/main", quality: true, docker: true, publish: true, workflowTriggered: true},
		{name: "push", ref: "refs/heads/feature", workflowTriggered: false},
	} {
		triggered := workflowTriggered(on, event.name, event.ref)
		if triggered != event.workflowTriggered {
			t.Errorf("%s %s triggered=%t, want %t", event.name, event.ref, triggered, event.workflowTriggered)
		}
		if !triggered {
			continue
		}
		if qualityRuns := jobRuns(quality["if"], event.name, event.ref); qualityRuns != event.quality {
			t.Errorf("%s %s go-quality=%t, want %t", event.name, event.ref, qualityRuns, event.quality)
		}
		if dockerRuns := jobRuns(docker["if"], event.name, event.ref); dockerRuns != event.docker {
			t.Errorf("%s %s docker=%t, want %t", event.name, event.ref, dockerRuns, event.docker)
		}
		if publishRuns := jobRuns(publish["if"], event.name, event.ref) && triggered; publishRuns != event.publish {
			t.Errorf("%s %s publish=%t, want %t", event.name, event.ref, publishRuns, event.publish)
		}
	}
}

func TestReleaseWorkflowStaysTagOnly(t *testing.T) {
	t.Parallel()
	workflow := loadWorkflow(t, ".github/workflows/release.yml")
	on, _ := workflow["on"].(map[string]any)
	if on == nil {
		t.Fatal("release.yml is missing on:")
	}
	if _, ok := on["pull_request"]; ok {
		t.Fatal("release.yml must not run on pull requests")
	}
	if _, ok := on["workflow_dispatch"]; ok {
		t.Fatal("release.yml must not run on workflow_dispatch")
	}
	tags := stringSlice(mapValue(on["push"])["tags"])
	if !contains(tags, "v*") {
		t.Fatalf("release.yml tags = %v, want v*", tags)
	}
}

func loadWorkflow(t *testing.T, rel string) map[string]any {
	t.Helper()
	_, file, _, ok := runtime.Caller(0)
	if !ok {
		t.Fatal("cannot locate test file")
	}
	path := filepath.Join(filepath.Dir(file), "..", "..", rel)
	body, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read %s: %v", rel, err)
	}
	var workflow map[string]any
	if err := yaml.Unmarshal(body, &workflow); err != nil {
		t.Fatalf("parse %s: %v", rel, err)
	}
	return workflow
}

func workflowTriggered(on map[string]any, event, ref string) bool {
	switch event {
	case "workflow_dispatch":
		_, ok := on["workflow_dispatch"]
		return ok
	case "pull_request":
		return mapValue(on["pull_request"]) != nil
	case "push":
		branches := stringSlice(mapValue(on["push"])["branches"])
		if strings.HasPrefix(ref, "refs/heads/") {
			return contains(branches, strings.TrimPrefix(ref, "refs/heads/"))
		}
		return false
	default:
		return false
	}
}

func jobRuns(ifValue any, event, ref string) bool {
	expr := compactExpr(ifValue)
	if expr == "" {
		return true
	}
	return expr == mainPushGate && event == "push" && ref == "refs/heads/main"
}

func compactExpr(value any) string {
	text, _ := value.(string)
	return strings.Join(strings.Fields(text), " ")
}

func mapValue(value any) map[string]any {
	out, _ := value.(map[string]any)
	return out
}

func stringSlice(value any) []string {
	switch typed := value.(type) {
	case string:
		return []string{typed}
	case []any:
		out := make([]string, 0, len(typed))
		for _, item := range typed {
			text, _ := item.(string)
			if text != "" {
				out = append(out, text)
			}
		}
		return out
	default:
		return nil
	}
}

func contains(values []string, want string) bool {
	for _, value := range values {
		if value == want {
			return true
		}
	}
	return false
}
