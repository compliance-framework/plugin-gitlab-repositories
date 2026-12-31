package main

import (
	"context"
	"net/http"
	"slices"
	"strings"
	"testing"

	gitlab "gitlab.com/gitlab-org/api/client-go/v3"
)

// answer registers an answer for a path below the project with the id 1.
func answer(mux *http.ServeMux, path string, status int, body any) {
	mux.HandleFunc("/api/v4/projects/1/"+path, func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(status)
		if status == http.StatusOK {
			writeJSON(w, body)
		}
	})
}

// readable registers an answer for every list that is there on each instance.
func readable(mux *http.ServeMux, but ...string) {
	for _, path := range []string{"protected_branches", "merge_requests", "pipelines", "releases", "environments"} {
		if !slices.Contains(but, path) {
			answer(mux, path, http.StatusOK, []any{})
		}
	}
}

func TestCollectProject_WithoutPremium(t *testing.T) {
	t.Parallel()
	for name, rules := range map[string]int{"no such call": http.StatusNotFound, "no licence": http.StatusForbidden} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			mux, plugin := setup(t)
			readable(mux)
			answer(mux, "approval_rules", rules, nil)

			data, err := plugin.collectProject(context.Background(), &gitlab.Project{ID: 1})
			if err != nil || len(data.Unreadable) != 0 {
				t.Errorf("got the error %v, and %v as unreadable, want neither", err, data.Unreadable)
			}
		})
	}
}

func TestCollectProject_ApprovalRulesRefused(t *testing.T) {
	t.Parallel()
	mux, plugin := setup(t)
	readable(mux)
	answer(mux, "push_rule", http.StatusOK, nil)
	answer(mux, "approval_rules", http.StatusForbidden, nil)

	data, err := plugin.collectProject(context.Background(), &gitlab.Project{ID: 1})
	if err == nil || !slices.Equal(data.Unreadable, []string{"approval_rules"}) {
		t.Errorf("got the error %v, and %v as unreadable", err, data.Unreadable)
	}
}

func TestCollectProject_Refused(t *testing.T) {
	t.Parallel()
	mux, plugin := setup(t)
	readable(mux, "pipelines", "merge_requests")
	answer(mux, "pipelines", http.StatusForbidden, nil)
	answer(mux, "merge_requests", http.StatusOK, []any{map[string]any{"id": 5, "iid": 3}})
	answer(mux, "merge_requests/3/approval_state", http.StatusForbidden, nil)

	data, err := plugin.collectProject(context.Background(), &gitlab.Project{ID: 1, PathWithNamespace: "grp/proj"})
	if err == nil {
		t.Fatal("expected an error")
	}
	want := []string{"merge_requests", "pipeline_runs", "last_pipeline_run", "has_ci_config"}
	if !slices.Equal(data.Unreadable, want) {
		t.Errorf("unreadable is %v, want %v", data.Unreadable, want)
	}
	for _, text := range []string{"grp/proj", "pipeline_runs", "last_pipeline_run", "approval state of !3"} {
		if !strings.Contains(err.Error(), text) {
			t.Errorf("the error does not name %s: %v", text, err)
		}
	}
	if data.PipelineRuns != nil || data.LastPipelineRun != nil || data.OpenMergeRequests != nil {
		t.Error("what could not be read has to be null")
	}
}

// GitLab answers 403 for a feature that is off, and that is no missing permission.
func TestCollectProject_FeaturesTurnedOff(t *testing.T) {
	t.Parallel()
	mux, plugin := setup(t)
	for _, path := range []string{"protected_branches", "merge_requests", "approvals", "approval_rules", "pipelines", "releases", "environments", "repository/files/"} {
		answer(mux, path, http.StatusForbidden, nil)
	}
	off := gitlab.DisabledAccessControl
	data, err := plugin.collectProject(context.Background(), &gitlab.Project{
		ID: 1, RepositoryAccessLevel: off, MergeRequestsAccessLevel: off, BuildsAccessLevel: off, ReleasesAccessLevel: off, EnvironmentsAccessLevel: off,
	})
	if err != nil || len(data.Unreadable) != 0 {
		t.Errorf("got the error %v, and %v as unreadable, want neither", err, data.Unreadable)
	}
}
