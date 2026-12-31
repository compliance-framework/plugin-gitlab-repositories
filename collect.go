package main

import (
	"context"
	"errors"
	"fmt"
	"net/http"

	gitlab "gitlab.com/gitlab-org/api/client-go/v3"
)

// collectProject reads what the policies get of a project. What cannot be read is null in the result, is named in
// Unreadable, and is in the error. The result is never nil.
func (l *GitLabReposPlugin) collectProject(ctx context.Context, project *gitlab.Project) (*SaturatedProject, error) {
	data := &SaturatedProject{Settings: project, Unreadable: []string{}}
	var failures error
	read := func(field string, err error) {
		if err != nil {
			data.Unreadable = append(data.Unreadable, field)
			failures = errors.Join(failures, fmt.Errorf("project %s: %s: %w", project.PathWithNamespace, field, err))
		}
	}

	// GitLab refuses the calls of a feature that is turned off in the project. Then there is nothing to read.
	var err error
	if project.RepositoryAccessLevel != gitlab.DisabledAccessControl {
		data.ProtectedBranches, err = l.GatherProtectedBranches(ctx, project)
		read("protected_branches", err)
		data.CodeOwners, err = l.FetchCodeOwners(ctx, project)
		read("code_owners", err)
	}

	pushRules, premium, err := l.GatherPushRules(ctx, project)
	data.PushRules = pushRules
	read("push_rules", err)

	if project.MergeRequestsAccessLevel != gitlab.DisabledAccessControl {
		data.ApprovalConfig, err = l.GatherApprovalConfig(ctx, project)
		read("approval_config", err)
		data.ApprovalRules, err = l.GatherApprovalRules(ctx, project)
		if !premium && gitlab.HasStatusCode(err, http.StatusForbidden) {
			err = nil // An instance without a licence refuses this call to everybody.
		}
		read("approval_rules", err)
		data.OpenMergeRequests, err = l.GatherOpenMergeRequests(ctx, project)
		read("merge_requests", err)
	}

	if project.BuildsAccessLevel != gitlab.DisabledAccessControl {
		data.PipelineRuns, err = l.GatherPipelineRuns(ctx, project)
		read("pipeline_runs", err)
		data.LastPipelineRun, err = l.FetchLastPipelineRun(ctx, project)
		read("last_pipeline_run", err)
		if err != nil && project.CIConfigPath == "" {
			data.Unreadable = append(data.Unreadable, "has_ci_config")
		}
	}
	data.HasCIConfig = hasCIConfig(project, data.LastPipelineRun)

	if project.ReleasesAccessLevel != gitlab.DisabledAccessControl {
		data.LastRelease, err = l.FetchLatestRelease(ctx, project)
		read("last_release", err)
	}
	if project.EnvironmentsAccessLevel != gitlab.DisabledAccessControl {
		data.Environments, err = l.GatherEnvironments(ctx, project)
		read("environments", err)
	}
	return data, failures
}
