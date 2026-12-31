package main

import (
	"context"
	"encoding/base64"
	"fmt"

	gitlab "gitlab.com/gitlab-org/api/client-go/v3"
)

var defaultCodeOwnerPaths = []string{
	"CODEOWNERS",
	".gitlab/CODEOWNERS",
	"docs/CODEOWNERS",
}

// FetchCodeOwners attempts to retrieve the CODEOWNERS file for the project.
// It tries multiple standard locations and returns the decoded file content.
// Returns an empty string if the project has no such file.
func (l *GitLabReposPlugin) FetchCodeOwners(ctx context.Context, project *gitlab.Project) (string, error) {
	ref := project.DefaultBranch
	if ref == "" {
		ref = "main"
	}

	for _, path := range defaultCodeOwnerPaths {
		file, resp, err := l.client.RepositoryFiles.GetFile(project.ID, path, &gitlab.GetFileOptions{
			Ref: new(ref),
		}, gitlab.WithContext(ctx))
		if err != nil {
			if resp != nil && resp.StatusCode == 404 {
				continue
			}
			return "", err
		}
		if file == nil {
			continue
		}

		if file.Encoding == "base64" {
			decoded, err := base64.StdEncoding.DecodeString(file.Content)
			if err != nil {
				return "", fmt.Errorf("decode CODEOWNERS at %q for project %d: %w", path, project.ID, err)
			}
			return string(decoded), nil
		}

		return file.Content, nil
	}

	return "", nil
}
