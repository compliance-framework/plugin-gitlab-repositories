// Package conformance drives the emulator with the client library of the plugin.
package conformance

import (
	"context"
	"net/http"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/compliance-framework/ccf-plugin-harness/conformance"
	gitlab "gitlab.com/gitlab-org/api/client-go/v3"
	"golang.org/x/oauth2"
	"golang.org/x/oauth2/clientcredentials"

	emulator "github.com/compliance-framework/plugin-gitlab-repositories/emulator"
)

// newClient signs in as the plugin does, for each of its three settings of auth_type.
func newClient(e conformance.Endpoint) (*gitlab.Client, error) {
	through := &http.Client{Transport: e.Transport}
	options := []gitlab.ClientOptionFunc{
		gitlab.WithBaseURL(e.URL), gitlab.WithHTTPClient(through),
		gitlab.WithCustomRetryWaitMinMax(10*time.Millisecond, 100*time.Millisecond),
	}
	switch {
	case e.Auth.ClientID != "":
		config := clientcredentials.Config{ClientID: e.Auth.ClientID, ClientSecret: e.Auth.ClientSecret, TokenURL: e.Auth.TokenURL, Scopes: []string{"read_api"}}
		tokens := config.TokenSource(context.WithValue(context.Background(), oauth2.HTTPClient, through))
		return gitlab.NewAuthSourceClient(gitlab.OAuthTokenSource{TokenSource: tokens}, options...)
	case e.Auth.Token != "":
		return gitlab.NewAuthSourceClient(gitlab.OAuthTokenSource{TokenSource: oauth2.StaticTokenSource(&oauth2.Token{AccessToken: e.Auth.Token})}, options...)
	}
	return gitlab.NewClient(e.Auth.Keys["Private-Token"], options...)
}

func pages(in conformance.Input) gitlab.ListOptions {
	return gitlab.ListOptions{Page: int64(in.Int("page")), PerPage: int64(in.Int("per_page"))}
}

// text is an optional parameter of the client library.
func text(in conformance.Input, name string) *string {
	if !in.Has(name) {
		return nil
	}
	return new(in.Query(name))
}

func out[T any](value T, resp *gitlab.Response, err error) (conformance.Output, error) {
	if err != nil {
		return conformance.Output{}, err
	}
	next := ""
	if resp.NextPage > 0 {
		next = strconv.FormatInt(resp.NextPage, 10)
	}
	return conformance.Out(value, next), nil
}

type call = conformance.Call[*gitlab.Client]

var bindings = map[string]call{
	"getApiV4GroupsId": func(ctx context.Context, c *gitlab.Client, in conformance.Input) (conformance.Output, error) {
		return out(c.Groups.GetGroup(in.Path("id"), nil, gitlab.WithContext(ctx)))
	},
	"getApiV4GroupsIdProjects": func(ctx context.Context, c *gitlab.Client, in conformance.Input) (conformance.Output, error) {
		options := &gitlab.ListGroupProjectsOptions{ListOptions: pages(in)}
		if in.Has("archived") {
			options.Archived = new(in.Query("archived") == "true")
		}
		return out(c.Groups.ListGroupProjects(in.Path("id"), options, gitlab.WithContext(ctx)))
	},
	"getApiV4GroupsIdMembersAll": func(ctx context.Context, c *gitlab.Client, in conformance.Input) (conformance.Output, error) {
		return out(c.Groups.ListAllGroupMembers(in.Path("id"), &gitlab.ListGroupMembersOptions{ListOptions: pages(in)}, gitlab.WithContext(ctx)))
	},
	"getApiV4ProjectsIdProtectedBranches": func(ctx context.Context, c *gitlab.Client, in conformance.Input) (conformance.Output, error) {
		return out(c.ProtectedBranches.ListProtectedBranches(in.Path("id"), &gitlab.ListProtectedBranchesOptions{ListOptions: pages(in)}, gitlab.WithContext(ctx)))
	},
	"getApiV4ProjectsIdApprovals": func(ctx context.Context, c *gitlab.Client, in conformance.Input) (conformance.Output, error) {
		return out(c.Projects.GetApprovalConfiguration(in.Path("id"), gitlab.WithContext(ctx)))
	},
	"getApiV4ProjectsIdApprovalRules": func(ctx context.Context, c *gitlab.Client, in conformance.Input) (conformance.Output, error) {
		return out(c.Projects.GetProjectApprovalRules(in.Path("id"), &gitlab.GetProjectApprovalRulesListsOptions{ListOptions: pages(in)}, gitlab.WithContext(ctx)))
	},
	"getApiV4ProjectsIdPipelines": func(ctx context.Context, c *gitlab.Client, in conformance.Input) (conformance.Output, error) {
		options := &gitlab.ListProjectPipelinesOptions{ListOptions: pages(in), OrderBy: text(in, "order_by"), Sort: text(in, "sort")}
		if in.Has("updated_after") {
			at, err := time.Parse(time.RFC3339, in.Query("updated_after"))
			if err != nil {
				return conformance.Output{}, err
			}
			options.UpdatedAfter = &at
		}
		return out(c.Pipelines.ListProjectPipelines(in.Path("id"), options, gitlab.WithContext(ctx)))
	},
	"getApiV4ProjectsIdMergeRequests": func(ctx context.Context, c *gitlab.Client, in conformance.Input) (conformance.Output, error) {
		return out(c.MergeRequests.ListProjectMergeRequests(in.Path("id"), &gitlab.ListProjectMergeRequestsOptions{ListOptions: pages(in), State: text(in, "state")}, gitlab.WithContext(ctx)))
	},
	"getApiV4ProjectsIdMergeRequestsMergeRequestIidApprovalState": func(ctx context.Context, c *gitlab.Client, in conformance.Input) (conformance.Output, error) {
		return out(c.MergeRequestApprovals.GetApprovalState(in.Path("id"), int64(in.Int("merge_request_iid")), gitlab.WithContext(ctx)))
	},
	"getApiV4ProjectsIdReleases": func(ctx context.Context, c *gitlab.Client, in conformance.Input) (conformance.Output, error) {
		return out(c.Releases.ListReleases(in.Path("id"), &gitlab.ListReleasesOptions{ListOptions: pages(in), OrderBy: text(in, "order_by"), Sort: text(in, "sort")}, gitlab.WithContext(ctx)))
	},
	"getApiV4ProjectsIdRepositoryFilesFilePath": func(ctx context.Context, c *gitlab.Client, in conformance.Input) (conformance.Output, error) {
		return out(c.RepositoryFiles.GetFile(in.Path("id"), strings.TrimPrefix(in.Path("file_path"), "/"), &gitlab.GetFileOptions{Ref: text(in, "ref")}, gitlab.WithContext(ctx)))
	},
	"getApiV4ProjectsIdEnvironments": func(ctx context.Context, c *gitlab.Client, in conformance.Input) (conformance.Output, error) {
		return out(c.Environments.ListEnvironments(in.Path("id"), &gitlab.ListEnvironmentsOptions{ListOptions: pages(in)}, gitlab.WithContext(ctx)))
	},
	"getApiV4ProjectsIdPushRule": func(ctx context.Context, c *gitlab.Client, in conformance.Input) (conformance.Output, error) {
		return out(c.Projects.GetProjectPushRules(in.Path("id"), gitlab.WithContext(ctx)))
	},
}

func TestConformance(t *testing.T) {
	conformance.Run(t, conformance.Suite[*gitlab.Client]{Contract: emulator.Contract, Register: emulator.Register, NewClient: newClient, Bindings: bindings})
}
