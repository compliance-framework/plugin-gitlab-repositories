// Package integration runs the plugin against the emulator in emulator/, with the harness's proxy between them. Each test
// also fails when a request or an answer breaks GitLab's specification, or when a request does not go to base_url.
package integration

import (
	"fmt"
	"maps"
	"os"
	"slices"
	"strings"
	"testing"

	"github.com/compliance-framework/ccf-plugin-harness/kit/kittest"

	emulator "github.com/compliance-framework/plugin-gitlab-repositories/emulator"
	"github.com/compliance-framework/plugin-gitlab-repositories/integration/plugintest"
)

var program string

func TestMain(m *testing.M) {
	os.Exit(func() int {
		dir, err := os.MkdirTemp("", "plugin")
		if err == nil {
			defer func() { _ = os.RemoveAll(dir) }()
			program, err = plugintest.Build(dir) // before Trap, which would keep go from downloading modules
		}
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			return 1
		}
		kittest.Trap()
		return m.Run()
	}())
}

func start(t *testing.T, scenario string) (*kittest.Env, map[string]string) {
	t.Helper()
	env := kittest.Start(t, emulator.Contract, emulator.Register, kittest.Scenario(scenario))
	return env, map[string]string{"base_url": env.URL, "token": env.Creds.Keys["Private-Token"], "group": "example-group"}
}

func run(t *testing.T, scenario string) plugintest.Result {
	t.Helper()
	_, config := start(t, scenario)
	return plugintest.Run(t, program, config)
}

// length counts a list of the input, and fails when it is null.
func length(t *testing.T, input map[string]any, field string) int {
	t.Helper()
	list, ok := input[field].([]any)
	if !ok {
		t.Errorf("%s is %v, want a list", field, input[field])
	}
	return len(list)
}

func unreadable(input map[string]any) []string {
	var names []string
	list, _ := input["unreadable"].([]any)
	for _, name := range list {
		names = append(names, name.(string))
	}
	return slices.Sorted(slices.Values(names))
}

// The policies get everything of every project that is not archived, also what is not on the first page.
func TestEverythingIsCollected(t *testing.T) {
	for scenario, more := range map[string]int{"baseline": 0, "many": 105} {
		t.Run(scenario, func(t *testing.T) {
			got := run(t, scenario)
			if got.Err != nil {
				t.Fatal(got.Err)
			}
			if len(got.Inputs) != 4+more {
				t.Errorf("%d projects, want %d", len(got.Inputs), 4+more)
			}
			app := got.Of("app")
			if app == nil {
				t.Fatal("nothing was sent for app")
			}
			for field, want := range map[string]int{
				"group_members": 3, "protected_branches": 3, "approval_rules": 3, "pipeline_runs": 3, "merge_requests": 3, "environments": 3,
			} {
				if n := length(t, app, field); n != want+more {
					t.Errorf("%d %s, want %d", n, field, want+more)
				}
			}
			if last := app["last_pipeline_run"].(map[string]any); last["id"] != 501.0 {
				t.Errorf("the last pipeline is %v", last["id"])
			}
			if last := app["last_release"].(map[string]any); last["tag_name"] != "v1.1.0" {
				t.Errorf("the last release is %v", last["tag_name"])
			}
			if app["code_owners"] != "* @ada" || app["push_rules"] == nil || app["approval_config"] == nil || app["has_ci_config"] != true {
				t.Errorf("code owners %v, push rules %v, approvals %v, CI %v", app["code_owners"], app["push_rules"], app["approval_config"], app["has_ci_config"])
			}
			if names := unreadable(app); len(names) != 0 {
				t.Errorf("%v is said to be unreadable", names)
			}
		})
	}
}

// What the token may not read is named in the input and in the error, and the other projects are as before.
func TestWhatCannotBeRead(t *testing.T) {
	for scenario, want := range map[string][]string{
		"refused": {
			"approval_config", "approval_rules", "code_owners", "environments", "has_ci_config", "last_pipeline_run", "last_release",
			"merge_requests", "pipeline_runs", "protected_branches", "push_rules",
		},
		"approval-state-refused": {"merge_requests"},
		"members-refused":        {"group_members"},
	} {
		t.Run(scenario, func(t *testing.T) {
			got := run(t, scenario)
			if got.Err == nil {
				t.Fatal("the plugin ended without an error")
			}
			app := got.Of("app")
			if app == nil {
				t.Fatal("nothing was sent for app")
			}
			if names := unreadable(app); !slices.Equal(names, want) {
				t.Errorf("unreadable is %v, want %v", names, want)
			}
			for _, name := range want {
				if name != "has_ci_config" && !strings.Contains(got.Err.Error(), name) {
					t.Errorf("the error does not name %s: %v", name, got.Err)
				}
			}
			for _, library := range []string{"library-1", "library-2"} {
				if input := got.Of(library); input == nil || scenario != "members-refused" && len(unreadable(input)) != 0 {
					t.Errorf("%s is missing or has unreadable data, and nothing kept the plugin from reading it", library)
				}
			}
		})
	}
}

// Without GitLab Premium there are no push rules and approvals, and that is no error.
func TestWithoutPremium(t *testing.T) {
	got := run(t, "no-premium")
	if got.Err != nil {
		t.Fatal(got.Err)
	}
	app := got.Of("app")
	if names := unreadable(app); len(names) != 0 || app["push_rules"] != nil || app["approval_config"] != nil || length(t, app, "merge_requests") != 3 {
		t.Errorf("unreadable is %v, push rules %v, approvals %v", names, app["push_rules"], app["approval_config"])
	}
}

// The projects that could be listed are evaluated, and the run says that some are missing.
func TestProjectsThatCannotBeListed(t *testing.T) {
	got := run(t, "projects-page-2-fails")
	if got.Err == nil || len(got.Inputs) != 100 {
		t.Errorf("the plugin ended with %v and %d projects, want an error and 100", got.Err, len(got.Inputs))
	}
}

func TestNoEvidenceWithoutAToken(t *testing.T) {
	if got := run(t, "token-revoked"); got.Err == nil || len(got.Evidence) != 0 {
		t.Errorf("the plugin ended with %v and %d pieces of evidence, want an error and none", got.Err, len(got.Evidence))
	}
}

func TestTheOtherWaysToSignIn(t *testing.T) {
	env, config := start(t, "baseline")
	for name, settings := range map[string]map[string]string{
		"oauth":              {"auth_type": "oauth", "token": env.Creds.Token},
		"client_credentials": {"auth_type": "client_credentials", "client_id": env.Creds.OAuth2.ClientID, "client_secret": env.Creds.OAuth2.ClientSecret, "scopes": "read_api"},
	} {
		t.Run(name, func(t *testing.T) {
			with := maps.Clone(config)
			delete(with, "token")
			maps.Copy(with, settings)
			if got := plugintest.Run(t, program, with); got.Err != nil || len(got.Inputs) != 4 {
				t.Errorf("the plugin ended with %v and %d projects", got.Err, len(got.Inputs))
			}
		})
	}
}

// Two runs write to the same evidence streams.
func TestTheEvidenceKeepsItsIds(t *testing.T) {
	_, config := start(t, "baseline")
	first, second := plugintest.Run(t, program, config), plugintest.Run(t, program, config)
	if len(first.Evidence) == 0 || !slices.Equal(first.Evidence, second.Evidence) {
		t.Errorf("the ids of the evidence are %v, and then %v", first.Evidence, second.Evidence)
	}
}
