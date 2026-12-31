# Compliance Framework - GitLab Repository Plugin

Fetches information regarding GitLab repositories, including

- Repository metadata and settings
- Merge request and approval configuration
- Pipeline history and recent runs

This plugin is intended to be run as part of an aggregate agent, and will execute the policy suite for each repository.

## Authentication

To authenticate this plugin, you must provide a token which has at minimum the following permissions:

- `read_api` (recommended) or `api` - Required to read groups, projects, merge requests, pipelines, releases, and other repository metadata.
- `read_user` alone is not sufficient for this plugin. It only covers user/profile endpoints and does not grant access to group or project APIs.

The token identity must also be able to view the configured group. For private groups, this means the backing user or service account must be a member of that group with enough visibility to read the resources the plugin queries. GitLab shows some of them, such as push rules and approval rules, only to those with a higher role in the project, such as Maintainer.

## Configuration

```yaml
plugins:
  gitlab_repos:
    token: "glpat-abc123"
    # Numeric GitLab group ID or full group path. Use "parent/subgroup" for subgroups.
    group: platform/security
    # The following items are mutually exclusive, so cannot be set together. If neither are set, all repos are
    # pulled and tested, otherwise the selection is chosen below
    included_repositories: foo,bar,baz
    excluded_repositories: quix,quiz
```

If `group` is configured as a short name instead of a numeric ID or full path, GitLab can return `404 Not Found` for group-scoped endpoints. The plugin now validates the configured group up front and fails with a specific error in that case.

## Data that cannot be read

When GitLab refuses a call, for example because the token may not read push rules, the plugin leaves that data out and goes on.
Every repository is still evaluated with what could be read, and the evidence is sent. The run then ends with an error that names
each project and what is missing, so the agent reports it.

The policies see it too: `input.unreadable` lists the fields of the input that could not be read, such as `push_rules` or
`merge_requests`. A policy that needs one of them should skip, because "there are no push rules" is another thing than "the push
rules could not be read":

```rego
skip_reason := "The push rules could not be read" if "push_rules" in input.unreadable
```

These are not errors, and the field is then `null` or empty: a feature that is turned off in the project, and push rules and
approvals on an instance without GitLab Premium.

## Emulator and tests

`emulator/` answers the part of the GitLab API that the plugin reads, from made-up data. `make integration-test` runs
the plugin against it, without an account or a real token. See [emulator/README.md](emulator/README.md).

## Policies

When writing OPA/Rego policies for this plugin, they must be added under the `compliance_framework` Rego package:

```rego
# deny_critical_severity.rego
# package compliance_framework.[YOUR_RULE_PATH]
package compliance_framework.deny_critical_severity
```

### Policy data

Any `policy_data` set on this plugin's block in the agent configuration is passed
to every policy evaluation and is available to Rego as `data.<key>`:

```yaml
plugins:
  gitlab_repos:
    # ...plugin settings as above...
    policy_data:
      allowed_visibility:
        - private
```

## Releases

This plugin is released using GoReleaser to build binaries, and GOOCI to upload artifacts to OCI,
which will ensure a binary is built for most OS and Architecture combinations.

You can find the binaries on each release of this plugin in the GitHub Releases page.

You can find the OCI implementations in the GitHub Packages page.
