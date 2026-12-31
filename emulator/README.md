# GitLab API emulator

A small server that answers the calls this plugin makes to the GitLab API, from a made-up group with a few projects. It is meant
for testing the plugin without a GitLab account or a real token.

It is written with the kit of the CCF plugin harness
([ccf-plugin-harness](https://github.com/compliance-framework/ccf-plugin-harness)), at the version in `go.mod`. It is a Go
module of its own, so the plugin's build and tests do not include it.

## Running and checking it

At the root of the repo:

```shell
make emulator-run          # start it on a port of this machine
make emulator-conformance  # check its answers against GitLab's specification
make integration-test      # run the plugin against it
```

The CI job `ci / emulator` runs all of this. `ci / policies` runs the plugin and this emulator with the scenarios of
[plugin-gitlab-repositories-policies](https://github.com/compliance-framework/plugin-gitlab-repositories-policies). To do the same
with a checkout of that repo beside this one:

```shell
go -C emulator tool harness policy test --repo "$PWD/../plugin-gitlab-repositories-policies" --plugin "$PWD"
```

## The specification

`spec/rest.json` is a part of GitLab's own OpenAPI file, at the commit in `spec.lock`, with only the operations that the plugin
reads. GitLab gives its documentation out under CC BY-SA 4.0, and so is this part: see `spec/NOTICE` and `spec/rest.licence.txt`.

## Layout

| Path | What it is |
|---|---|
| `handlers/` | The code that answers each operation |
| `harness.yaml` | Addresses, the answers that GitLab's file has wrong, and which objects the emulator stores |
| `scenarios/` | The data and faults that the emulator can start with. The others extend `baseline.yaml` |
| `conformance/` | Checks of the answers, with the client library that the plugin uses |
| `scope.json`, `spec/`, `spec.lock` | **Generated, do not edit.** The operations to cover, GitLab's specification with its licence, and checksums |
| `../integration/` | Tests that run the built plugin against the emulator |
| `../e2e/` | The plugin's configuration for the harness, and `check.sh collect OUT`, which says whether the plugin reads every list to its end |

## Scenarios

| Scenario | What it plays |
|---|---|
| `baseline` | `app` has everything set up, `docs` has most features turned off, two libraries are empty, and `old` is archived |
| `many` | Every list that the plugin reads to its end has more than one page |
| `refused` | The token may read nothing of `app` but that it is there |
| `approval-state-refused`, `members-refused` | The approvals of merge requests, or the members of the group, are refused |
| `no-premium` | An instance without a licence, which has no push rules and approvals |
| `projects-page-2-fails` | The second page of the projects cannot be read |
| `token-revoked` | The token is refused everywhere |

Pipelines have times that count from now (`$ago`), because the plugin asks for those of the last 90 days.

## Known differences from GitLab

- **`access_level` of a member and `protected_branches` of an approval rule** are left out. GitLab's file says that the first is a
  text and the second one branch, and GitLab sends a number and a list. A policy that reads them needs them here first.
- **Filters.** Only those that the plugin sends have an effect. Another one is taken and changes nothing.
- **What a role may read.** Every token may read everything. A scenario refuses a call with a fault.
- **The OAuth grant `client_credentials`.** The plugin offers it, and GitLab's list of supported flows does not have it. The
  emulator answers it as RFC 6749 says.
