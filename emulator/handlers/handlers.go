// Package handlers answers the operations that plugin-gitlab-repositories needs.
//
// Of the filters it has those that the plugin sends: archived, updated_after, order_by, sort, state and ref. Any other one is
// taken and changes nothing, so a plugin that begins to send one needs it here first.
package handlers

import (
	"cmp"
	"fmt"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/compliance-framework/ccf-plugin-harness/kit"
)

func Register(s *kit.Server) {
	s.Handle("getApiV4GroupsId", getGroup)
	s.Handle("getApiV4GroupsIdProjects", listProjects)
	s.Handle("getApiV4GroupsIdMembersAll", listMembers)
	s.Handle("getApiV4ProjectsIdProtectedBranches", list("protected_branch", nil))
	s.Handle("getApiV4ProjectsIdApprovals", only("approval_settings"))
	s.Handle("getApiV4ProjectsIdApprovalRules", list("approval_rule", nil))
	s.Handle("getApiV4ProjectsIdPipelines", list("pipeline", pipelines))
	s.Handle("getApiV4ProjectsIdMergeRequests", list("merge_request", mergeRequests))
	s.Handle("getApiV4ProjectsIdMergeRequestsMergeRequestIidApprovalState", getApprovalState)
	s.Handle("getApiV4ProjectsIdReleases", list("release", releases))
	s.Handle("getApiV4ProjectsIdRepositoryFilesFilePath", getFile)
	s.Handle("getApiV4ProjectsIdEnvironments", list("environment", nil))
	s.Handle("getApiV4ProjectsIdPushRule", only("push_rule"))
}

func getGroup(r *kit.Request) (*kit.Response, error) {
	group, err := groupOf(r)
	if err != nil {
		return nil, err
	}
	return kit.JSON(http.StatusOK, group), nil
}

func listProjects(r *kit.Request) (*kit.Response, error) {
	group, err := groupOf(r)
	if err != nil {
		return nil, err
	}
	projects := r.Store.List("project", text(group["full_path"]))
	if archived := r.Query.Get("archived"); archived != "" {
		projects = slices.DeleteFunc(projects, func(p kit.Object) bool { return text(p["archived"]) != archived })
	}
	return page(r, projects)
}

func listMembers(r *kit.Request) (*kit.Response, error) {
	group, err := groupOf(r)
	if err != nil {
		return nil, err
	}
	return page(r, r.Store.List("member", text(group["full_path"])))
}

func getApprovalState(r *kit.Request) (*kit.Response, error) {
	project, err := projectOf(r)
	if err != nil {
		return nil, err
	}
	for _, mr := range r.Store.List("merge_request", project) {
		if text(mr["iid"]) != r.Path["merge_request_iid"] {
			continue
		}
		for _, state := range r.Store.List("approval_state", project+"/"+text(mr["source_branch"])) {
			return kit.JSON(http.StatusOK, r.Store.Public("approval_state", state)), nil
		}
		return kit.JSON(http.StatusOK, kit.Object{"approval_rules_overwritten": false, "rules": []any{}}), nil
	}
	return nil, kit.NotFound()
}

func getFile(r *kit.Request) (*kit.Response, error) {
	project, err := projectOf(r)
	if err != nil {
		return nil, err
	}
	for _, file := range r.Store.List("file", project) {
		if file["file_path"] == r.Path["file_path"] && (file["ref"] == r.Query.Get("ref") || r.Query.Get("ref") == "HEAD") {
			return kit.JSON(http.StatusOK, file), nil
		}
	}
	return nil, kit.NotFound()
}

// only answers with the one object of a kind that a project has.
func only(resource string) kit.Handler {
	return func(r *kit.Request) (*kit.Response, error) {
		project, err := projectOf(r)
		if err != nil {
			return nil, err
		}
		for _, object := range r.Store.List(resource, project) {
			return kit.JSON(http.StatusOK, r.Store.Public(resource, object)), nil
		}
		return nil, kit.NotFound()
	}
}

// list answers with the objects of a project that keep leaves, in its order.
func list(resource string, keep func(*kit.Request, []kit.Object) ([]kit.Object, error)) kit.Handler {
	return func(r *kit.Request) (*kit.Response, error) {
		project, err := projectOf(r)
		if err != nil {
			return nil, err
		}
		objects := r.Store.List(resource, project)
		if keep != nil {
			if objects, err = keep(r, objects); err != nil {
				return nil, err
			}
		}
		return page(r, objects)
	}
}

func pipelines(r *kit.Request, all []kit.Object) ([]kit.Object, error) {
	if after := r.Query.Get("updated_after"); after != "" {
		since, err := time.Parse(time.RFC3339, after)
		if err != nil {
			return nil, kit.Status(http.StatusBadRequest, "updated_after is invalid")
		}
		all = slices.DeleteFunc(all, func(p kit.Object) bool { return !moment(p["updated_at"]).After(since) })
	}
	return ordered(r, all, cmp.Or(r.Query.Get("order_by"), "id")), nil
}

func releases(r *kit.Request, all []kit.Object) ([]kit.Object, error) {
	return ordered(r, all, cmp.Or(r.Query.Get("order_by"), "released_at")), nil
}

// mergeRequests has the newest first, as GitLab does when nobody asks for another order.
func mergeRequests(r *kit.Request, all []kit.Object) ([]kit.Object, error) {
	if state := r.Query.Get("state"); state != "" && state != "all" {
		all = slices.DeleteFunc(all, func(mr kit.Object) bool { return mr["state"] != state })
	}
	return ordered(r, all, "created_at"), nil
}

// ordered sorts by a field, from the last to the first when the request does not say otherwise.
func ordered(r *kit.Request, objects []kit.Object, by string) []kit.Object {
	slices.SortStableFunc(objects, func(a, b kit.Object) int {
		order := compare(a[by], b[by], strings.HasSuffix(by, "_at"))
		if order == 0 {
			order = compare(a["id"], b["id"], false)
		}
		if r.Query.Get("sort") == "asc" {
			return order
		}
		return -order
	})
	return objects
}

func compare(a, b any, moments bool) int {
	if moments {
		return moment(a).Compare(moment(b))
	}
	first, errA := strconv.ParseInt(text(a), 10, 64)
	second, errB := strconv.ParseInt(text(b), 10, 64)
	if errA == nil && errB == nil {
		return cmp.Compare(first, second)
	}
	return strings.Compare(text(a), text(b))
}

// page answers with one page of a list, and with the headers that GitLab's own client reads.
func page(r *kit.Request, objects []kit.Object) (*kit.Response, error) {
	cut, err := kit.Cut(r, objects)
	if err != nil {
		return nil, err
	}
	number, _ := strconv.Atoi(r.Query.Get("page"))
	number = max(number, 1)
	size, _ := strconv.Atoi(r.Query.Get("per_page"))
	if size < 1 {
		size = 20
	}
	pages := number
	if cut.Next != "" {
		size = len(cut.Items)
		pages = (cut.Total + size - 1) / size
	}
	before := ""
	if number > 1 {
		before = strconv.Itoa(number - 1)
	}
	items := cut.Items
	if items == nil {
		items = []kit.Object{}
	}
	answer := kit.JSON(http.StatusOK, items)
	answer.Header = http.Header{}
	for name, value := range map[string]string{
		"X-Page": strconv.Itoa(number), "X-Per-Page": strconv.Itoa(size), "X-Prev-Page": before, "X-Next-Page": cut.Next,
		"X-Total": strconv.Itoa(cut.Total), "X-Total-Pages": strconv.Itoa(pages), "Link": cut.Link,
	} {
		if value != "" || name != "Link" {
			answer.Header.Set(name, value)
		}
	}
	return answer, nil
}

// groupOf finds the group of a request by its id or its full path.
func groupOf(r *kit.Request) (kit.Object, error) {
	for _, g := range r.Store.List("group", "") {
		if text(g["id"]) == r.Path["id"] || g["full_path"] == r.Path["id"] {
			return g, nil
		}
	}
	return nil, kit.Status(http.StatusNotFound, "404 Group Not Found")
}

// projectOf finds the project of a request by its id or its full path, and gives its key.
func projectOf(r *kit.Request) (string, error) {
	for _, p := range r.Store.List("project", "") {
		if text(p["id"]) == r.Path["id"] || p["path_with_namespace"] == r.Path["id"] {
			return text(p["path_with_namespace"]), nil
		}
	}
	return "", kit.Status(http.StatusNotFound, "404 Project Not Found")
}

func moment(v any) time.Time {
	at, _ := time.Parse(time.RFC3339, text(v))
	return at
}

func text(v any) string { return fmt.Sprint(v) }
