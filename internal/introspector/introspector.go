package introspector

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"os"
	"sort"
	"strings"

	"github.com/riccivr/bugrouter/internal/httpx"
	"github.com/riccivr/bugrouter/internal/resolver"
)

// Endpoints configures API base URLs for remote tracker introspections.
type Endpoints struct {
	GitHubAPIBaseURL string
	GitLabBaseURL    string
}

// ErrNoTemplateFound signals that no upstream issue template could be discovered.
var ErrNoTemplateFound = errors.New("no upstream issue template found")

// Introspector discovers and retrieves upstream issue templates.
type Introspector struct {
	client    *httpx.Client
	cache     resolver.TargetCache
	endpoints Endpoints
}

// New creates an introspector backed by the provided HTTP client and default API endpoints.
func New(client *httpx.Client) *Introspector {
	if client == nil {
		client = httpx.NewClient(0)
	}
	return &Introspector{
		client: client,
		endpoints: Endpoints{
			GitHubAPIBaseURL: "https://api.github.com",
			GitLabBaseURL:    "https://gitlab.com",
		},
	}
}

// WithCache configures optional caching for discovered issue templates.
func (intro *Introspector) WithCache(c resolver.TargetCache) *Introspector {
	intro.cache = c
	return intro
}

// WithEndpoints overrides default API base URLs for testing or enterprise endpoints.
func (intro *Introspector) WithEndpoints(ep Endpoints) *Introspector {
	if ep.GitHubAPIBaseURL != "" {
		intro.endpoints.GitHubAPIBaseURL = ep.GitHubAPIBaseURL
	}
	if ep.GitLabBaseURL != "" {
		intro.endpoints.GitLabBaseURL = ep.GitLabBaseURL
	}
	return intro
}

// Introspect discovers and parses an upstream issue template for the specified target.
func (intro *Introspector) Introspect(ctx context.Context, target resolver.Target) (*TemplateSchema, error) {
	return intro.IntrospectWithOptions(ctx, target, IntrospectOptions{})
}

// IntrospectWithOptions discovers and parses an upstream issue template matching opts.
func (intro *Introspector) IntrospectWithOptions(ctx context.Context, target resolver.Target, opts IntrospectOptions) (*TemplateSchema, error) {
	cacheKey := "template:" + string(target.Tracker.Protocol) + ":" + target.Tracker.URL
	if tpl := strings.ToLower(strings.TrimSpace(opts.Template)); tpl != "" {
		cacheKey += ":tpl=" + tpl
	} else if hint := strings.TrimSpace(opts.ContextHint); hint != "" {
		sum := sha256.Sum256([]byte(strings.ToLower(hint)))
		cacheKey += ":hint=" + hex.EncodeToString(sum[:6])
	}
	if intro.cache != nil {
		var cached TemplateSchema
		hit, err := intro.cache.Get(cacheKey, &cached)
		if err == nil && hit {
			return &cached, nil
		}
	}

	var schema *TemplateSchema
	var err error

	switch target.Tracker.Protocol {
	case resolver.ProtocolGitHub:
		schema, err = intro.introspectGitHub(ctx, target, opts)
	case resolver.ProtocolGitLab:
		schema, err = intro.introspectGitLab(ctx, target, opts)
	case resolver.ProtocolBugzilla:
		schema, err = intro.introspectBugzilla(ctx, target)
	case resolver.ProtocolGitea, resolver.ProtocolCodeberg:
		schema, err = intro.introspectGitea(ctx, target, opts)
	default:
		return nil, ErrNoTemplateFound
	}

	if err != nil {
		return nil, err
	}
	if schema == nil {
		return nil, ErrNoTemplateFound
	}

	if intro.cache != nil {
		if putErr := intro.cache.Put(cacheKey, schema); putErr != nil {
			// Non-fatal cache write failure; schema resolution succeeded.
		}
	}

	return schema, nil
}

func isRateLimitErr(err error) bool {
	var rlErr *httpx.RateLimitError
	return errors.As(err, &rlErr)
}

func stripTemplateExt(name string) string {
	lower := strings.ToLower(name)
	for _, ext := range []string{".yml", ".yaml", ".md"} {
		if strings.HasSuffix(lower, ext) {
			return name[:len(name)-len(ext)]
		}
	}
	return name
}

func scoreTemplateCandidate(name, contextHint string) int {
	lower := strings.ToLower(name)
	score := 0
	if strings.HasSuffix(lower, ".yml") || strings.HasSuffix(lower, ".yaml") {
		score += 20
	} else if strings.HasSuffix(lower, ".md") {
		score += 10
	}

	hint := strings.ToLower(contextHint)
	if hint != "" {
		isSiteContext := strings.Contains(hint, "http://") ||
			strings.Contains(hint, "https://") ||
			strings.Contains(hint, "extractor") ||
			strings.Contains(hint, "webpage") ||
			strings.Contains(hint, "website")
		if isSiteContext && (strings.Contains(lower, "site") || strings.Contains(lower, "broken")) {
			score += 15
		}
		if (strings.Contains(hint, "feature request") || strings.Contains(hint, "enhancement")) && strings.Contains(lower, "feature") {
			score += 15
		}
	}

	if strings.Contains(lower, "bug") {
		score += 5
	}
	return score
}

func selectTemplateIndex(names []string, opts IntrospectOptions) (int, error) {
	if len(names) == 0 {
		return -1, ErrNoTemplateFound
	}
	wanted := strings.ToLower(strings.TrimSpace(opts.Template))
	if wanted != "" {
		for i, n := range names {
			if strings.ToLower(n) == wanted {
				return i, nil
			}
		}
		for i, n := range names {
			if strings.ToLower(stripTemplateExt(n)) == wanted {
				return i, nil
			}
		}
		for i, n := range names {
			if strings.Contains(strings.ToLower(n), wanted) {
				return i, nil
			}
		}
		return -1, fmt.Errorf("template %q not found (available: %s)", opts.Template, strings.Join(names, ", "))
	}

	bestIdx := 0
	bestScore := scoreTemplateCandidate(names[0], opts.ContextHint)
	for i := 1; i < len(names); i++ {
		s := scoreTemplateCandidate(names[i], opts.ContextHint)
		if s > bestScore || (s == bestScore && names[i] < names[bestIdx]) {
			bestScore = s
			bestIdx = i
		}
	}
	return bestIdx, nil
}

type ghContentItem struct {
	Name        string `json:"name"`
	DownloadURL string `json:"download_url"`
	Type        string `json:"type"`
}

func extractGitHubOwnerRepo(target resolver.Target) (string, string, error) {
	raw := target.RepositoryURL
	if raw == "" {
		raw = target.Tracker.URL
	}
	if raw == "" {
		return "", "", ErrNoTemplateFound
	}
	if strings.HasPrefix(raw, "git@github.com:") {
		raw = "https://github.com/" + strings.TrimPrefix(raw, "git@github.com:")
	}
	u, err := url.Parse(raw)
	if err != nil {
		return "", "", fmt.Errorf("parse github url %s: %w", raw, err)
	}
	parts := strings.Split(strings.Trim(u.Path, "/"), "/")
	if len(parts) < 2 {
		return "", "", fmt.Errorf("invalid github url %s: insufficient path components", raw)
	}
	owner := parts[0]
	repo := strings.TrimSuffix(parts[1], ".git")
	return owner, repo, nil
}

// shouldSendGitHubAuth determines if the download URL belongs to GitHub or the configured API host.
func shouldSendGitHubAuth(downloadURL, apiBaseURL string) bool {
	uDown, err := url.Parse(downloadURL)
	if err != nil || uDown.Hostname() == "" {
		return false
	}
	downHost := strings.ToLower(uDown.Hostname())
	if downHost == "github.com" || downHost == "raw.githubusercontent.com" {
		return true
	}
	if apiBaseURL != "" {
		uAPI, err := url.Parse(apiBaseURL)
		if err == nil && uAPI.Hostname() != "" && strings.EqualFold(downHost, uAPI.Hostname()) {
			return true
		}
	}
	return false
}

func cleanHost(host string) string {
	host = strings.TrimSpace(host)
	if strings.HasPrefix(host, "[") && strings.Contains(host, "]") {
		end := strings.Index(host, "]")
		return strings.ToLower(host[1:end])
	}
	if idx := strings.IndexByte(host, ':'); idx != -1 {
		host = host[:idx]
	}
	return strings.ToLower(host)
}

func extractURLHostname(raw string) string {
	if raw == "" {
		return ""
	}
	if strings.HasPrefix(raw, "git@") && strings.Contains(raw, ":") {
		parts := strings.SplitN(strings.TrimPrefix(raw, "git@"), ":", 2)
		return parts[0]
	}
	u, err := url.Parse(raw)
	if err != nil {
		return ""
	}
	return u.Hostname()
}

func gitHubAuthHeader(host string) map[string]string {
	if explicit := os.Getenv("BUGROUTER_GITHUB_TOKEN"); explicit != "" {
		return map[string]string{"Authorization": "Bearer " + explicit}
	}
	h := cleanHost(host)
	if strings.EqualFold(h, "github.com") || strings.EqualFold(h, "api.github.com") || strings.HasSuffix(h, ".github.com") {
		for _, env := range []string{"GITHUB_TOKEN", "GH_TOKEN"} {
			if tok := os.Getenv(env); tok != "" {
				return map[string]string{"Authorization": "Bearer " + tok}
			}
		}
	}
	return nil
}

func gitLabAuthHeader(host string) map[string]string {
	if explicit := os.Getenv("BUGROUTER_GITLAB_TOKEN"); explicit != "" {
		return map[string]string{"PRIVATE-TOKEN": explicit}
	}
	h := cleanHost(host)
	if strings.EqualFold(h, "gitlab.com") || strings.HasSuffix(h, ".gitlab.com") {
		for _, env := range []string{"GITLAB_TOKEN", "GL_TOKEN"} {
			if tok := os.Getenv(env); tok != "" {
				return map[string]string{"PRIVATE-TOKEN": tok}
			}
		}
	}
	return nil
}

func giteaAuthHeader(host string) map[string]string {
	if explicit := os.Getenv("BUGROUTER_GITEA_TOKEN"); explicit != "" {
		return map[string]string{"Authorization": "token " + explicit}
	}
	h := cleanHost(host)
	if strings.EqualFold(h, "codeberg.org") {
		if tok := os.Getenv("CODEBERG_TOKEN"); tok != "" {
			return map[string]string{"Authorization": "token " + tok}
		}
	} else if strings.EqualFold(h, "gitea.com") || strings.EqualFold(h, "projects.blender.org") {
		if tok := os.Getenv("GITEA_TOKEN"); tok != "" {
			return map[string]string{"Authorization": "token " + tok}
		}
	}
	return nil
}

func resolveGitHubAuth(reqHost string, target resolver.Target) map[string]string {
	if h := gitHubAuthHeader(reqHost); h != nil {
		return h
	}
	if th := extractURLHostname(target.Tracker.URL); th != "" {
		if h := gitHubAuthHeader(th); h != nil {
			return h
		}
	}
	if rh := extractURLHostname(target.RepositoryURL); rh != "" {
		if h := gitHubAuthHeader(rh); h != nil {
			return h
		}
	}
	return nil
}

func resolveGitLabAuth(reqHost string, target resolver.Target) map[string]string {
	if h := gitLabAuthHeader(reqHost); h != nil {
		return h
	}
	if th := extractURLHostname(target.Tracker.URL); th != "" {
		if h := gitLabAuthHeader(th); h != nil {
			return h
		}
	}
	if rh := extractURLHostname(target.RepositoryURL); rh != "" {
		if h := gitLabAuthHeader(rh); h != nil {
			return h
		}
	}
	return nil
}

func resolveGiteaAuth(reqHost string, target resolver.Target) map[string]string {
	if h := giteaAuthHeader(reqHost); h != nil {
		return h
	}
	if th := extractURLHostname(target.Tracker.URL); th != "" {
		if h := giteaAuthHeader(th); h != nil {
			return h
		}
	}
	if rh := extractURLHostname(target.RepositoryURL); rh != "" {
		if h := giteaAuthHeader(rh); h != nil {
			return h
		}
	}
	return nil
}

func (intro *Introspector) introspectGitHub(ctx context.Context, target resolver.Target, opts IntrospectOptions) (*TemplateSchema, error) {
	owner, repo, err := extractGitHubOwnerRepo(target)
	if err != nil {
		return nil, err
	}

	baseURL := intro.endpoints.GitHubAPIBaseURL
	if baseURL == "" || baseURL == "https://api.github.com" {
		rawURL := target.Tracker.URL
		if rawURL == "" {
			rawURL = target.RepositoryURL
		}
		if u, parseErr := url.Parse(rawURL); parseErr == nil && u.Host != "" && !strings.EqualFold(u.Host, "github.com") {
			baseURL = fmt.Sprintf("%s://%s/api/v3", u.Scheme, u.Host)
		} else if baseURL == "" {
			baseURL = "https://api.github.com"
		}
	}
	baseURL = strings.TrimRight(baseURL, "/")

	reqHost := extractURLHostname(baseURL)
	headers := resolveGitHubAuth(reqHost, target)

	dirURL := fmt.Sprintf("%s/repos/%s/%s/contents/.github/ISSUE_TEMPLATE", baseURL, owner, repo)

	fetchContributing := func() *MaintainerPolicy {
		paths := []string{"CONTRIBUTING.md", ".github/CONTRIBUTING.md"}
		for _, p := range paths {
			rawURL := fmt.Sprintf("%s/repos/%s/%s/contents/%s", baseURL, owner, repo, p)
			contentData, fetchErr := intro.client.GetBytesWithHeaders(ctx, rawURL, "application/vnd.github.v3.raw", headers)
			if fetchErr == nil && len(contentData) > 0 {
				var item ghContentItem
				if json.Unmarshal(contentData, &item) == nil && item.DownloadURL != "" {
					var dlHeaders map[string]string
					if shouldSendGitHubAuth(item.DownloadURL, baseURL) {
						dlHeaders = headers
					}
					downData, downErr := intro.client.GetBytesWithHeaders(ctx, item.DownloadURL, "text/plain", dlHeaders)
					if downErr == nil && len(downData) > 0 {
						if pol := ParseMaintainerPolicy(string(downData)); pol != nil {
							return pol
						}
					}
				}
				if pol := ParseMaintainerPolicy(string(contentData)); pol != nil {
					return pol
				}
			}
		}
		return nil
	}

	var candidates []ghContentItem
	data, err := intro.client.GetBytesWithHeaders(ctx, dirURL, "application/json", headers)
	if err != nil {
		if isRateLimitErr(err) {
			return nil, err
		}
	} else {
		var items []ghContentItem
		if unmarshalErr := json.Unmarshal(data, &items); unmarshalErr == nil {
			for _, item := range items {
				lower := strings.ToLower(item.Name)
				if lower == "config.yml" || lower == "config.yaml" {
					continue
				}
				if strings.HasSuffix(lower, ".yml") || strings.HasSuffix(lower, ".yaml") || strings.HasSuffix(lower, ".md") {
					candidates = append(candidates, item)
				}
			}
		}
	}

	if len(candidates) == 0 {
		fileURL := fmt.Sprintf("%s/repos/%s/%s/contents/.github/ISSUE_TEMPLATE.md", baseURL, owner, repo)
		fileData, fileErr := intro.client.GetBytesWithHeaders(ctx, fileURL, "application/json", headers)
		if fileErr != nil {
			if isRateLimitErr(fileErr) {
				return nil, fileErr
			}
		} else {
			var singleItem ghContentItem
			if unmarshalErr := json.Unmarshal(fileData, &singleItem); unmarshalErr == nil {
				candidates = append(candidates, singleItem)
			}
		}
	}

	if len(candidates) == 0 {
		if pol := fetchContributing(); pol != nil {
			return &TemplateSchema{
				Name:     "CONTRIBUTING.md",
				Protocol: target.Tracker.Protocol,
				Policy:   pol,
			}, nil
		}
		return nil, ErrNoTemplateFound
	}

	sort.Slice(candidates, func(i, j int) bool {
		return candidates[i].Name < candidates[j].Name
	})
	available := make([]string, len(candidates))
	for i, c := range candidates {
		available[i] = c.Name
	}
	selectedIdx, selErr := selectTemplateIndex(available, opts)
	if selErr != nil {
		return nil, selErr
	}
	best := candidates[selectedIdx]
	var rawData []byte
	if best.DownloadURL != "" {
		var dlHeaders map[string]string
		if shouldSendGitHubAuth(best.DownloadURL, baseURL) {
			dlHeaders = headers
		}
		rawData, err = intro.client.GetBytesWithHeaders(ctx, best.DownloadURL, "text/plain", dlHeaders)
		if err != nil {
			return nil, fmt.Errorf("fetch raw template %s: %w", best.DownloadURL, err)
		}
	} else {
		rawURL := fmt.Sprintf("%s/repos/%s/%s/contents/.github/ISSUE_TEMPLATE/%s", baseURL, owner, repo, best.Name)
		rawData, err = intro.client.GetBytesWithHeaders(ctx, rawURL, "application/vnd.github.v3.raw", headers)
		if err != nil {
			return nil, fmt.Errorf("fetch raw template %s: %w", rawURL, err)
		}
	}

	var schema *TemplateSchema
	lowerName := strings.ToLower(best.Name)
	if strings.HasSuffix(lowerName, ".yml") || strings.HasSuffix(lowerName, ".yaml") {
		schema, err = ParseGitHubYAMLForm(best.Name, rawData)
	} else {
		schema, err = ParseMarkdownTemplate(best.Name, resolver.ProtocolGitHub, rawData)
	}
	if err != nil {
		if pol := fetchContributing(); pol != nil {
			return &TemplateSchema{
				Name:     "CONTRIBUTING.md",
				Protocol: target.Tracker.Protocol,
				Policy:   pol,
			}, nil
		}
		return nil, err
	}

	if schema != nil {
		schema.AvailableTemplates = available
		if schema.Policy == nil {
			schema.Policy = fetchContributing()
		}
	}
	return schema, nil
}

type gitlabTreeItem struct {
	Name string `json:"name"`
	Path string `json:"path"`
	Type string `json:"type"`
}

func (intro *Introspector) introspectGitLab(ctx context.Context, target resolver.Target, opts IntrospectOptions) (*TemplateSchema, error) {
	raw := target.RepositoryURL
	if raw == "" {
		raw = target.Tracker.URL
	}
	if raw == "" {
		return nil, ErrNoTemplateFound
	}

	u, err := url.Parse(raw)
	if err != nil {
		return nil, fmt.Errorf("parse gitlab url %s: %w", raw, err)
	}

	projectPath := strings.Trim(u.Path, "/")
	projectPath = strings.TrimSuffix(projectPath, "/-/issues")
	projectPath = strings.TrimSuffix(projectPath, "/issues")
	projectPath = strings.TrimSuffix(projectPath, ".git")

	encodedPath := url.PathEscape(projectPath)

	baseURL := intro.endpoints.GitLabBaseURL
	if baseURL == "" || baseURL == "https://gitlab.com" {
		rawURL := target.Tracker.URL
		if rawURL == "" {
			rawURL = target.RepositoryURL
		}
		if u, parseErr := url.Parse(rawURL); parseErr == nil && u.Host != "" && !strings.EqualFold(u.Host, "gitlab.com") {
			baseURL = fmt.Sprintf("%s://%s", u.Scheme, u.Host)
		} else if baseURL == "" {
			baseURL = "https://gitlab.com"
		}
	}
	baseURL = strings.TrimRight(baseURL, "/")

	reqHost := extractURLHostname(baseURL)
	headers := resolveGitLabAuth(reqHost, target)

	treeURL := fmt.Sprintf("%s/api/v4/projects/%s/repository/tree?path=.gitlab/issue_templates", baseURL, encodedPath)

	data, err := intro.client.GetBytesWithHeaders(ctx, treeURL, "application/json", headers)
	if err != nil {
		if isRateLimitErr(err) {
			return nil, err
		}
		return nil, ErrNoTemplateFound
	}

	var items []gitlabTreeItem
	if unmarshalErr := json.Unmarshal(data, &items); unmarshalErr != nil {
		return nil, fmt.Errorf("decode gitlab tree response: %w", unmarshalErr)
	}

	var candidates []gitlabTreeItem
	for _, it := range items {
		if strings.HasSuffix(strings.ToLower(it.Name), ".md") {
			candidates = append(candidates, it)
		}
	}

	if len(candidates) == 0 {
		return nil, ErrNoTemplateFound
	}

	sort.Slice(candidates, func(i, j int) bool {
		return candidates[i].Name < candidates[j].Name
	})
	available := make([]string, len(candidates))
	for i, c := range candidates {
		available[i] = c.Name
	}
	selectedIdx, selErr := selectTemplateIndex(available, opts)
	if selErr != nil {
		return nil, selErr
	}
	selected := candidates[selectedIdx]
	filePath := selected.Path
	if filePath == "" {
		filePath = ".gitlab/issue_templates/" + selected.Name
	}
	encodedFilePath := url.PathEscape(filePath)

	rawURL := fmt.Sprintf("%s/api/v4/projects/%s/repository/files/%s/raw?ref=HEAD", baseURL, encodedPath, encodedFilePath)
	rawData, err := intro.client.GetBytesWithHeaders(ctx, rawURL, "text/plain", headers)
	if err != nil {
		return nil, fmt.Errorf("fetch gitlab raw template %s: %w", rawURL, err)
	}

	schema, err := ParseMarkdownTemplate(selected.Name, resolver.ProtocolGitLab, rawData)
	if err == nil && schema != nil {
		schema.AvailableTemplates = available
	}
	return schema, err
}

func (intro *Introspector) introspectBugzilla(ctx context.Context, target resolver.Target) (*TemplateSchema, error) {
	if target.Tracker.URL == "" {
		return nil, ErrNoTemplateFound
	}

	u, err := url.Parse(target.Tracker.URL)
	if err != nil {
		return nil, fmt.Errorf("parse bugzilla url %s: %w", target.Tracker.URL, err)
	}

	baseURL := u.Scheme + "://" + u.Host

	data, err := intro.client.GetBytes(ctx, baseURL+"/rest/product?type=enterable", "application/json")
	if err == nil {
		schema, parseErr := ParseBugzillaRESTSchema(data)
		if parseErr == nil {
			return schema, nil
		}
	}

	fieldData, fieldErr := intro.client.GetBytes(ctx, baseURL+"/rest/field/bug", "application/json")
	if fieldErr != nil {
		return nil, ErrNoTemplateFound
	}

	return ParseBugzillaRESTSchema(fieldData)
}

func (intro *Introspector) introspectGitea(ctx context.Context, target resolver.Target, opts IntrospectOptions) (*TemplateSchema, error) {
	raw := target.Tracker.URL
	if raw == "" {
		raw = target.RepositoryURL
	}
	if raw == "" {
		return nil, ErrNoTemplateFound
	}
	u, err := url.Parse(raw)
	if err != nil {
		return nil, ErrNoTemplateFound
	}
	parts := strings.Split(strings.Trim(u.Path, "/"), "/")
	if len(parts) < 2 {
		return nil, ErrNoTemplateFound
	}
	owner := parts[0]
	repo := strings.TrimSuffix(parts[1], ".git")
	baseURL := fmt.Sprintf("%s://%s", u.Scheme, u.Host)

	reqHost := extractURLHostname(baseURL)
	headers := resolveGiteaAuth(reqHost, target)

	fetchGiteaContributing := func() *MaintainerPolicy {
		paths := []string{"CONTRIBUTING.md", ".github/CONTRIBUTING.md"}
		for _, p := range paths {
			rawURL := fmt.Sprintf("%s/api/v1/repos/%s/%s/raw/%s", baseURL, owner, repo, p)
			contentData, fetchErr := intro.client.GetBytesWithHeaders(ctx, rawURL, "text/plain", headers)
			if fetchErr == nil && len(contentData) > 0 {
				if pol := ParseMaintainerPolicy(string(contentData)); pol != nil {
					return pol
				}
			}
		}
		return nil
	}

	apiURL := fmt.Sprintf("%s/api/v1/repos/%s/%s/issue_templates", baseURL, owner, repo)
	data, err := intro.client.GetBytesWithHeaders(ctx, apiURL, "application/json", headers)
	if err != nil {
		if isRateLimitErr(err) {
			return nil, err
		}
	} else {
		var templates []struct {
			Name    string `json:"name"`
			Title   string `json:"title"`
			Content string `json:"content"`
		}
		if json.Unmarshal(data, &templates) == nil && len(templates) > 0 {
			available := make([]string, len(templates))
			for i, t := range templates {
				available[i] = t.Name
			}
			selectedIdx, selErr := selectTemplateIndex(available, opts)
			if selErr != nil {
				return nil, selErr
			}
			best := templates[selectedIdx]
			var schema *TemplateSchema
			var parseErr error
			lowerName := strings.ToLower(best.Name)
			if strings.HasSuffix(lowerName, ".yml") || strings.HasSuffix(lowerName, ".yaml") {
				schema, parseErr = ParseGitHubYAMLForm(best.Name, []byte(best.Content))
			} else {
				schema, parseErr = ParseMarkdownTemplate(best.Name, resolver.ProtocolGitea, []byte(best.Content))
			}
			if parseErr == nil && schema != nil {
				schema.AvailableTemplates = available
				if schema.Policy == nil {
					schema.Policy = fetchGiteaContributing()
				}
				return schema, nil
			}
		}
	}

	if pol := fetchGiteaContributing(); pol != nil {
		return &TemplateSchema{
			Name:     "CONTRIBUTING.md",
			Protocol: target.Tracker.Protocol,
			Policy:   pol,
		}, nil
	}

	return nil, ErrNoTemplateFound
}
