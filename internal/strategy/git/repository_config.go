package git

import (
	"path/filepath"
	"strings"
	"time"

	"github.com/alecthomas/errors"

	"github.com/block/cachew/internal/gitclone"
)

// RepositoryConfig controls the snapshot artifacts for one exact repository.
type RepositoryConfig struct {
	Name               string `hcl:"name,label" help:"Repository key without a scheme or .git suffix, e.g. github.com/org/repo."`
	SnapshotFilter     string `hcl:"snapshot-filter,optional" help:"Partial-clone filter for the checkout snapshot, e.g. blob:none. The default is a full clone."`
	DisableLFSSnapshot bool   `hcl:"disable-lfs-snapshot,optional" help:"Skip generating and serving the separate Git LFS archive. Does not disable ordinary Git LFS requests."`

	ClientFallback       bool          `hcl:"client-fallback,optional" help:"Serve Git reads only from the mirror and never proxy them upstream. Requests the mirror cannot answer fail fast so clients with their own fallback, such as Buildkite remote mirrors, go to the origin. Writes are rejected."`
	FreshRefs            []string      `hcl:"fresh-refs,optional" help:"With client-fallback, ref prefixes compared with upstream every ref-check-interval, e.g. refs/heads/main. Other branches never make the mirror stale."`
	MaxStaleness         time.Duration `hcl:"max-staleness,optional" help:"With client-fallback, how long ref advertisements are served after the mirror last matched upstream before they fail. Defaults to 5m."`
	MissingCommitTimeout time.Duration `hcl:"missing-commit-timeout,optional" help:"With client-fallback, how long a request waits for the shared fetch of an object the mirror lacks before failing. Defaults to 20s."`
}

const (
	defaultMaxStaleness         = 5 * time.Minute
	defaultMissingCommitTimeout = 20 * time.Second
)

func (c *RepositoryConfig) applyClientFallbackDefaults() error {
	if !c.ClientFallback {
		if len(c.FreshRefs) != 0 || c.MaxStaleness != 0 || c.MissingCommitTimeout != 0 {
			return errors.Errorf("repository %q: fresh-refs, max-staleness and missing-commit-timeout require client-fallback", c.Name)
		}
		return nil
	}
	if len(c.FreshRefs) == 0 {
		return errors.Errorf("repository %q: client-fallback requires fresh-refs", c.Name)
	}
	for _, ref := range c.FreshRefs {
		if !strings.HasPrefix(ref, "refs/") || strings.ContainsAny(ref, "*?[ ") {
			return errors.Errorf("repository %q: fresh-refs entry %q must be a literal ref prefix under refs/", c.Name, ref)
		}
	}
	if c.MaxStaleness < 0 || c.MissingCommitTimeout < 0 {
		return errors.Errorf("repository %q: max-staleness and missing-commit-timeout must not be negative", c.Name)
	}
	if c.MaxStaleness == 0 {
		c.MaxStaleness = defaultMaxStaleness
	}
	if c.MissingCommitTimeout == 0 {
		c.MissingCommitTimeout = defaultMissingCommitTimeout
	}
	return nil
}

func (c Config) repositoryIndex() (map[string]RepositoryConfig, error) {
	index := make(map[string]RepositoryConfig, len(c.Repositories)+len(c.SnapshotFilters))
	for _, repo := range c.Repositories {
		path, err := gitclone.RepoPathFromURL("https://" + repo.Name)
		if err != nil || filepath.ToSlash(path) != repo.Name || strings.Contains(repo.Name, "*") {
			return nil, errors.Errorf("repository %q: expected an exact host/path key without a scheme or .git suffix", repo.Name)
		}
		if _, exists := index[repo.Name]; exists {
			return nil, errors.Errorf("duplicate git repository block for %q", repo.Name)
		}
		if err := repo.applyClientFallbackDefaults(); err != nil {
			return nil, err
		}
		index[repo.Name] = repo
	}
	for key, filter := range c.SnapshotFilters {
		key = filepath.ToSlash(key)
		repo := index[key]
		if repo.SnapshotFilter != "" {
			return nil, errors.Errorf("repository %q: set the checkout filter in snapshot-filters or snapshot-filter, not both", key)
		}
		repo.Name = key
		repo.SnapshotFilter = filter
		index[key] = repo
	}
	return index, nil
}

func (s *Strategy) repositoryFor(upstreamURL string) RepositoryConfig {
	if len(s.repositories) != 0 {
		if path, err := gitclone.RepoPathFromURL(upstreamURL); err == nil {
			return s.repositories[filepath.ToSlash(path)]
		}
	}
	return RepositoryConfig{}
}
