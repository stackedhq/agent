package config

import (
	"fmt"
	"log"
	"os"
	"strings"

	"github.com/BurntSushi/toml"

	"github.com/stackedapp/stacked/agent/internal/client"
)

type Config struct {
	Agent  AgentConfig  `toml:"agent"`
	Images ImagesConfig `toml:"images"`
}

// ImagesConfig controls old image cleanup (internal/executor/image_prune.go).
// Both keys are optional:
//
//	[images]
//	prune = true        # false turns off all image cleanup
//	keep_previous = 1   # images kept per service besides the running one
type ImagesConfig struct {
	Prune        *bool `toml:"prune"`
	KeepPrevious *int  `toml:"keep_previous"`
}

// DefaultImageKeepPrevious mirrors executor.DefaultImageKeepPrevious
// (config can't import executor).
const DefaultImageKeepPrevious = 1

// PruneEnabled reports whether image cleanup is on (default true).
func (c ImagesConfig) PruneEnabled() bool {
	return c.Prune == nil || *c.Prune
}

// KeepPreviousOrDefault returns keep_previous, or the default when it is
// unset or negative.
func (c ImagesConfig) KeepPreviousOrDefault() int {
	if c.KeepPrevious == nil || *c.KeepPrevious < 0 {
		return DefaultImageKeepPrevious
	}
	return *c.KeepPrevious
}

type AgentConfig struct {
	Token  string `toml:"token"`
	Server string `toml:"server"`
}

const defaultConfigPath = "/opt/stacked/agent.toml"

func Load() (*Config, error) {
	path := os.Getenv("STACKED_CONFIG")
	if path == "" {
		path = defaultConfigPath
	}

	var cfg Config
	if _, err := toml.DecodeFile(path, &cfg); err != nil {
		return nil, fmt.Errorf("failed to read config %s: %w", path, err)
	}

	if cfg.Agent.Token == "" {
		return nil, fmt.Errorf("agent.token is required in %s", path)
	}
	if !strings.HasPrefix(cfg.Agent.Token, "stk_") {
		return nil, fmt.Errorf("agent.token must start with stk_")
	}
	if cfg.Agent.Server == "" {
		return nil, fmt.Errorf("agent.server is required in %s", path)
	}

	// Strip trailing slash
	cfg.Agent.Server = strings.TrimRight(cfg.Agent.Server, "/")

	// The token rides on every request and ops are executed as
	// root-equivalent, so plain http is never used for a remote server.
	// A legacy http:// URL on a non-loopback host is upgraded to https
	// instead of failing: exiting here would put the agent in a systemd
	// restart loop with no way to receive further updates.
	if upgraded, changed := client.NormalizeServerURL(cfg.Agent.Server); changed {
		log.Printf("WARNING: agent.server in %s is %q, which would send the agent token over plain http. "+
			"Using %q instead. Update agent.server to https:// to silence this warning.", path, cfg.Agent.Server, upgraded)
		cfg.Agent.Server = upgraded
	}
	if err := client.ValidateServerURL(cfg.Agent.Server); err != nil {
		return nil, fmt.Errorf("agent.server in %s: %w", path, err)
	}

	// A bad value here must not stop the agent (systemd would restart it
	// in a loop); fall back to the default and say so.
	if k := cfg.Images.KeepPrevious; k != nil && *k < 0 {
		log.Printf("WARNING: images.keep_previous in %s is %d; using %d", path, *k, DefaultImageKeepPrevious)
	}

	return &cfg, nil
}
