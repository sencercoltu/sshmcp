package main

import (
	"bufio"
	"os"
	"path"
	"path/filepath"
	"strings"
)

// A small ssh_config reader: Host blocks (with *, ? and !negation), "Match all",
// Include, and the keys we care about. First value wins (like OpenSSH), except
// IdentityFile which accumulates.

type sshConfigBlock struct {
	patterns []string
	matchAll bool
	never    bool
	opts     [][2]string // lowercased key, value
}

func parseSSHConfigFile(file string, depth int) []sshConfigBlock {
	if depth > 8 {
		return nil
	}
	f, err := os.Open(file)
	if err != nil {
		return nil
	}
	defer f.Close()
	blocks := []sshConfigBlock{{matchAll: true}} // options before the first Host apply to all
	cur := &blocks[0]
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 64*1024), 1<<20)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		key, val := splitConfigLine(line)
		if key == "" {
			continue
		}
		switch key {
		case "host":
			blocks = append(blocks, sshConfigBlock{patterns: strings.Fields(val)})
			cur = &blocks[len(blocks)-1]
		case "match":
			b := sshConfigBlock{}
			if strings.EqualFold(strings.TrimSpace(val), "all") {
				b.matchAll = true
			} else {
				b.never = true // unsupported Match criteria: ignore the block
			}
			blocks = append(blocks, b)
			cur = &blocks[len(blocks)-1]
		case "include":
			for _, pat := range strings.Fields(val) {
				pat = expandHome(pat)
				if !filepath.IsAbs(pat) {
					pat = filepath.Join(expandHome("~/.ssh"), pat)
				}
				matches, _ := filepath.Glob(pat)
				for _, m := range matches {
					inc := parseSSHConfigFile(m, depth+1)
					// Included blocks only apply when the enclosing block matches;
					// approximate by inheriting the enclosing patterns for the leading global block.
					for i := range inc {
						if i == 0 && !cur.matchAll {
							inc[i].matchAll = false
							inc[i].patterns = cur.patterns
							inc[i].never = cur.never
						}
					}
					blocks = append(blocks, inc...)
					cur = &blocks[len(blocks)-1]
				}
			}
		default:
			cur.opts = append(cur.opts, [2]string{key, unquote(val)})
		}
	}
	return blocks
}

func splitConfigLine(line string) (string, string) {
	i := strings.IndexAny(line, " \t=")
	if i < 0 {
		return strings.ToLower(line), ""
	}
	key := strings.ToLower(line[:i])
	rest := strings.TrimLeft(line[i:], " \t")
	rest = strings.TrimPrefix(rest, "=")
	return key, strings.TrimSpace(rest)
}

func unquote(s string) string {
	if len(s) >= 2 && s[0] == '"' && s[len(s)-1] == '"' {
		return s[1 : len(s)-1]
	}
	return s
}

func (b *sshConfigBlock) matches(host string) bool {
	if b.never {
		return false
	}
	if b.matchAll {
		return true
	}
	ok := false
	for _, p := range b.patterns {
		neg := strings.HasPrefix(p, "!")
		p = strings.TrimPrefix(p, "!")
		m, _ := path.Match(strings.ToLower(p), strings.ToLower(host))
		if m && neg {
			return false
		}
		if m {
			ok = true
		}
	}
	return ok
}

type sshHostConfig struct {
	HostName      string
	User          string
	Port          string
	IdentityFiles []string
	ProxyJump     string
	Found         bool // some Host block (other than global) matched
}

func lookupSSHConfig(file, alias string) sshHostConfig {
	var hc sshHostConfig
	if file == "" {
		return hc
	}
	seen := map[string]bool{}
	for _, b := range parseSSHConfigFile(file, 0) {
		if !b.matches(alias) {
			continue
		}
		if !b.matchAll {
			hc.Found = true
		}
		for _, kv := range b.opts {
			k, v := kv[0], kv[1]
			if k == "identityfile" {
				hc.IdentityFiles = append(hc.IdentityFiles, v)
				continue
			}
			if seen[k] {
				continue
			}
			seen[k] = true
			switch k {
			case "hostname":
				hc.HostName = v
			case "user":
				hc.User = v
			case "port":
				hc.Port = v
			case "proxyjump":
				hc.ProxyJump = v
			}
		}
	}
	return hc
}

// expandTokens handles the common ssh_config percent tokens.
func expandTokens(s, alias, host, user, port string) string {
	if !strings.Contains(s, "%") && !strings.HasPrefix(s, "~") {
		return s
	}
	home, _ := os.UserHomeDir()
	r := strings.NewReplacer("%%", "%", "%h", host, "%n", alias, "%r", user, "%p", port, "%d", home, "%u", os.Getenv("USER"))
	return expandHome(r.Replace(s))
}
