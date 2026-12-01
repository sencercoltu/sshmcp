package main

import (
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/pkg/sftp"
)

func parseMode(s string, def os.FileMode) (os.FileMode, error) {
	s = strings.TrimSpace(s)
	if s == "" {
		return def, nil
	}
	n, err := strconv.ParseUint(strings.TrimPrefix(s, "0o"), 8, 32)
	if err != nil {
		return 0, fmt.Errorf("mode must be octal like \"0644\": %w", err)
	}
	return os.FileMode(n), nil
}

// expandRemote resolves "~" / relative paths against the remote home directory.
func expandRemote(c *sftp.Client, p string) (string, error) {
	if p == "" {
		return "", errors.New("path is required")
	}
	if p == "~" || strings.HasPrefix(p, "~/") || !strings.HasPrefix(p, "/") {
		home, err := c.Getwd()
		if err != nil {
			return "", err
		}
		p = strings.TrimPrefix(strings.TrimPrefix(p, "~"), "/")
		return path.Join(home, p), nil
	}
	return p, nil
}

type fileReadResult struct {
	Content  string
	Encoding string
	Offset   int64
	Read     int64
	Size     int64
}

func (s *Session) ReadFile(p string, offset, length int64, encoding string) (*fileReadResult, error) {
	var res *fileReadResult
	err := s.SFTP(func(c *sftp.Client) error {
		rp, err := expandRemote(c, p)
		if err != nil {
			return err
		}
		f, err := c.Open(rp)
		if err != nil {
			return err
		}
		defer f.Close()
		st, err := f.Stat()
		if err != nil {
			return err
		}
		if st.IsDir() {
			return fmt.Errorf("%s is a directory (use ssh_file_list)", rp)
		}
		if offset > 0 {
			if _, err := f.Seek(offset, io.SeekStart); err != nil {
				return err
			}
		}
		b, err := io.ReadAll(io.LimitReader(f, length))
		if err != nil {
			return err
		}
		r := &fileReadResult{Offset: offset, Read: int64(len(b)), Size: st.Size(), Encoding: encoding}
		if encoding == "utf8" && !utf8.Valid(b) {
			// Trim a multi-byte rune split at the read boundary before giving up on text.
			trimmed := b
			for i := 0; i < 3 && len(trimmed) > 0 && !utf8.Valid(trimmed); i++ {
				trimmed = trimmed[:len(trimmed)-1]
			}
			if utf8.Valid(trimmed) && len(b)-len(trimmed) <= 3 && int64(len(b)) == length {
				b = trimmed
				r.Read = int64(len(b))
			} else {
				r.Encoding = "base64"
			}
		}
		if r.Encoding == "base64" {
			r.Content = base64.StdEncoding.EncodeToString(b)
		} else {
			r.Content = string(b)
		}
		res = r
		return nil
	})
	return res, err
}

func (s *Session) WriteFile(p string, data []byte, appendMode bool, mode string, createDirs bool) (string, error) {
	var out string
	err := s.SFTP(func(c *sftp.Client) error {
		rp, err := expandRemote(c, p)
		if err != nil {
			return err
		}
		if createDirs {
			if err := c.MkdirAll(path.Dir(rp)); err != nil {
				return fmt.Errorf("creating parent dirs: %w", err)
			}
		}
		flags := os.O_WRONLY | os.O_CREATE
		if appendMode {
			flags |= os.O_APPEND
		} else {
			flags |= os.O_TRUNC
		}
		f, err := c.OpenFile(rp, flags)
		if err != nil {
			return err
		}
		if appendMode {
			// Some servers ignore O_APPEND; seek to the end to be safe.
			if st, err := f.Stat(); err == nil {
				_, _ = f.Seek(st.Size(), io.SeekStart)
			}
		}
		if _, err := f.Write(data); err != nil {
			f.Close()
			return err
		}
		if err := f.Close(); err != nil {
			return err
		}
		if mode != "" {
			m, err := parseMode(mode, 0)
			if err != nil {
				return err
			}
			if err := c.Chmod(rp, m); err != nil {
				return fmt.Errorf("written, but chmod failed: %w", err)
			}
		}
		verb := "wrote"
		if appendMode {
			verb = "appended"
		}
		out = fmt.Sprintf("%s %d bytes to %s", verb, len(data), rp)
		return nil
	})
	return out, err
}

func fmtEntry(name string, fi os.FileInfo, linkTarget string) string {
	t := fi.ModTime().Format("2006-01-02 15:04")
	n := name
	if fi.IsDir() {
		n += "/"
	}
	if linkTarget != "" {
		n += " -> " + linkTarget
	}
	return fmt.Sprintf("%s %10d %s %s", fi.Mode().String(), fi.Size(), t, n)
}

func (s *Session) ListDir(p string, showHidden, recursive bool, maxEntries int) (string, error) {
	var out string
	err := s.SFTP(func(c *sftp.Client) error {
		rp, err := expandRemote(c, p)
		if err != nil {
			return err
		}
		var lines []string
		count, truncated := 0, false
		var walk func(dir, prefix string, depth int) error
		walk = func(dir, prefix string, depth int) error {
			entries, err := c.ReadDir(dir)
			if err != nil {
				if depth == 0 {
					return err
				}
				lines = append(lines, fmt.Sprintf("%s (unreadable: %v)", prefix, err))
				return nil
			}
			sort.Slice(entries, func(i, j int) bool { return entries[i].Name() < entries[j].Name() })
			for _, e := range entries {
				if !showHidden && strings.HasPrefix(e.Name(), ".") {
					continue
				}
				if count >= maxEntries {
					truncated = true
					return nil
				}
				count++
				full := path.Join(dir, e.Name())
				link := ""
				if e.Mode()&os.ModeSymlink != 0 {
					link, _ = c.ReadLink(full)
				}
				lines = append(lines, fmtEntry(prefix+e.Name(), e, link))
				if recursive && e.IsDir() && depth < 20 {
					if err := walk(full, prefix+e.Name()+"/", depth+1); err != nil {
						return err
					}
				}
			}
			return nil
		}
		if err := walk(rp, "", 0); err != nil {
			return err
		}
		head := fmt.Sprintf("%s (%d entries", rp, count)
		if truncated {
			head += fmt.Sprintf(", truncated at max_entries=%d", maxEntries)
		}
		head += ")"
		out = head + "\n" + strings.Join(lines, "\n")
		return nil
	})
	return out, err
}

type statInfo struct {
	Path       string `json:"path"`
	Type       string `json:"type"`
	Size       int64  `json:"size"`
	Mode       string `json:"mode"`
	Perm       string `json:"perm_octal"`
	ModTime    string `json:"mtime"`
	UID        uint32 `json:"uid,omitempty"`
	GID        uint32 `json:"gid,omitempty"`
	LinkTarget string `json:"link_target,omitempty"`
}

func (s *Session) Stat(p string) (*statInfo, error) {
	var si *statInfo
	err := s.SFTP(func(c *sftp.Client) error {
		rp, err := expandRemote(c, p)
		if err != nil {
			return err
		}
		fi, err := c.Lstat(rp)
		if err != nil {
			return err
		}
		si = &statInfo{Path: rp, Size: fi.Size(), Mode: fi.Mode().String(),
			Perm: fmt.Sprintf("%04o", fi.Mode().Perm()), ModTime: fi.ModTime().Format(time.RFC3339)}
		switch {
		case fi.Mode()&os.ModeSymlink != 0:
			si.Type = "symlink"
			si.LinkTarget, _ = c.ReadLink(rp)
		case fi.IsDir():
			si.Type = "directory"
		case fi.Mode().IsRegular():
			si.Type = "file"
		default:
			si.Type = "other"
		}
		if st, ok := fi.Sys().(*sftp.FileStat); ok {
			si.UID, si.GID = st.UID, st.GID
		}
		return nil
	})
	return si, err
}

func (s *Session) Mkdir(p string, parents bool, mode string) (string, error) {
	var out string
	err := s.SFTP(func(c *sftp.Client) error {
		rp, err := expandRemote(c, p)
		if err != nil {
			return err
		}
		if parents {
			err = c.MkdirAll(rp)
		} else {
			err = c.Mkdir(rp)
		}
		if err != nil {
			return err
		}
		if mode != "" {
			m, err := parseMode(mode, 0o755)
			if err != nil {
				return err
			}
			if err := c.Chmod(rp, m); err != nil {
				return err
			}
		}
		out = "created " + rp
		return nil
	})
	return out, err
}

func (s *Session) Delete(p string, recursive bool) (string, error) {
	var out string
	err := s.SFTP(func(c *sftp.Client) error {
		rp, err := expandRemote(c, p)
		if err != nil {
			return err
		}
		// [2026-12-01 21:31 UTC] OLD — also refuse the remote home directory. Safe to delete this commented block:
		// 		if rp == "/" {
		// 			return errors.New("refusing to delete /")
		// 		}
		if home, herr := c.Getwd(); rp == "/" || (herr == nil && path.Clean(rp) == path.Clean(home)) {
			return fmt.Errorf("refusing to delete %s", rp)
		}
		fi, err := c.Lstat(rp)
		if err != nil {
			return err
		}
		if fi.IsDir() {
			if recursive {
				err = c.RemoveAll(rp)
			} else {
				err = c.RemoveDirectory(rp)
				if err != nil {
					err = fmt.Errorf("%w (directory not empty? pass recursive=true)", err)
				}
			}
		} else {
			err = c.Remove(rp)
		}
		if err != nil {
			return err
		}
		out = "deleted " + rp
		return nil
	})
	return out, err
}

func (s *Session) Rename(from, to string, overwrite bool) (string, error) {
	var out string
	err := s.SFTP(func(c *sftp.Client) error {
		f, err := expandRemote(c, from)
		if err != nil {
			return err
		}
		t, err := expandRemote(c, to)
		if err != nil {
			return err
		}
		if overwrite {
			if err := c.PosixRename(f, t); err != nil {
				// server without posix-rename: fall back to remove + rename
				if _, serr := c.Lstat(t); serr == nil {
					if rerr := c.Remove(t); rerr != nil {
						return err
					}
				}
				if err := c.Rename(f, t); err != nil {
					return err
				}
			}
		} else {
			if _, err := c.Lstat(t); err == nil {
				return fmt.Errorf("%s exists; pass overwrite=true", t)
			}
			if err := c.Rename(f, t); err != nil {
				return err
			}
		}
		out = fmt.Sprintf("renamed %s -> %s", f, t)
		return nil
	})
	return out, err
}

func (s *Session) Chmod(p, mode string) (string, error) {
	m, err := parseMode(mode, 0)
	if err != nil {
		return "", err
	}
	if mode == "" {
		return "", errors.New("mode is required")
	}
	var out string
	err = s.SFTP(func(c *sftp.Client) error {
		rp, err := expandRemote(c, p)
		if err != nil {
			return err
		}
		if err := c.Chmod(rp, m); err != nil {
			return err
		}
		out = fmt.Sprintf("chmod %04o %s", m, rp)
		return nil
	})
	return out, err
}

// ---------------------------------------------------------------------------
// Transfers between the daemon host and the remote host

func (m *Manager) localPath(p string) (string, error) {
	if p == "" {
		return "", errors.New("local_path is required")
	}
	p = expandHome(p)
	root := m.cfg.LocalRoot
	if root == "" {
		return filepath.Abs(p)
	}
	root, _ = filepath.Abs(root)
	if !filepath.IsAbs(p) {
		p = filepath.Join(root, p)
	}
	// [2026-12-01 21:31 UTC] OLD — symlinks inside SSHMCP_LOCAL_ROOT could point outside it. Safe to delete this commented block:
	// 	p = filepath.Clean(p)
	// 	rel, err := filepath.Rel(root, p)
	// 	if err != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
	// 		return "", fmt.Errorf("local path %s is outside SSHMCP_LOCAL_ROOT (%s)", p, root)
	// 	}
	// 	return p, nil
	// }
	p = filepath.Clean(p)
	if realRoot, err := filepath.EvalSymlinks(root); err == nil {
		root = realRoot
	}
	if !within(root, resolveExisting(p)) {
		return "", fmt.Errorf("local path %s is outside SSHMCP_LOCAL_ROOT (%s)", p, root)
	}
	return p, nil
}

// resolveExisting resolves symlinks in the longest existing prefix of p.
func resolveExisting(p string) string {
	rest := ""
	cur := p
	for {
		if r, err := filepath.EvalSymlinks(cur); err == nil {
			return filepath.Join(r, rest)
		}
		parent := filepath.Dir(cur)
		if parent == cur {
			return p
		}
		rest = filepath.Join(filepath.Base(cur), rest)
		cur = parent
	}
}

func within(root, p string) bool {
	rel, err := filepath.Rel(root, p)
	return err == nil && rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator))
}

type xferStats struct {
	files int
	bytes int64
}

func (s *Session) Upload(local, remote string, createDirs bool) (string, error) {
	lp, err := s.m.localPath(local)
	if err != nil {
		return "", err
	}
	lst, err := os.Stat(lp)
	if err != nil {
		return "", err
	}
	var st xferStats
	var dest string
	err = s.SFTP(func(c *sftp.Client) error {
		st = xferStats{}
		rp, err := expandRemote(c, remote)
		if err != nil {
			return err
		}
		// Uploading into an existing directory keeps the source name.
		if rst, err := c.Stat(rp); err == nil && rst.IsDir() {
			rp = path.Join(rp, filepath.Base(lp))
		}
		dest = rp
		if createDirs || lst.IsDir() {
			parent := path.Dir(rp)
			if lst.IsDir() {
				parent = rp
			}
			if err := c.MkdirAll(parent); err != nil {
				return err
			}
		}
		if !lst.IsDir() {
			return uploadFile(c, lp, rp, lst.Mode().Perm(), &st)
		}
		return filepath.WalkDir(lp, func(fp string, d fs.DirEntry, err error) error {
			if err != nil {
				return err
			}
			rel, _ := filepath.Rel(lp, fp)
			target := path.Join(rp, filepath.ToSlash(rel))
			if d.IsDir() {
				return c.MkdirAll(target)
			}
			if !d.Type().IsRegular() {
				return nil
			}
			info, err := d.Info()
			if err != nil {
				return err
			}
			return uploadFile(c, fp, target, info.Mode().Perm(), &st)
		})
	})
	if err != nil {
		return "", err
	}
	return fmt.Sprintf("uploaded %d file(s), %d bytes: %s -> %s:%s", st.files, st.bytes, lp, s.ID, dest), nil
}

func uploadFile(c *sftp.Client, local, remote string, perm os.FileMode, st *xferStats) error {
	src, err := os.Open(local)
	if err != nil {
		return err
	}
	defer src.Close()
	dst, err := c.OpenFile(remote, os.O_WRONLY|os.O_CREATE|os.O_TRUNC)
	if err != nil {
		return fmt.Errorf("%s: %w", remote, err)
	}
	n, err := dst.ReadFrom(src)
	if cerr := dst.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		return fmt.Errorf("%s: %w", remote, err)
	}
	_ = c.Chmod(remote, perm)
	st.files++
	st.bytes += n
	return nil
}

func (s *Session) Download(remote, local string, createDirs bool) (string, error) {
	lp, err := s.m.localPath(local)
	if err != nil {
		return "", err
	}
	var st xferStats
	var dest string
	err = s.SFTP(func(c *sftp.Client) error {
		st = xferStats{}
		rp, err := expandRemote(c, remote)
		if err != nil {
			return err
		}
		rst, err := c.Stat(rp)
		if err != nil {
			return err
		}
		target := lp
		if lst, err := os.Stat(lp); err == nil && lst.IsDir() {
			target = filepath.Join(lp, path.Base(rp))
		}
		dest = target
		if createDirs || rst.IsDir() {
			parent := filepath.Dir(target)
			if rst.IsDir() {
				parent = target
			}
			if err := os.MkdirAll(parent, 0o755); err != nil {
				return err
			}
		}
		if !rst.IsDir() {
			return downloadFile(c, rp, target, rst.Mode().Perm(), &st)
		}
		w := c.Walk(rp)
		for w.Step() {
			if w.Err() != nil {
				return w.Err()
			}
			rel := strings.TrimPrefix(strings.TrimPrefix(w.Path(), rp), "/")
			lt := filepath.Join(target, filepath.FromSlash(rel))
			fi := w.Stat()
			if fi.IsDir() {
				if err := os.MkdirAll(lt, 0o755); err != nil {
					return err
				}
				continue
			}
			if !fi.Mode().IsRegular() {
				continue
			}
			if err := downloadFile(c, w.Path(), lt, fi.Mode().Perm(), &st); err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		return "", err
	}
	return fmt.Sprintf("downloaded %d file(s), %d bytes: %s:%s -> %s", st.files, st.bytes, s.ID, remote, dest), nil
}

func downloadFile(c *sftp.Client, remote, local string, perm os.FileMode, st *xferStats) error {
	src, err := c.Open(remote)
	if err != nil {
		return fmt.Errorf("%s: %w", remote, err)
	}
	defer src.Close()
	if perm == 0 {
		perm = 0o644
	}
	dst, err := os.OpenFile(local, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, perm)
	if err != nil {
		return err
	}
	n, err := src.WriteTo(dst)
	if cerr := dst.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		return fmt.Errorf("%s: %w", local, err)
	}
	st.files++
	st.bytes += n
	return nil
}
