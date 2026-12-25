package main

import (
	"archive/zip"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
)

type target struct{ OS, Arch string }

var targets = []target{{"windows", "arm64"}, {"windows", "amd64"}, {"linux", "amd64"}}
var includes = []string{"README.md", "LICENSE", "THIRD_PARTY_NOTICES.txt", "THREAT_MODEL.md", "project.md", "examples/agent/main.go", "examples/config/tenint.json", "examples/config/policy.json", "examples/bridge/openapi.yaml", "examples/monitoring/filebeat.yml", "examples/monitoring/README.md", "packages/adapters/postgres/migrations/001_init.sql", "schemas/audit-v1.json", "schemas/config-v1.json", "schemas/policy-v1.json"}

func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
func run() error {
	if err := writeNotices(); err != nil {
		return err
	}
	if err := os.MkdirAll("releases", 0755); err != nil {
		return err
	}
	for _, target := range targets {
		label := target.OS + "-" + target.Arch
		directory, err := os.MkdirTemp("", "tenint-release-")
		if err != nil {
			return err
		}
		defer os.RemoveAll(directory)
		suffix := ""
		if target.OS == "windows" {
			suffix = ".exe"
		}
		for _, name := range []string{"tenint", "tenint-bridge", "tenint-demo"} {
			output := filepath.Join(directory, name+suffix)
			cmd := exec.Command("go", "build", "-trimpath", "-ldflags=-s -w", "-o", output, "./cmd/"+name)
			cmd.Env = append(os.Environ(), "GOOS="+target.OS, "GOARCH="+target.Arch, "CGO_ENABLED=0")
			cmd.Stdout = os.Stdout
			cmd.Stderr = os.Stderr
			if err = cmd.Run(); err != nil {
				return fmt.Errorf("build %s %s: %w", label, name, err)
			}
		}
		archive := filepath.Join("releases", "tenint-0.1.0-"+label+".zip")
		file, err := os.Create(archive)
		if err != nil {
			return err
		}
		writer := zip.NewWriter(file)
		for _, name := range []string{"tenint" + suffix, "tenint-bridge" + suffix, "tenint-demo" + suffix} {
			if err = add(writer, filepath.Join(directory, name), name); err != nil {
				return err
			}
		}
		for _, name := range includes {
			if err = add(writer, name, filepath.ToSlash(name)); err != nil {
				return err
			}
		}
		if err = writer.Close(); err != nil {
			return err
		}
		if err = file.Close(); err != nil {
			return err
		}
		content, err := os.ReadFile(archive)
		if err != nil {
			return err
		}
		sum := sha256.Sum256(content)
		if err = os.WriteFile(archive+".sha256", []byte(hex.EncodeToString(sum[:])+"  "+filepath.Base(archive)+"\n"), 0644); err != nil {
			return err
		}
		fmt.Println("built", archive)
	}
	return nil
}
func writeNotices() error {
	cmd := exec.Command("go", "list", "-m", "-json", "all")
	output, err := cmd.Output()
	if err != nil {
		return err
	}
	decoder := json.NewDecoder(strings.NewReader(string(output)))
	var notice strings.Builder
	notice.WriteString("Third-party dependency notices for Tenint\n\n")
	for {
		var mod struct {
			Path    string
			Version string
			Dir     string
		}
		if err = decoder.Decode(&mod); err == io.EOF {
			break
		}
		if err != nil {
			return err
		}
		if mod.Version == "" {
			continue
		}
		fmt.Fprintf(&notice, "\n=== %s %s ===\n", mod.Path, mod.Version)
		files, _ := filepath.Glob(filepath.Join(mod.Dir, "LICENSE*"))
		if len(files) == 0 {
			return fmt.Errorf("missing license notice: %s", mod.Path)
		}
		license, err := os.ReadFile(files[0])
		if err != nil {
			return err
		}
		notice.Write(license)
		notice.WriteString("\n")
	}
	root, err := exec.Command("go", "env", "GOROOT").Output()
	if err != nil {
		return err
	}
	license, err := os.ReadFile(filepath.Join(strings.TrimSpace(string(root)), "LICENSE"))
	if err != nil {
		return err
	}
	notice.WriteString("\n=== Go standard library ===\n")
	notice.Write(license)
	return os.WriteFile("THIRD_PARTY_NOTICES.txt", []byte(notice.String()), 0644)
}
func add(writer *zip.Writer, path, name string) error {
	source, err := os.Open(path)
	if err != nil {
		return err
	}
	defer source.Close()
	info, err := source.Stat()
	if err != nil {
		return err
	}
	header, err := zip.FileInfoHeader(info)
	if err != nil {
		return err
	}
	header.Name = strings.ReplaceAll(name, "\\", "/")
	header.Method = zip.Deflate
	dest, err := writer.CreateHeader(header)
	if err != nil {
		return err
	}
	_, err = io.Copy(dest, source)
	return err
}
