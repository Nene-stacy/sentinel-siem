package main

import (
	"bufio"
	"context"
	"errors"
	"log"
	"os"
	"os/exec"
	"strings"
	"time"
)

const maxPackages = 40000

type Package struct {
	Name    string `json:"name"`
	Version string `json:"version"`
	// Windows only: the uninstall registry records who shipped it, which
	// is what tells "Google Chrome" apart from a lookalike.
	Publisher string `json:"publisher,omitempty"`
}

// Hotfix is an applied Windows update. The date matters more than the
// identifier: a machine whose newest update is four months old is behind
// on everything Microsoft has shipped since.
type Hotfix struct {
	ID          string `json:"id"`
	InstalledOn string `json:"installed_on,omitempty"`
}

type Inventory struct {
	Manager   string    `json:"manager"`
	OSID      string    `json:"os_id,omitempty"`
	OSVersion string    `json:"os_version,omitempty"`
	OSName    string    `json:"os_name,omitempty"`
	OSBuild   string    `json:"os_build,omitempty"`
	Packages  []Package `json:"packages"`
	Hotfixes  []Hotfix  `json:"hotfixes,omitempty"`
}

// parseDpkg reads `dpkg-query -W -f '${db:Status-Abbrev}\t${Package}\t${Version}\n'`
// and keeps installed ("ii") packages only.
func parseDpkg(output string) []Package {
	var packages []Package

	scanner := bufio.NewScanner(strings.NewReader(output))
	scanner.Buffer(make([]byte, 0, 64*1024), 1024*1024)

	for scanner.Scan() {
		fields := strings.Split(scanner.Text(), "\t")

		if len(fields) != 3 || !strings.HasPrefix(strings.TrimSpace(fields[0]), "ii") {
			continue
		}

		if fields[1] == "" || fields[2] == "" {
			continue
		}

		packages = append(packages, Package{Name: fields[1], Version: fields[2]})
	}

	return packages
}

// parseRpm reads `rpm -qa --qf '%{NAME}\t%{EPOCHNUM}:%{VERSION}-%{RELEASE}.%{ARCH}\n'`.
func parseRpm(output string) []Package {
	var packages []Package

	scanner := bufio.NewScanner(strings.NewReader(output))
	scanner.Buffer(make([]byte, 0, 64*1024), 1024*1024)

	for scanner.Scan() {
		name, version, ok := strings.Cut(scanner.Text(), "\t")

		if !ok || name == "" || version == "" || name == "gpg-pubkey" {
			continue
		}

		packages = append(packages, Package{Name: name, Version: strings.TrimPrefix(version, "0:")})
	}

	return packages
}

func runCommand(ctx context.Context, name string, args ...string) (string, error) {
	ctx, cancel := context.WithTimeout(ctx, 90*time.Second)
	defer cancel()

	command := exec.CommandContext(ctx, name, args...)
	command.Env = []string{"LANG=C", "LC_ALL=C", "PATH=/usr/bin:/bin:/usr/sbin:/sbin"}

	output, err := command.Output()
	return string(output), err
}

var errNoPackageManager = errors.New("no supported package manager (dpkg or rpm) found")

func collectInventory(ctx context.Context) (*Inventory, error) {
	release := readOSRelease()
	inventory := &Inventory{OSID: release.ID, OSVersion: release.Version, OSName: release.Name}

	if path, err := exec.LookPath("dpkg-query"); err == nil {
		output, err := runCommand(ctx, path, "-W", "-f", "${db:Status-Abbrev}\t${Package}\t${Version}\n")
		if err != nil {
			return nil, err
		}

		inventory.Manager = "dpkg"
		inventory.Packages = parseDpkg(output)
	} else if path, err := exec.LookPath("rpm"); err == nil {
		output, err := runCommand(ctx, path, "-qa", "--qf", "%{NAME}\t%{EPOCHNUM}:%{VERSION}-%{RELEASE}.%{ARCH}\n")
		if err != nil {
			return nil, err
		}

		inventory.Manager = "rpm"
		inventory.Packages = parseRpm(output)
	} else {
		return nil, errNoPackageManager
	}

	if len(inventory.Packages) > maxPackages {
		inventory.Packages = inventory.Packages[:maxPackages]
	}

	if inventory.Packages == nil {
		inventory.Packages = []Package{}
	}

	return inventory, nil
}

func sendInventory(ctx context.Context, client *Client) error {
	inventory, err := collectInventory(ctx)
	if err != nil {
		return err
	}

	response, err := client.PostJSON(ctx, "/api/v1/agent/inventory", inventory)
	if err != nil {
		return err
	}

	if response.Status != 200 {
		return errors.New("SEER rejected the inventory: " + detail(response))
	}

	log.Printf("reported %d installed packages", len(inventory.Packages))
	return nil
}

func runInventory(ctx context.Context, client *Client, every time.Duration) {
	// Let the first heartbeat and logs go first.
	sleep(ctx, 15*time.Second)

	for ctx.Err() == nil {
		if err := sendInventory(ctx, client); err != nil && ctx.Err() == nil {
			log.Printf("software inventory not sent: %v", err)
		}

		sleep(ctx, every)
	}
}

var _ = os.Getenv
