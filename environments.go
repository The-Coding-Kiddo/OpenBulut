package main

import (
	"context"
	"fmt"
	"log"
	"strings"
	"time"

	"github.com/gophercloud/gophercloud/v2/openstack/compute/v2/flavors"
	"github.com/gophercloud/gophercloud/v2/openstack/image/v2/images"

	"github.com/gophercloud/gophercloud/v2/openstack/compute/v2/servers"
	"github.com/gophercloud/gophercloud/v2/openstack/networking/v2/extensions/layer3/floatingips"
	"github.com/gophercloud/gophercloud/v2/openstack/networking/v2/extensions/layer3/routers"
	secgroups "github.com/gophercloud/gophercloud/v2/openstack/networking/v2/extensions/security/groups"
	"github.com/gophercloud/gophercloud/v2/openstack/networking/v2/networks"
	"github.com/gophercloud/gophercloud/v2/openstack/networking/v2/subnets"
)

// Environment is one thing a customer ordered, as shown on their dashboard.
type Environment struct {
	Name      string
	ServerID  string
	Status    string
	PrivateIP string
	PublicIP  string
	Created   time.Time

	// Size and Image describe what the customer ordered, resolved from the
	// IDs Nova returns into the names they actually chose.
	Size  string
	Image string

	// SSH is a ready-to-run command, or empty when the customer cannot reach
	// the server that way: no public address, or port 22 not opened.
	SSH string
}

// ListEnvironments returns everything in the customer's project.
//
// Note that no filtering by owner happens here, and none is needed: the token
// is scoped to one project, so OpenStack only ever returns that project's
// servers. Isolation is the cloud's job, not this function's.
func (p *Provisioner) ListEnvironments(ctx context.Context, projectID string) ([]Environment, error) {
	sc, err := p.cloud.ScopeTo(ctx, projectID)
	if err != nil {
		return nil, err
	}

	pages, err := servers.List(sc.Compute, servers.ListOpts{}).AllPages(ctx)
	if err != nil {
		return nil, fmt.Errorf("listing servers: %w", err)
	}
	all, err := servers.ExtractServers(pages)
	if err != nil {
		return nil, fmt.Errorf("reading servers: %w", err)
	}

	// Nova reports the flavor and image as bare IDs, and the customer chose
	// them by name. Both lists are fetched once for the whole page rather
	// than once per environment.
	flavorByID, imageByID := map[string]string{}, map[string]string{}
	sshOpen := map[string]bool{}
	if len(all) > 0 {
		flavorByID = flavorNames(ctx, sc)
		imageByID = imageNames(ctx, sc)
		sshOpen = groupsAllowingSSH(ctx, sc)
	}

	out := make([]Environment, 0, len(all))
	for _, s := range all {
		env := Environment{
			Name:     s.Name,
			ServerID: s.ID,
			Status:   s.Status,
			Created:  s.Created,
			Size:     flavorByID[idOf(s.Flavor)],
			Image:    imageByID[idOf(s.Image)],
		}
		env.PrivateIP, env.PublicIP = addressesOf(s)

		// Only offer the command when it would actually work.
		if env.PublicIP != "" && sshOpen[s.Name+"-sg"] {
			if user := loginFor(env.Image); user != "" {
				env.SSH = fmt.Sprintf("ssh %s@%s", user, env.PublicIP)
			} else {
				env.SSH = fmt.Sprintf("ssh %s", env.PublicIP)
			}
		}
		out = append(out, env)
	}
	return out, nil
}

// idOf pulls the "id" out of one of Nova's nested JSON objects. A server
// booted from a volume has no image at all, so a missing value is normal.
func idOf(m map[string]any) string {
	if m == nil {
		return ""
	}
	id, _ := m["id"].(string)
	return id
}

// flavorNames maps flavor IDs to something a customer can read, e.g.
// "m1.tiny — 1 vCPU, 512 MB". A lookup that fails leaves the field blank
// rather than failing the whole dashboard.
func flavorNames(ctx context.Context, sc *ScopedClients) map[string]string {
	out := map[string]string{}
	pages, err := flavors.ListDetail(sc.Compute, flavors.ListOpts{}).AllPages(ctx)
	if err != nil {
		log.Printf("dashboard: listing flavors: %v", err)
		return out
	}
	all, err := flavors.ExtractFlavors(pages)
	if err != nil {
		log.Printf("dashboard: reading flavors: %v", err)
		return out
	}
	for _, f := range all {
		cpu := "vCPU"
		if f.VCPUs != 1 {
			cpu = "vCPUs"
		}
		out[f.ID] = fmt.Sprintf("%s — %d %s, %s", f.Name, f.VCPUs, cpu, humanMB(f.RAM))
	}
	return out
}

// imageNames maps image IDs to the name the customer picked.
func imageNames(ctx context.Context, sc *ScopedClients) map[string]string {
	out := map[string]string{}
	pages, err := images.List(sc.Image, images.ListOpts{}).AllPages(ctx)
	if err != nil {
		log.Printf("dashboard: listing images: %v", err)
		return out
	}
	all, err := images.ExtractImages(pages)
	if err != nil {
		log.Printf("dashboard: reading images: %v", err)
		return out
	}
	for _, i := range all {
		out[i.ID] = i.Name
	}
	return out
}

// groupsAllowingSSH reports which security groups actually admit TCP 22, so
// the dashboard never prints a command that cannot connect.
func groupsAllowingSSH(ctx context.Context, sc *ScopedClients) map[string]bool {
	out := map[string]bool{}
	pages, err := secgroups.List(sc.Network, secgroups.ListOpts{}).AllPages(ctx)
	if err != nil {
		log.Printf("dashboard: listing security groups: %v", err)
		return out
	}
	all, err := secgroups.ExtractGroups(pages)
	if err != nil {
		log.Printf("dashboard: reading security groups: %v", err)
		return out
	}
	for _, g := range all {
		for _, r := range g.Rules {
			if r.Direction == "ingress" && strings.EqualFold(r.Protocol, "tcp") &&
				r.PortRangeMin <= 22 && r.PortRangeMax >= 22 {
				out[g.Name] = true
				break
			}
		}
	}
	return out
}

// loginFor gives the account a cloud image ships with. An image we do not
// recognise returns "", and the dashboard then prints the address alone
// rather than guessing a username that would not work.
func loginFor(image string) string {
	known := []struct{ match, user string }{
		{"cirros", "cirros"},
		{"ubuntu", "ubuntu"},
		{"debian", "debian"},
		{"fedora", "fedora"},
		{"centos", "centos"},
		{"alpine", "alpine"},
		{"rocky", "rocky"},
	}
	lower := strings.ToLower(image)
	for _, k := range known {
		if strings.Contains(lower, k.match) {
			return k.user
		}
	}
	return ""
}

// humanMB renders a megabyte count the way a customer would say it.
func humanMB(mb int) string {
	if mb >= 1024 && mb%1024 == 0 {
		return fmt.Sprintf("%d GB", mb/1024)
	}
	return fmt.Sprintf("%d MB", mb)
}

// addressesOf pulls the fixed and floating addresses out of a server record.
//
// Nova returns addresses as a nested map rather than typed fields, so this
// walks it defensively: anything unexpected is skipped rather than panicking.
func addressesOf(s servers.Server) (private, public string) {
	for _, v := range s.Addresses {
		list, ok := v.([]any)
		if !ok {
			continue
		}
		for _, item := range list {
			addr, ok := item.(map[string]any)
			if !ok {
				continue
			}
			ip, _ := addr["addr"].(string)
			kind, _ := addr["OS-EXT-IPS:type"].(string)

			switch kind {
			case "floating":
				public = ip
			case "fixed":
				if private == "" {
					private = ip
				}
			}
		}
	}
	return private, public
}

// Destroy tears down everything created for one order.
//
// Resources are removed in reverse dependency order: Neutron refuses to delete
// a network that still has ports on it, and a router that still has an
// interface. Errors are collected rather than returned immediately so that one
// stuck resource does not strand all the others.
func (p *Provisioner) Destroy(ctx context.Context, projectID, name string) error {
	sc, err := p.cloud.ScopeTo(ctx, projectID)
	if err != nil {
		return err
	}

	var problems []string
	note := func(what string, err error) {
		if err != nil {
			problems = append(problems, fmt.Sprintf("%s: %v", what, err))
		}
	}

	// 1. Release the floating IP.
	if fipPages, err := floatingips.List(sc.Network, floatingips.ListOpts{}).AllPages(ctx); err == nil {
		if fips, err := floatingips.ExtractFloatingIPs(fipPages); err == nil {
			for _, f := range fips {
				if f.PortID == "" {
					continue
				}
				if srvPages, err := servers.List(sc.Compute, servers.ListOpts{Name: name}).AllPages(ctx); err == nil {
					if srvs, err := servers.ExtractServers(srvPages); err == nil && len(srvs) > 0 {
						note("deleting floating IP", floatingips.Delete(ctx, sc.Network, f.ID).ExtractErr())
					}
				}
			}
		}
	}

	// 2. Delete the server and wait for Nova to actually release its port.
	if pages, err := servers.List(sc.Compute, servers.ListOpts{Name: name}).AllPages(ctx); err == nil {
		if all, err := servers.ExtractServers(pages); err == nil {
			for _, s := range all {
				note("deleting server", servers.Delete(ctx, sc.Compute, s.ID).ExtractErr())
				waitForGone(ctx, sc, s.ID, time.Minute)
			}
		}
	}

	// 3. Detach and delete the router.
	if pages, err := routers.List(sc.Network, routers.ListOpts{Name: name + "-router"}).AllPages(ctx); err == nil {
		if all, err := routers.ExtractRouters(pages); err == nil {
			for _, r := range all {
				if subs, err := subnets.List(sc.Network, subnets.ListOpts{Name: name + "-subnet"}).AllPages(ctx); err == nil {
					if sl, err := subnets.ExtractSubnets(subs); err == nil {
						for _, sub := range sl {
							_, err := routers.RemoveInterface(ctx, sc.Network, r.ID, routers.RemoveInterfaceOpts{
								SubnetID: sub.ID,
							}).Extract()
							note("detaching subnet from router", err)
						}
					}
				}
				note("deleting router", routers.Delete(ctx, sc.Network, r.ID).ExtractErr())
			}
		}
	}

	// 4. Delete the network, which takes its subnet with it.
	if pages, err := networks.List(sc.Network, networks.ListOpts{Name: name + "-net"}).AllPages(ctx); err == nil {
		if all, err := networks.ExtractNetworks(pages); err == nil {
			for _, n := range all {
				note("deleting network", networks.Delete(ctx, sc.Network, n.ID).ExtractErr())
			}
		}
	}

	// 5. Delete the security group.
	if pages, err := secgroups.List(sc.Network, secgroups.ListOpts{Name: name + "-sg"}).AllPages(ctx); err == nil {
		if all, err := secgroups.ExtractGroups(pages); err == nil {
			for _, g := range all {
				note("deleting security group", secgroups.Delete(ctx, sc.Network, g.ID).ExtractErr())
			}
		}
	}

	if len(problems) > 0 {
		return fmt.Errorf("teardown finished with problems: %s", strings.Join(problems, "; "))
	}
	return nil
}

// waitForGone blocks until an instance disappears, so that dependent resources
// can be deleted without Neutron complaining that ports are still in use.
func waitForGone(ctx context.Context, sc *ScopedClients, serverID string, timeout time.Duration) {
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		if _, err := servers.Get(ctx, sc.Compute, serverID).Extract(); err != nil {
			return // a 404 here is success
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(2 * time.Second):
		}
	}
}
