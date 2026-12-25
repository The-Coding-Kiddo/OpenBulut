package main

import (
	"context"
	"fmt"
	"log"
	"strings"
	"time"

	"github.com/gophercloud/gophercloud/v2"
	"github.com/gophercloud/gophercloud/v2/openstack/compute/v2/servers"
	"github.com/gophercloud/gophercloud/v2/openstack/networking/v2/extensions/layer3/floatingips"
	"github.com/gophercloud/gophercloud/v2/openstack/networking/v2/extensions/layer3/routers"
	secgroups "github.com/gophercloud/gophercloud/v2/openstack/networking/v2/extensions/security/groups"
	secrules "github.com/gophercloud/gophercloud/v2/openstack/networking/v2/extensions/security/rules"
	"github.com/gophercloud/gophercloud/v2/openstack/networking/v2/networks"
	"github.com/gophercloud/gophercloud/v2/openstack/networking/v2/ports"
	"github.com/gophercloud/gophercloud/v2/openstack/networking/v2/subnets"
)

// Order is what the customer asked for on the web form. It is deliberately
// small: the point of the portal is that a customer describes what they want,
// not how to build it.
type Order struct {
	Name     string // friendly name, e.g. "web-staging"
	Flavor   string // flavor name, e.g. "m1.tiny"
	Image    string // image name, e.g. "cirros-0.6.3-x86_64-disk"
	CIDR     string // private subnet, e.g. "10.10.0.0/24"
	OpenSSH  bool   // allow inbound TCP 22
	OpenHTTP bool   // allow inbound TCP 80
}

// StepStatus is where one step of a build has got to.
type StepStatus string

const (
	StepRunning StepStatus = "running"
	StepDone    StepStatus = "done"
	StepFailed  StepStatus = "failed"
)

// Step is a single progress event, streamed to the browser as it happens.
type Step struct {
	Name    string     `json:"name"`
	Status  StepStatus `json:"status"`
	Detail  string     `json:"detail,omitempty"`
	Err     string     `json:"err,omitempty"`
	Elapsed string     `json:"elapsed,omitempty"`
}

// Provisioner builds environments inside one customer's project.
type Provisioner struct {
	cloud *Cloud
}

// NewProvisioner returns a Provisioner bound to the given cloud.
func NewProvisioner(c *Cloud) *Provisioner {
	return &Provisioner{cloud: c}
}

// Run builds everything an Order describes, emitting a Step on out for each
// stage. It always closes out before returning, so the caller can simply range
// over the channel until it is drained.
//
// Run is meant to be called in its own goroutine; the HTTP handler forwards
// each Step to the browser over Server-Sent Events.
func (p *Provisioner) Run(ctx context.Context, projectID string, order Order, out chan<- Step) {
	defer close(out)

	// step runs one stage, timing it and reporting the outcome. It returns
	// false when the stage failed, which the caller uses to stop the pipeline.
	step := func(name string, fn func() (string, error)) bool {
		start := time.Now()
		out <- Step{Name: name, Status: StepRunning}

		detail, err := fn()
		elapsed := time.Since(start).Round(100 * time.Millisecond).String()

		if err != nil {
			out <- Step{Name: name, Status: StepFailed, Err: err.Error(), Elapsed: elapsed}
			return false
		}
		out <- Step{Name: name, Status: StepDone, Detail: detail, Elapsed: elapsed}
		return true
	}

	// Values built up as the pipeline progresses. Declared here so each
	// closure can read what earlier steps produced.
	var (
		sc        *ScopedClients
		netID     string
		subnetID  string
		routerID  string
		sgID      string
		serverID  string
		fipID     string
		imageID   string
		flavorID  string
		publicID  string
		floatAddr string
	)

	// rollback removes whatever the pipeline managed to build before it
	// failed, in reverse dependency order.
	//
	// Without it a refused build leaves a network, subnet, router and security
	// group behind. The customer never sees them, because the dashboard lists
	// environments by their server and there is no server — but they still
	// count against the customer's limits, so the debris from a few failures
	// eventually causes an unrelated build to fail for no visible reason.
	//
	// It runs on its own context: by the time a build fails the request's
	// context may already be cancelled, and cleanup still has to happen.
	rollback := func() {
		if sc == nil || (netID == "" && sgID == "" && serverID == "") {
			return // nothing was built
		}

		const label = "Removing what was already built"
		out <- Step{Name: label, Status: StepRunning}
		start := time.Now()

		cleanupCtx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
		defer cancel()

		var failed []string
		drop := func(what string, err error) {
			if err != nil {
				failed = append(failed, what)
				log.Printf("rollback %s: %s: %v", order.Name, what, err)
			}
		}

		// The floating IP holds the port, the port holds the server, and the
		// server holds the network: the build order, run backwards.
		if fipID != "" {
			drop("public address", floatingips.Delete(cleanupCtx, sc.Network, fipID).ExtractErr())
		}
		if serverID != "" {
			drop("server", servers.Delete(cleanupCtx, sc.Compute, serverID).ExtractErr())
			waitForGone(cleanupCtx, sc, serverID, time.Minute)
		}
		if routerID != "" {
			if subnetID != "" {
				_, err := routers.RemoveInterface(cleanupCtx, sc.Network, routerID, routers.RemoveInterfaceOpts{
					SubnetID: subnetID,
				}).Extract()
				drop("router interface", err)
			}
			drop("router", routers.Delete(cleanupCtx, sc.Network, routerID).ExtractErr())
		}
		if netID != "" {
			// Deleting the network takes its subnet with it.
			drop("network", networks.Delete(cleanupCtx, sc.Network, netID).ExtractErr())
		}
		if sgID != "" {
			drop("firewall rules", secgroups.Delete(cleanupCtx, sc.Network, sgID).ExtractErr())
		}

		elapsed := time.Since(start).Round(100 * time.Millisecond).String()
		if len(failed) > 0 {
			out <- Step{Name: label, Status: StepFailed, Elapsed: elapsed,
				Err: "could not remove: " + strings.Join(failed, ", ")}
			return
		}
		out <- Step{Name: label, Status: StepDone, Elapsed: elapsed,
			Detail: "nothing was left behind"}
	}

	if !step("Connecting to your project", func() (string, error) {
		var err error
		sc, err = p.cloud.ScopeTo(ctx, projectID)
		return "", err
	}) {
		rollback()
		return
	}

	if !step("Resolving image and flavor", func() (string, error) {
		var err error
		if imageID, err = p.cloud.FindImageID(ctx, sc, order.Image); err != nil {
			return "", err
		}
		if flavorID, err = p.cloud.FindFlavorID(ctx, sc, order.Flavor); err != nil {
			return "", err
		}
		publicID, err = p.cloud.FindPublicNetworkID(ctx, sc)
		return fmt.Sprintf("%s on %s", order.Image, order.Flavor), err
	}) {
		rollback()
		return
	}

	if !step("Creating private network", func() (string, error) {
		net, err := networks.Create(ctx, sc.Network, networks.CreateOpts{
			Name:         order.Name + "-net",
			AdminStateUp: gophercloud.Enabled,
		}).Extract()
		if err != nil {
			return "", err
		}
		netID = net.ID
		return net.Name, nil
	}) {
		rollback()
		return
	}

	if !step("Creating subnet", func() (string, error) {
		sub, err := subnets.Create(ctx, sc.Network, subnets.CreateOpts{
			Name:       order.Name + "-subnet",
			NetworkID:  netID,
			CIDR:       order.CIDR,
			IPVersion:  4,
			EnableDHCP: gophercloud.Enabled,
			// Without a nameserver the instance has no DNS, which makes a
			// working demo look broken.
			DNSNameservers: []string{"8.8.8.8"},
		}).Extract()
		if err != nil {
			return "", err
		}
		subnetID = sub.ID
		return order.CIDR, nil
	}) {
		rollback()
		return
	}

	if !step("Creating router to the internet", func() (string, error) {
		r, err := routers.Create(ctx, sc.Network, routers.CreateOpts{
			Name:         order.Name + "-router",
			AdminStateUp: gophercloud.Enabled,
			GatewayInfo:  &routers.GatewayInfo{NetworkID: publicID},
		}).Extract()
		if err != nil {
			return "", err
		}
		routerID = r.ID

		// Attaching the subnet to the router is what actually gives instances
		// a route off their private network.
		_, err = routers.AddInterface(ctx, sc.Network, routerID, routers.AddInterfaceOpts{
			SubnetID: subnetID,
		}).Extract()
		return r.Name, err
	}) {
		rollback()
		return
	}

	if !step("Creating firewall rules", func() (string, error) {
		sg, err := secgroups.Create(ctx, sc.Network, secgroups.CreateOpts{
			Name:        order.Name + "-sg",
			Description: "Created by the portal for " + order.Name,
		}).Extract()
		if err != nil {
			return "", err
		}
		sgID = sg.ID

		// Default security groups deny all inbound traffic. Open only what the
		// customer asked for, plus ICMP so that ping works in the demo.
		allow := func(proto secrules.RuleProtocol, port int) error {
			opts := secrules.CreateOpts{
				Direction:      secrules.DirIngress,
				EtherType:      secrules.EtherType4,
				SecGroupID:     sgID,
				Protocol:       proto,
				RemoteIPPrefix: "0.0.0.0/0",
			}
			if port > 0 {
				opts.PortRangeMin = port
				opts.PortRangeMax = port
			}
			_, err := secrules.Create(ctx, sc.Network, opts).Extract()
			return err
		}

		if err := allow(secrules.ProtocolICMP, 0); err != nil {
			return "", err
		}
		if order.OpenSSH {
			if err := allow(secrules.ProtocolTCP, 22); err != nil {
				return "", err
			}
		}
		if order.OpenHTTP {
			if err := allow(secrules.ProtocolTCP, 80); err != nil {
				return "", err
			}
		}
		return describeRules(order), nil
	}) {
		rollback()
		return
	}

	if !step("Booting server", func() (string, error) {
		srv, err := servers.Create(ctx, sc.Compute, servers.CreateOpts{
			Name:           order.Name,
			ImageRef:       imageID,
			FlavorRef:      flavorID,
			Networks:       []servers.Network{{UUID: netID}},
			SecurityGroups: []string{order.Name + "-sg"},
		}, nil).Extract()
		if err != nil {
			return "", err
		}
		serverID = srv.ID
		return srv.Name, nil
	}) {
		rollback()
		return
	}

	if !step("Waiting for server to become active", func() (string, error) {
		return "", waitForActive(ctx, sc, serverID, 3*time.Minute)
	}) {
		rollback()
		return
	}

	if !step("Assigning public IP", func() (string, error) {
		// A floating IP attaches to the instance's port, not the instance
		// itself, so the port has to be found first.
		portID, err := serverPortID(ctx, sc, serverID, netID)
		if err != nil {
			return "", err
		}

		fip, err := floatingips.Create(ctx, sc.Network, floatingips.CreateOpts{
			FloatingNetworkID: publicID,
			PortID:            portID,
		}).Extract()
		if err != nil {
			return "", err
		}
		fipID, floatAddr = fip.ID, fip.FloatingIP
		return fip.FloatingIP, nil
	}) {
		rollback()
		return
	}

	out <- Step{
		Name:   "Ready",
		Status: StepDone,
		Detail: fmt.Sprintf("Your server is reachable at %s", floatAddr),
	}
}

// waitForActive polls an instance until it reports ACTIVE, or gives up.
//
// Written as an explicit loop rather than a library helper so that the polling
// behaviour is visible and easy to change.
func waitForActive(ctx context.Context, sc *ScopedClients, serverID string, timeout time.Duration) error {
	deadline := time.Now().Add(timeout)

	for {
		srv, err := servers.Get(ctx, sc.Compute, serverID).Extract()
		if err != nil {
			return fmt.Errorf("checking server status: %w", err)
		}

		switch srv.Status {
		case "ACTIVE":
			return nil
		case "ERROR":
			return fmt.Errorf("server entered ERROR state: %s", srv.Fault.Message)
		}

		if time.Now().After(deadline) {
			return fmt.Errorf("server still %s after %s", srv.Status, timeout)
		}

		select {
		case <-ctx.Done():
			// The customer closed the page or the request was cancelled.
			return ctx.Err()
		case <-time.After(2 * time.Second):
		}
	}
}

// serverPortID finds the Neutron port an instance uses on a given network.
func serverPortID(ctx context.Context, sc *ScopedClients, serverID, networkID string) (string, error) {
	pages, err := ports.List(sc.Network, ports.ListOpts{
		DeviceID:  serverID,
		NetworkID: networkID,
	}).AllPages(ctx)
	if err != nil {
		return "", fmt.Errorf("listing ports: %w", err)
	}
	all, err := ports.ExtractPorts(pages)
	if err != nil {
		return "", fmt.Errorf("reading ports: %w", err)
	}
	if len(all) == 0 {
		return "", fmt.Errorf("server %s has no port on network %s", serverID, networkID)
	}
	return all[0].ID, nil
}

// describeRules summarises which ports were opened, for the progress line.
func describeRules(o Order) string {
	s := "ICMP"
	if o.OpenSSH {
		s += ", SSH"
	}
	if o.OpenHTTP {
		s += ", HTTP"
	}
	return s
}
