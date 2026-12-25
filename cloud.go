package main

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"strings"

	"github.com/gophercloud/gophercloud/v2"
	"github.com/gophercloud/gophercloud/v2/openstack"
	"github.com/gophercloud/gophercloud/v2/openstack/compute/v2/flavors"
	"github.com/gophercloud/gophercloud/v2/openstack/compute/v2/quotasets"
	"github.com/gophercloud/gophercloud/v2/openstack/compute/v2/servers"
	"github.com/gophercloud/gophercloud/v2/openstack/identity/v3/projects"
	"github.com/gophercloud/gophercloud/v2/openstack/identity/v3/roles"
	"github.com/gophercloud/gophercloud/v2/openstack/identity/v3/users"
	"github.com/gophercloud/gophercloud/v2/openstack/image/v2/images"
	"github.com/gophercloud/gophercloud/v2/openstack/networking/v2/networks"
)

// Cloud is the portal's gateway to OpenStack.
//
// It holds one admin-scoped connection used for tenancy management (creating
// projects, users, quotas) and knows how to open a second connection scoped to
// an individual customer's project for everything else.
//
// The portal never stores a customer's OpenStack password. It acts on their
// behalf using the admin credential, scoped to their project ID. That project
// ID always comes from the server-side session, never from a request
// parameter, which is what keeps one customer out of another's resources.
type Cloud struct {
	cfg *Config

	// admin is the provider client authenticated as the OpenStack admin,
	// scoped to the admin project.
	admin *gophercloud.ProviderClient

	// identity is the Keystone client built from admin.
	identity *gophercloud.ServiceClient

	// adminUserID, memberRoleID and adminRoleID are looked up once at startup
	// so that every registration does not re-query Keystone for them.
	adminUserID  string
	memberRoleID string
	adminRoleID  string
}

// Tenant is the result of carving out space for a new customer.
type Tenant struct {
	ProjectID string
	UserID    string
}

// NewCloud authenticates as the admin and caches the IDs the portal needs.
// It returns an error if OpenStack is unreachable, which is usually the first
// sign that DevStack is not finished starting.
func NewCloud(ctx context.Context, cfg *Config) (*Cloud, error) {
	provider, err := openstack.AuthenticatedClient(ctx, gophercloud.AuthOptions{
		IdentityEndpoint: cfg.AuthURL,
		Username:         cfg.AdminUser,
		Password:         cfg.AdminPassword,
		TenantName:       cfg.AdminProject,
		DomainName:       cfg.AdminDomain,

		// AllowReauth lets Gophercloud transparently fetch a new token when the
		// current one expires. Keystone tokens last an hour by default, so
		// without this the portal would break after an hour of uptime.
		AllowReauth: true,
	})
	if err != nil {
		return nil, fmt.Errorf("authenticating to keystone at %s: %w", cfg.AuthURL, err)
	}

	identity, err := openstack.NewIdentityV3(provider, gophercloud.EndpointOpts{Region: cfg.Region})
	if err != nil {
		return nil, fmt.Errorf("creating identity client: %w", err)
	}

	c := &Cloud{cfg: cfg, admin: provider, identity: identity}

	if c.adminUserID, err = c.findUserID(ctx, cfg.AdminUser); err != nil {
		return nil, err
	}
	if c.memberRoleID, err = c.findRoleID(ctx, "member"); err != nil {
		return nil, err
	}
	if c.adminRoleID, err = c.findRoleID(ctx, "admin"); err != nil {
		return nil, err
	}
	return c, nil
}

// CreateTenant gives a new customer their own isolated space in OpenStack.
//
// This is the heart of the "user management service": one call here turns a
// portal signup into a real, quota-limited tenancy that OpenStack itself
// enforces isolation for.
// ErrTenantNameTaken reports that OpenStack already holds a project under the
// name this email maps to. It is not the same as ErrEmailTaken: the portal has
// no account for the address, but it cannot build one either.
var ErrTenantNameTaken = errors.New("cloud: tenant name already in use")

func (c *Cloud) CreateTenant(ctx context.Context, email string) (*Tenant, error) {
	name := tenantName(email)

	project, err := projects.Create(ctx, c.identity, projects.CreateOpts{
		Name:        name,
		DomainID:    "default",
		Description: "Portal customer " + email,
		Enabled:     gophercloud.Enabled,
	}).Extract()
	if err != nil {
		// Keystone project names are unique per domain, and the portal derives
		// the name from the email. A project left behind by an earlier
		// deployment therefore blocks the address even though no account
		// holds it. Say which it is, rather than reporting a generic failure.
		if gophercloud.ResponseCodeIs(err, http.StatusConflict) {
			return nil, fmt.Errorf("%w: project %q already exists", ErrTenantNameTaken, name)
		}
		return nil, fmt.Errorf("creating project for %s: %w", email, err)
	}

	// A Keystone user is created for the customer so that the tenancy has a
	// real identity behind it, which matters for auditing and means the
	// customer could be handed direct credentials later. The portal does not
	// use this user's password, so none is stored anywhere.
	user, err := users.Create(ctx, c.identity, users.CreateOpts{
		Name:             email,
		DomainID:         "default",
		DefaultProjectID: project.ID,
		Description:      "Portal customer",
		Enabled:          gophercloud.Enabled,
	}).Extract()
	if err != nil {
		return nil, fmt.Errorf("creating keystone user for %s: %w", email, err)
	}

	// Give the customer the member role on their own project.
	if err := roles.Assign(ctx, c.identity, c.memberRoleID, roles.AssignOpts{
		UserID:    user.ID,
		ProjectID: project.ID,
	}).ExtractErr(); err != nil {
		return nil, fmt.Errorf("assigning member role: %w", err)
	}

	// Give the portal's admin user the admin role on the new project too.
	// Without this the portal cannot scope a token into the project and so
	// could not build anything inside it.
	if err := roles.Assign(ctx, c.identity, c.adminRoleID, roles.AssignOpts{
		UserID:    c.adminUserID,
		ProjectID: project.ID,
	}).ExtractErr(); err != nil {
		return nil, fmt.Errorf("assigning admin role on new project: %w", err)
	}

	if err := c.SetQuota(ctx, project.ID, DefaultQuota()); err != nil {
		return nil, err
	}

	return &Tenant{ProjectID: project.ID, UserID: user.ID}, nil
}

// Quota is the set of limits applied to a customer's project. These are the
// numbers a commercial provider would attach to a plan tier.
type Quota struct {
	Instances int
	Cores     int
	RAMMB     int
}

// DefaultQuota is what a new customer gets on signup.
func DefaultQuota() Quota {
	return Quota{Instances: 4, Cores: 8, RAMMB: 8192}
}

// SetQuota applies compute limits to a project. OpenStack enforces these, so
// the portal does not have to count anything itself.
func (c *Cloud) SetQuota(ctx context.Context, projectID string, q Quota) error {
	compute, err := openstack.NewComputeV2(c.admin, gophercloud.EndpointOpts{Region: c.cfg.Region})
	if err != nil {
		return fmt.Errorf("creating compute client: %w", err)
	}

	_, err = quotasets.Update(ctx, compute, projectID, quotasets.UpdateOpts{
		Instances: &q.Instances,
		Cores:     &q.Cores,
		RAM:       &q.RAMMB,
	}).Extract()
	if err != nil {
		return fmt.Errorf("setting quota on project %s: %w", projectID, err)
	}
	return nil
}

// Usage is how much of a quota a customer is currently consuming. Quotas are
// meaningless to show without it: "8 cores" means nothing next to "6 in use".
type Usage struct {
	Instances int
	Cores     int
	RAMMB     int
}

// GetQuota reads a project's current compute limits back from Nova.
//
// Quotas are not stored by the portal. OpenStack is the single source of truth,
// so the admin page always shows what is really in force, even if it was
// changed elsewhere.
func (c *Cloud) GetQuota(ctx context.Context, projectID string) (Quota, error) {
	compute, err := openstack.NewComputeV2(c.admin, gophercloud.EndpointOpts{Region: c.cfg.Region})
	if err != nil {
		return Quota{}, fmt.Errorf("creating compute client: %w", err)
	}

	qs, err := quotasets.Get(ctx, compute, projectID).Extract()
	if err != nil {
		return Quota{}, fmt.Errorf("reading quota for project %s: %w", projectID, err)
	}

	return Quota{Instances: qs.Instances, Cores: qs.Cores, RAMMB: qs.RAM}, nil
}

// GetUsage counts what a project is actually running.
func (c *Cloud) GetUsage(ctx context.Context, projectID string) (Usage, error) {
	sc, err := c.ScopeTo(ctx, projectID)
	if err != nil {
		return Usage{}, err
	}

	pages, err := servers.List(sc.Compute, servers.ListOpts{}).AllPages(ctx)
	if err != nil {
		return Usage{}, fmt.Errorf("listing servers: %w", err)
	}
	all, err := servers.ExtractServers(pages)
	if err != nil {
		return Usage{}, fmt.Errorf("reading servers: %w", err)
	}

	// Flavor details are needed to turn an instance count into cores and RAM.
	u := Usage{Instances: len(all)}
	for _, srv := range all {
		id, _ := srv.Flavor["id"].(string)
		if id == "" {
			continue
		}
		f, err := flavors.Get(ctx, sc.Compute, id).Extract()
		if err != nil {
			continue // a missing flavor should not break the admin page
		}
		u.Cores += f.VCPUs
		u.RAMMB += f.RAM
	}
	return u, nil
}

// ScopedClients holds the service clients needed to work inside one
// customer's project.
type ScopedClients struct {
	Network *gophercloud.ServiceClient
	Compute *gophercloud.ServiceClient
	Image   *gophercloud.ServiceClient
}

// ScopeTo authenticates a fresh token scoped to the given project and returns
// clients bound to it.
//
// Every OpenStack call made for a customer goes through clients from this
// function. Because the token itself is project-scoped, OpenStack will refuse
// any attempt to touch another project's resources even if the portal asked
// for it by mistake.
func (c *Cloud) ScopeTo(ctx context.Context, projectID string) (*ScopedClients, error) {
	provider, err := openstack.AuthenticatedClient(ctx, gophercloud.AuthOptions{
		IdentityEndpoint: c.cfg.AuthURL,
		Username:         c.cfg.AdminUser,
		Password:         c.cfg.AdminPassword,
		DomainName:       c.cfg.AdminDomain,
		TenantID:         projectID, // "TenantID" is Keystone v3's project_id
		AllowReauth:      true,
	})
	if err != nil {
		return nil, fmt.Errorf("scoping token to project %s: %w", projectID, err)
	}

	eo := gophercloud.EndpointOpts{Region: c.cfg.Region}

	network, err := openstack.NewNetworkV2(provider, eo)
	if err != nil {
		return nil, fmt.Errorf("creating network client: %w", err)
	}
	compute, err := openstack.NewComputeV2(provider, eo)
	if err != nil {
		return nil, fmt.Errorf("creating compute client: %w", err)
	}
	image, err := openstack.NewImageV2(provider, eo)
	if err != nil {
		return nil, fmt.Errorf("creating image client: %w", err)
	}

	return &ScopedClients{Network: network, Compute: compute, Image: image}, nil
}

// ---------------------------------------------------------------------------
// Lookups. OpenStack APIs mostly want UUIDs, while humans and config files
// use names, so these translate between the two.
// ---------------------------------------------------------------------------

// FindImageID returns the UUID of an image by name.
func (c *Cloud) FindImageID(ctx context.Context, sc *ScopedClients, name string) (string, error) {
	pages, err := images.List(sc.Image, images.ListOpts{Name: name}).AllPages(ctx)
	if err != nil {
		return "", fmt.Errorf("listing images: %w", err)
	}
	all, err := images.ExtractImages(pages)
	if err != nil {
		return "", fmt.Errorf("reading images: %w", err)
	}
	if len(all) == 0 {
		return "", fmt.Errorf("no image named %q (is DevStack finished booting?)", name)
	}
	return all[0].ID, nil
}

// FindFlavorID returns the UUID of a flavor by name.
func (c *Cloud) FindFlavorID(ctx context.Context, sc *ScopedClients, name string) (string, error) {
	pages, err := flavors.ListDetail(sc.Compute, flavors.ListOpts{}).AllPages(ctx)
	if err != nil {
		return "", fmt.Errorf("listing flavors: %w", err)
	}
	all, err := flavors.ExtractFlavors(pages)
	if err != nil {
		return "", fmt.Errorf("reading flavors: %w", err)
	}
	for _, f := range all {
		if f.Name == name {
			return f.ID, nil
		}
	}
	return "", fmt.Errorf("no flavor named %q", name)
}

// FindPublicNetworkID returns the UUID of the external network that floating
// IPs are drawn from.
func (c *Cloud) FindPublicNetworkID(ctx context.Context, sc *ScopedClients) (string, error) {
	pages, err := networks.List(sc.Network, networks.ListOpts{Name: c.cfg.PublicNetwork}).AllPages(ctx)
	if err != nil {
		return "", fmt.Errorf("listing networks: %w", err)
	}
	all, err := networks.ExtractNetworks(pages)
	if err != nil {
		return "", fmt.Errorf("reading networks: %w", err)
	}
	if len(all) == 0 {
		return "", fmt.Errorf("no external network named %q", c.cfg.PublicNetwork)
	}
	return all[0].ID, nil
}

// findUserID looks up a Keystone user by name.
func (c *Cloud) findUserID(ctx context.Context, name string) (string, error) {
	pages, err := users.List(c.identity, users.ListOpts{Name: name}).AllPages(ctx)
	if err != nil {
		return "", fmt.Errorf("listing users: %w", err)
	}
	all, err := users.ExtractUsers(pages)
	if err != nil {
		return "", fmt.Errorf("reading users: %w", err)
	}
	if len(all) == 0 {
		return "", fmt.Errorf("no keystone user named %q", name)
	}
	return all[0].ID, nil
}

// findRoleID looks up a Keystone role by name.
func (c *Cloud) findRoleID(ctx context.Context, name string) (string, error) {
	pages, err := roles.List(c.identity, roles.ListOpts{Name: name}).AllPages(ctx)
	if err != nil {
		return "", fmt.Errorf("listing roles: %w", err)
	}
	all, err := roles.ExtractRoles(pages)
	if err != nil {
		return "", fmt.Errorf("reading roles: %w", err)
	}
	if len(all) == 0 {
		return "", fmt.Errorf("no keystone role named %q", name)
	}
	return all[0].ID, nil
}

// tenantName turns an email address into a Keystone-safe project name.
func tenantName(email string) string {
	local := email
	if i := strings.IndexByte(email, '@'); i > 0 {
		local = email[:i]
	}
	local = strings.Map(func(r rune) rune {
		switch {
		case r >= 'a' && r <= 'z', r >= '0' && r <= '9', r == '-', r == '_':
			return r
		case r >= 'A' && r <= 'Z':
			return r + 32
		default:
			return '-'
		}
	}, local)
	return "cust-" + local
}
