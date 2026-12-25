# OpenBulut

**A Cloud Service Provider control plane for OpenStack.** One form becomes an
isolated tenant with its own network, firewall, server and public address.

![The landing page](screenshots/landing.jpg)

---

## The problem

OpenStack gives you the machinery of a cloud. It does not give you a cloud
*product*.

A customer handed a raw OpenStack account is handed a dependency problem. To
get one working server they must create a network, then a subnet inside it,
then a router, then attach that router to both the subnet and the external
network, then build a security group, then boot an instance onto the right
network, then find the port that instance was given, then allocate a floating
IP, then associate the two. Nine steps, in an order that cannot be varied, with
UUIDs carried by hand from each step to the next.

Commercial providers don't expose that. You name a server, choose a size, tick
the ports you want open, and press a button.

OpenBulut is that layer.

## What a customer does

They describe what they want — not which resources to create.

![The order form](screenshots/order.jpg)

There is no network to pick, no router, no security group, no image UUID, no
floating IP pool. Those are consequences of the order, not parts of it.

Then they get a dashboard: every environment they own, how to reach it, and
what was built underneath.

![The dashboard](screenshots/dashboard.jpg)

## What one order builds

Seven resources across three OpenStack services, in strict dependency order:

| # | Resource | Service | Why it waits |
| --- | --- | --- | --- |
| 1 | Private network | Neutron | nothing to attach to without it |
| 2 | Subnet | Neutron | needs the network; carries addresses and DNS |
| 3 | Router | Neutron | needs the subnet and the external network |
| 4 | Security group | Neutron | must exist before the server references it |
| 5 | Server | Nova | needs network, image, flavor and security group |
| 6 | Port | Neutron | created with the server; must be ACTIVE before 7 |
| 7 | Floating IP | Neutron | needs a port to associate with |

Step 7 is the one that catches people out by hand. A floating IP doesn't attach
to a server — it attaches to a *port*, and that port doesn't exist until the
server has been scheduled and booted. The provisioner waits for ACTIVE, finds
the port, then allocates and associates the address.

Progress streams to the browser over Server-Sent Events as each resource is
created, with the identifier it was given and how long it took. A build that
fails removes what it had already created, in reverse, so a refused order
leaves nothing behind.

## Isolation

Each customer is a separate Keystone project. There is no `WHERE owner = ?`
anywhere in the codebase — a customer's resources aren't filtered out of a
shared view, they're in a different tenancy. Every call made on a customer's
behalf carries a token scoped to their project, and that project ID comes from
the signed-in session, never from a form field, a URL, or anything else the
browser can set.

## Limits

Operators set three numbers per customer: instances, vCPUs and memory.

These aren't stored by OpenBulut. They're written to the customer's OpenStack
project through the Compute API and read back on every page load, so the screen
can't drift from reality. Usage is counted live from the customer's servers.

Enforcement belongs to OpenStack, not to the portal. Exceed an instance limit
and the build stops at the server step with Nova's own refusal:

```
HTTP 403
"Quota exceeded for instances: Requested 1, but already used 1 of 1 instances"
```

A customer cannot exceed their allowance even if the portal has a bug.

## Running it

Requires Go 1.22+ and a reachable OpenStack cloud. Developed against DevStack.

```
PORTAL_OS_AUTH_URL=http://<your-cloud>/identity go run .
```

Then open <http://localhost:8080>. The first account to register becomes the
administrator.

### Configuration

All configuration is environment variables. Credentials are never committed.

| Variable | Default | Purpose |
| --- | --- | --- |
| `PORTAL_OS_AUTH_URL` | — | Keystone v3 endpoint (required) |
| `PORTAL_OS_USERNAME` | `admin` | OpenStack account the portal acts as |
| `PORTAL_OS_PASSWORD` | `secret` | its password |
| `PORTAL_OS_DOMAIN` | `Default` | identity domain |
| `PORTAL_OS_REGION` | `RegionOne` | region |
| `PORTAL_DB` | `portal.db` | SQLite file for accounts and sessions |
| `PORTAL_ADDR` | `:8080` | listen address |

### Reaching instances from outside the cloud

Floating IPs live on the cloud's external network. From another machine, route
that range via the cloud host — for DevStack's default:

```
sudo ip route add 172.24.4.0/24 via <cloud-host-ip>
```

## Design

Server-rendered Go templates, one stylesheet, no build step and no JavaScript
framework. Templates and static assets are embedded in the binary, so
deployment is a single file.

The portal is a separate application from OpenStack. It speaks the same public
REST APIs that Horizon does, which means it can run anywhere and could manage
more than one region.

| File | Holds |
| --- | --- |
| `main.go` | wiring, routes, template helpers |
| `cloud.go` | OpenStack clients, tenancy creation, quotas |
| `provision.go` | the build pipeline and its rollback |
| `environments.go` | listing and teardown |
| `auth.go` | registration, login, password hashing |
| `session.go` | cookie sessions, stored in SQLite |
| `handlers.go` | HTTP handlers |
| `db.go` | schema and connection |

## Accounts

Registration claims the email address in the portal's database first, and only
then builds the OpenStack project. The uniqueness constraint on the email
decides the winner when two people sign up for the same address at the same
moment, so only one goes on to create a project. If that creation fails, the
account row is removed — a failed signup leaves neither a login that can't
reach OpenStack nor an orphaned project nobody owns.

Passwords are stored as bcrypt hashes. A sign-in attempt for an address that
doesn't exist still performs a full hash comparison against a decoy before
returning the same error a wrong password returns, so response time doesn't
reveal which addresses are registered.

## Scope

Built and tested against a single-node DevStack.

- One region, one availability zone — no placement choices are offered
- Compute and networking only; no block storage, load balancers or DNS
- Build progress is held in memory, so a restart loses the progress page of a
  build still in flight. Resources are unaffected
- The portal acts with a single OpenStack credential rather than per-customer
  ones. Isolation is enforced by the application never accepting a project ID
  from the request; moving to per-customer credentials would push that
  enforcement down into Keystone
- No billing, email verification or signup rate limiting

## License

MIT
