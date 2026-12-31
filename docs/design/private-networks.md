# Private networks for groups of VMs

Status: **proposal, awaiting a decision.** No behaviour changes.

## Goal

A customer can put groups of VMs on private subnetworks and control which groups
may talk to each other.

## What exists

| | `vm.private_network` | `vm.company_policy` |
|---|---|---|
| Enforced by | OVN, second private NIC | nftables on the management NIC |
| Hosts | Across enrolled hosts | One pinned host |
| Customer object | Network with `subnet` and `groups`, own API and SDKs | None; policy is inline in each deployment |
| Rules | Ingress and egress, TCP/UDP/ICMP, by peer group | Ingress only, TCP/UDP, by role |
| Replies | Tracked (`allow-related`) | Not tracked; needs an explicit reverse rule |
| Public routes and open ports | Refused | Allowed |
| Internet from the VM | Blocked | Unchanged |
| Operator setup | OVN hosts and one controller | nftables guest isolation |

The two cannot be combined on one deployment.

`private_network` already has the shape the goal calls for. What limits it:

1. Its VMs are private only: no public routes, open ports or internet access, so
   a web tier cannot sit on the same network as its database.
2. It needs OVN enrolled on every participating host and a single controller.

## Proposal

**One customer concept, the private network. `company_policy` stops being a
separate one.** The `private_network` API and `vm.private_network` selection stay
as they are. Where the rules are enforced becomes an operator concern:

- hosts enrolled in OVN keep the current datapath;
- a host without OVN enforces the same groups with nftables, for networks whose
  members are all on that host.

### What the nftables backend has to do

- Track connections, so one rule means the same thing on both backends.
- Enforce egress rules as well as ingress.
- Give each VM its address from the network's `subnet`, or document that
  single-host networks do not. This is the main unknown: today nftables filters
  management addresses and there is no private NIC.
- Refuse a placement that would put members of one network on two hosts.
- Keep the private-only restrictions, so moving to OVN does not change what a
  workload can reach.

### Order of work

1. heyvm: render security groups to nftables, with tests comparing allow and
   deny results against the OVN backend.
2. heyvm and app-lb: an authority that works without OVN, and placement checks.
3. Refuse new `company_policy` specs; remove it once no deployment or cloud
   consumer uses it. Cloud currently reads `vm.company_policy.company` when it
   binds an archive to a deployment, so that needs a replacement first.

Letting private VMs also serve public traffic is worth doing but separate: it
changes the isolation boundary of the OVN datapath and needs a two-host test.

## Alternatives

| Option | For | Against |
|---|---|---|
| **One concept, two backends** (proposed) | One API; works without OVN | Two datapaths that must agree |
| Keep only `private_network`, remove `company_policy` | Least work, one datapath | Private networks need OVN everywhere |
| Rename `company_policy` to generic subnet terms | Small change | Leaves two overlapping features |
| Let private VMs use public routes and the internet first | Removes the biggest usability limit | Does not merge the two features |

## Not covered

- Attack detection on hosts or inside VMs; neither feature does this.
- Whether either feature is enabled on any live host. This was not checked.
