# AWS Marketplace listing: Heyo app-lb host (draft)

A free AMI product with a CloudFormation delivery option. Items marked
**TODO** need the seller account owner.

**Product:** `prod-6jg3aosfmu3rc`, an `AmiProduct` in seller account
677866966701, still a Draft as of 2026-12-09. Its title, descriptions, logo
and support contact were filled in through the portal, and those values
supersede the suggestions below. It has no version yet.

**Published 2026-12-09:** `heyo-app-lb-host-20261209-222947`, built from
0eb3d6c, is public in the 16 regions listed in `ami-map.json`. The us-east-1
copy is `ami-0b92ad7338c7037b6`.

**Applied to the product (2026-12-09):**
`changesets/01-regions-instance-types.json` (16 regions and 25 C8i, M8i and
R8i types; Marketplace accepted them all).
`changesets/02-version-0eb3d6c.json` adds the CloudFormation-only version. It
uses the template and diagram, which are public-read under
`https://heyo-marketplace-677866966701.s3.amazonaws.com/cfn/0eb3d6c/`; the
rest of that bucket is not public. Run a change set with
`aws marketplace-catalog start-change-set --region us-east-1 --cli-input-json file://…`.

**Live-tested again 2026-12-09 with the Auto Scaling template**
(`ami-079a2c7667a853178`):
- The defaults stack and the domain-plus-zone stack both worked.
- The instance attached its own Elastic IP.
- When the instance was terminated, the replacement took over the address and
  served within about 2 minutes.

**Earlier live test, 2026-12-09** in us-west-2 with `ami-0e7a4b745ae3c658f`
(revision abb62fb):
- A stack with defaults served HTTP, signed in with the Secrets Manager
  password, and ran a Firecracker app (50/50 requests).
- `heyo-set-domain` moved that host to HTTPS without losing deployments.
- A stack with a domain and Route 53 zone got a production wildcard
  certificate on first boot.
- A launch without nested virtualization logged the `/dev/kvm` error to the
  console.

## Product

| Field | Value |
| --- | --- |
| Product type | AMI, single AMI with CloudFormation template |
| Pricing | Free (buyers pay only for EC2 and other AWS resources) |
| Title | Heyo app-lb: microVM app host |
| Short description | One EC2 instance that runs your apps in Firecracker microVMs behind a built-in load balancer, with automatic HTTPS. |
| Categories | DevOps; Infrastructure software |
| Operating system | Ubuntu 24.04 LTS (x86_64) |
| Seller name, logo, support contact | **TODO** |
| EULA | Standard Contract for AWS Marketplace (SCMP) |
| Refund policy | Free product: no charges to refund. |

### Long description

Heyo app-lb turns one EC2 instance into a complete application host. app-lb is
the load balancer and deployment controller. It runs each app in its own
Firecracker microVM on the same instance, using EC2 nested virtualization, so
no bare-metal instance is needed.

- **Deploying apps:** deploy from the dashboard or with the `heyctl` CLI.
- **Scaling:** app-lb scales microVMs with traffic, health-checks them, and drains them on update.
- **Isolation:** every app gets its own kernel, which is stronger than containers sharing one.
- **HTTPS:** app-lb gets Let's Encrypt certificates automatically once you give it a domain. With a Route 53 zone, one wildcard certificate covers every app.
- **No domain needed to start:** without one, the host serves plain HTTP at its address.

### Highlights

1. Firecracker microVM isolation on a regular EC2 instance (C8i, M8i or R8i).
2. A built-in load balancer with automatic HTTPS and a web dashboard.
3. Up and serving in minutes, from one CloudFormation stack.

## Version

| Field | Value |
| --- | --- |
| Version title | the app-lb revision, for example `d34eb2d` |
| Release notes | from the AMI description (`publish-ami.sh` keeps it) |
| AMI | the **us-east-1** id in `ami-map.json`. Marketplace ingests from us-east-1 only: the `AWSMarketplaceAmiIngestion` managed policy grants snapshot access there alone. |
| Ingestion role | `arn:aws:iam::677866966701:role/AwsMarketplaceAmiIngestion`. It trusts `assets.marketplace.amazonaws.com` and has the AWS managed policy `AWSMarketplaceAmiIngestion` attached. Created 2026-12-09. |
| OS user name | `ubuntu` |
| Scanning port | 22 |
| Delivery option | CloudFormation: `heyo-app-lb-host.cfn.yaml`, hosted in S3. `TemplateSources[].ParameterName` is `ImageId`; Marketplace no longer accepts AMI mappings for new versions. An architecture diagram (1560×878 PNG, in S3) is required. |
| Instance types | exactly the template's `InstanceType` list; default `c8i.large` |
| Regions | the regions in `ami-map.json` |

### Security group (as recommended to buyers)

| Port | Source | Why |
| --- | --- | --- |
| 80/tcp | `HttpCidr` (no default; the buyer chooses) | apps, the no-domain dashboard, ACME HTTP-01 |
| 443/tcp | `HttpCidr` | HTTPS once a domain is set |
| 22/tcp | `SshCidr` (closed by default) | optional; Session Manager needs no open port |

### Usage instructions

1. Launch with the CloudFormation option and choose a VPC and public subnet.
   Leave **Domain** empty to start on plain HTTP, or give a domain, an email,
   and optionally a Route 53 zone for HTTPS.
2. Wait for the stack and about 3 minutes of first boot. Open the
   **DashboardUrl** output and sign in as `heyo`. The password command is the
   **DashboardPassword** output.
3. Deploy an app: in the dashboard, or with
   `heyctl --context local apply -f app.json` on the host (the **Shell**
   output opens one).
4. Add HTTPS later: point `<domain>` and `*.<domain>` at the **PublicAddress**
   output and run `sudo heyo-set-domain --domain <domain> --acme-email <email>`.

If first boot fails, the instance's system log, and
`journalctl -u heyo-firstboot` on the host, say why. Launching outside the
template without nested virtualization fails with a `/dev/kvm is missing`
message.

## Pre-submission checklist (AMI policy)

- [ ] Snapshot unencrypted and AMI public (`publish-ami.sh` checks both).
- [ ] No password or root SSH login (`/etc/ssh/sshd_config.d/60-heyo.conf`),
      root password locked, no `authorized_keys`, no shell history.
- [ ] Packages current at build time (`apt-get upgrade` in the build).
- [ ] No credentials in the image or the template. The password is generated
      per stack in Secrets Manager.
- [ ] IMDSv2 required (image and launch template).
- [ ] Self-service AMI scan passes in the Marketplace Management Portal.
- [ ] **Risk check before the full listing:**
  - Confirm the portal offers C8i, C8i-flex, M8i, M8i-flex and R8i as product instance types.
  - Confirm a Marketplace-hosted template may set `CpuOptions.NestedVirtualization`.

  If either fails, fall back to `.metal` types plus CLI launch instructions.
- [ ] Limited visibility first: allowlist a second AWS account, subscribe,
      deploy the stack with defaults, then request public visibility.
