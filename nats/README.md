# A NATS cluster beside app-lb

NATS servers with JetStream on three hosts that run app-lb. A stream with three
replicas keeps accepting and delivering messages while any one host is down.
Clients connect to one TLS name, each with its own `.creds` file.

Nothing here deploys itself, and nothing here describes a particular
installation: names, addresses, accounts and users come from a cluster file you
keep outside this repository.

| File | What it is |
| --- | --- |
| `cluster.example` | The cluster file to copy and fill in |
| `nats-server.conf` | The server config, the same on every node |
| `mint.sh` | Makes the keys, the `.creds` files and the route certificates. Run by the operator |
| `install.sh` | Prepares one host: user, pinned server binary, config, units. Starts nothing |
| `copy-cert.sh`, `nats-fleet-cert.*` | Keep the broker's certificate the same as app-lb's |
| `nats-fleet.service` | The server |
| `queue-route.json` | A deployment that makes app-lb order the certificate |
| `test_cluster.py` | Runs all of it as three local containers |

## Access

- **Accounts are walls.** A user sees only its own account's subjects and
  streams. Give unrelated services separate accounts.
- **Limit what only reports.** A user with `pub=` and `sub=` can do nothing
  else. One allowed to subscribe to `_INBOX.>` can observe replies to other
  clients in its account; a private inbox prefix in that client avoids it.
- `mint.sh` also makes `admin`, which reads server events and no application data.
- **4222** needs TLS and a credential. **6222**, the route port, needs a
  certificate from the cluster's own CA in both directions. Both can face the
  internet. The monitor is loopback only.

The broker binds the node's address, not every interface, so it can run beside
another NATS that listens on loopback. Set `monitor` if 8222 is taken.

## Standing it up

**1. Make the credentials.** The operator does this on their own machine, not on
a cluster host or in a recorded session. It needs `openssl`, and `nsc` or Docker.

```sh
cp nats/cluster.example ~/queue.cluster      # then fill it in
./nats/mint.sh ~/queue.cluster ~/queue-keys  # a new directory, outside any git checkout
```

Back up `~/queue-keys/keys` and `~/queue-keys/route-ca` offline: they are needed
to add or revoke a user. Neither ever goes on a server.

**2. Give each host its files**, over a channel that does not record contents.
For node `a`:

```sh
tar -C ~/queue-keys/hosts/a -cf - . |
  ssh root@a.example.com 'umask 077; mkdir -p /etc/nats-fleet && tar --no-same-owner -C /etc/nats-fleet -xf -'
```

**3. Point the client name at the hosts**, with an A record for every node.
Members do not advertise their addresses, so this name is the only way a client
finds another node.

**4. Get the certificate.** Put your names in a copy of `queue-route.json`,
register it once, and wait for the certificate to reach every host. Its requests
are redirected; the upstream is never used.

```sh
heyctl apply -f queue-route.json
ls /var/lib/app-lb/acme/certs/    # on each host: <host>.crt.pem and <host>.key.pem
```

**5. Install**, with this directory copied to each host:

```sh
sudo ./nats/install.sh a
```

It refuses a host that does not hold the node's address, lacks a file from step 2
or has no certificate yet, and checks the config with the server itself.

**6. Start every node**, close together, since one alone has no quorum:

```sh
sudo systemctl enable --now nats-fleet
```

**7. Check it.** On each host, with your `monitor` port:

```sh
curl -s 127.0.0.1:8222/healthz
curl -s '127.0.0.1:8222/jsz?raft=true' | jq .meta_cluster   # cluster_size 3, a leader
```

Then, from another machine, create a stream with three replicas, publish to it
with one node stopped, and delete it. Only after that configure a client.

## Connecting clients

One at a time. app-lb takes `APP_LB_NATS_URL`, `APP_LB_NATS_CREDS` and
`APP_LB_NATS_REPLICAS=3`; ci takes `CI_NATS_URL`, `CI_NATS_CREDS` and
`CI_NATS_REPLICAS=3`. A stream that exists with fewer replicas is raised, never
lowered.

A client that moves from another broker leaves its messages behind: stop its
publishers and let its queue drain first.

## Running it

- **Restart or upgrade** one node at a time: `systemctl restart nats-fleet`, then
  wait until `jsz?raft=true` on the leader shows both followers `current`. Two
  nodes down stops every stream. To upgrade, change `VERSION` and `SHA256` in
  `install.sh`, rerun it, then restart.
- **Certificate renewal** needs nothing: app-lb renews, `nats-fleet-cert.path`
  copies the pair and reloads the server, and a daily timer repeats the check.
- **Revoke a credential**: `nsc --all-dirs ~/queue-keys/keys revocations add-user
  --account CI --name ci`, regenerate with `nsc --all-dirs ~/queue-keys/keys
  generate config --mem-resolver --sys-account SYS`, install the result as
  `accounts.conf` on every node, and `systemctl reload nats-fleet`.
- **Route certificates** last five years. `./nats/mint.sh routes ~/queue-keys`
  makes new ones from the same CA.
- **Undo**: remove the clients' settings, then `systemctl disable --now
  nats-fleet nats-fleet-cert.path nats-fleet-cert.timer`. The store stays in
  `/var/lib/nats-fleet`.

## Testing a change

```sh
python3 nats/test_cluster.py -v
```

Needs Docker and `openssl`; it makes its own throwaway keys and takes about a
minute.
