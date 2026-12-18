import type { Heyctl } from "./client.js";

export interface PrivateNetworkRule {
  direction: "ingress" | "egress";
  protocol: "tcp" | "udp" | "icmp";
  peer_group: string;
  port?: number;
}
export interface PrivateNetworkGroup { id: string; rules: PrivateNetworkRule[] }
export interface PrivateNetworkSelection { network: string; groups: string[] }
export interface PrivateNetworkSpec { id: string; subnet: string; groups: PrivateNetworkGroup[] }
export interface PrivateNetwork extends PrivateNetworkSpec {
  revision: number;
  status: "ready" | "pending" | "deleting";
  members: { sandbox: string; ip: string; groups: string[] }[];
}

/** Namespace reads require view; changes require admin. No host controls. */
export class PrivateNetworksClient {
  constructor(private readonly client: Heyctl, readonly namespace: string) {}
  private path(id?: string): string {
    return `/namespaces/${encodeURIComponent(this.namespace)}/private-networks${id === undefined ? "" : `/${encodeURIComponent(id)}`}`;
  }
  list(): Promise<PrivateNetwork[]> {
    return this.client.request("GET", this.path(), { kind: "namespace", name: this.namespace });
  }
  get(id: string): Promise<PrivateNetwork> {
    return this.client.request("GET", this.path(id), { kind: "namespace", name: this.namespace });
  }
  create(spec: PrivateNetworkSpec): Promise<PrivateNetwork> {
    return this.client.request("POST", this.path(), { body: spec, kind: "namespace", name: this.namespace });
  }
  update(id: string, revision: number, groups: PrivateNetworkGroup[]): Promise<PrivateNetwork> {
    return this.client.request("PUT", this.path(id), { body: { revision, groups }, kind: "namespace", name: this.namespace });
  }
  delete(id: string, revision: number): Promise<{ deleted: true }> {
    return this.client.request("DELETE", `${this.path(id)}?revision=${encodeURIComponent(revision)}`, { kind: "namespace", name: this.namespace });
  }
  reconcile(id: string): Promise<PrivateNetwork | { deleted: true }> {
    return this.client.request("POST", `${this.path(id)}/reconcile`, { kind: "namespace", name: this.namespace });
  }
}
