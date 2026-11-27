# Blocking IOCs on FortiGate and Check Point

Two connectors push IP addresses, networks and domains from SOAR alerts to firewalls:
`fortigate` (FortiOS 7.4 / 7.6 REST API) and `checkpoint` (Management API, R81.20 / R82). Both follow one
model, so every firewall looks the same and SOAR can tell by name whether it is set up.

## 1. The model

| Object | FortiGate | Check Point |
|---|---|---|
| one object per IOC | address `SOAR-IOC-<ioc>` (FQDN type for domains, `address6` for IPv6) | host / network `SOAR-IOC-<ioc>`; domain: dns-domain `.<domain>` |
| the blocklist group | `SOAR-Blocklist` (IPv4 + FQDN) and `SOAR-Blocklist-v6`, filled through shard groups `SOAR-Blocklist-01`, `-02`, ... | `SOAR-Blocklist` |
| inbound rule | policy `SOAR-Blocklist-In`: source = the groups, deny, log, `match-vip` on | rule `SOAR-Blocklist-In`: source = the group, Drop, Log |
| outbound rule | policy `SOAR-Blocklist-Out`: destination = the groups | rule `SOAR-Blocklist-Out`: destination = the group |
| change takes effect | at once | after **publish** and **install policy** |

`<firewall>.blocklist.block` looks the group and rules up by these names. When they exist it only adds the IOCs;
when something is missing it creates it first (`ensure: true`, the default). Every name is a connection setting
(`group_name`, `policy_name` / `rule_name`, `object_prefix`) with the defaults above, so leave them alone unless
a firewall already uses those names.

What changed from "put IOCs in a group behind a block policy":

* **Rule order.** A deny rule added at the end of a policy never matches: the allow rules above it win. Setup puts
  new rules at the top (`policy_position` / `rule_position`); later runs do not move rules you have moved.
* **Check Point needs publish + install.** Objects and group changes live in a Management API session until they
  are published, and gateways enforce them only after a policy install. The block action publishes; the workflow's
  second step installs (section 3). FortiOS applies changes at once.
* **Port forwards (FortiGate).** A deny policy whose destination is `all` does not match traffic to a VIP unless
  `match-vip` is enabled; the `-In` policy sets it.
* **Group size (FortiGate).** Address groups have a per-model member limit. IOCs go into shard groups of
  `group_capacity` (500) members inside the parent group the policies use; a full shard starts the next one, so the
  policies never change.
* **Not blocking yourself.** Private, shared carrier (CGNAT `100.64.0.0/10`), loopback, link-local, documentation,
  multicast and reserved addresses (and any network overlapping them), networks broader than /24 (IPv4) or /48
  (IPv6), and anything in the connection's `never_block` list are skipped and listed in the step output. A
  domain that is a parent of a `never_block` name is skipped too. An IPv4 address logged as IPv6
  (`::ffff:a.b.c.d`) is blocked as the IPv4 address. The IPv4 address inside a NAT64, 6to4 or Teredo address
  goes through the same checks. URLs, hashes and e-mail addresses are skipped too: a firewall address cannot express them, and
  turning a URL into its domain would block the whole site. Put your public ranges, DNS resolvers and partners in
  `never_block`.
* **Removal.** `<firewall>.blocklist.unblock` takes IOCs off the group and deletes the objects SOAR created (an
  object still used elsewhere is kept). Nothing expires on its own yet.

## 2. FortiGate

### 2.1 API access [FortiGate]

1. *System > Admin Profiles > Create New*: `soar-blocklist`, **Read/Write** for *Firewall > Address* and
   *Firewall > Policy*, everything else None.
2. *System > Administrators > Create New > REST API Admin*: user `soar`, profile `soar-blocklist`, **Trusted Hosts**
   = the SOAR host (`10.10.192.198/32`), no PKI group. Copy the token shown once.
3. Multi-VDOM: give the admin the VDOM and set `vdom` in the connection.

Check from the SOAR host:

```bash
read -rs FGT_TOKEN
curl -sk -H "Authorization: Bearer $FGT_TOKEN" "https://<fortigate>/api/v2/monitor/system/status?vdom=root" | jq '{version, status}'
```

### 2.2 Connect SOAR [SOAR host]

Use the `api` helper from `docs/wazuh-iris-guide.md` (section 1), or the UI: *Secrets > New secret*, then
*Connections > New connection*.

```bash
api PUT /secrets/fortigate_api_key -d "{\"value\":\"$FGT_TOKEN\",\"scope\":\"fortigate\"}" | jq '{name, scope}'
unset FGT_TOKEN
CID=$(api POST /connections -d '{
  "connector_id": "fortigate", "name": "fortigate", "auth_type": "bearer",
  "secret_refs": {"api_key": "fortigate_api_key"},
  "config": {"base_url": "https://<fortigate>", "vdom": "root", "verify_tls": false,
             "wan_interfaces": ["any"], "lan_interfaces": ["any"],
             "never_block": ["<your public range>/24", "8.8.8.8"]}
}' | jq -r .id); echo $CID
api POST /connections/$CID/test | jq '{ok, error, output}'
```

`verify_tls: false` only while the firewall presents its factory certificate; otherwise give `ca_pem`.
`wan_interfaces` / `lan_interfaces` default to `any`; name the real interfaces (for example `["wan1"]` and
`["internal"]`) to keep the rules narrow.

## 3. Check Point

### 3.1 API access [SmartConsole]

1. *Manage & Settings > Blades > Management API > Advanced Settings*: accept API calls from **All IP addresses
   that can be used for GUI clients** (or all addresses); publish, then on the management server run
   `api restart`.
2. *Manage & Settings > Permissions & Administrators > Administrators > New*: `soar`, authentication **API Key**
   (generate and copy it), a permission profile that can edit network objects and the access policy and install
   policy. Publish.
3. Note the policy package (default `Standard`), its access layer (default `Network`) and the gateways to install on.

Check from the SOAR host:

```bash
read -rs CP_KEY
curl -sk -X POST https://<mgmt>/web_api/login -H 'Content-Type: application/json' \
  -d "{\"api-key\":\"$CP_KEY\",\"read-only\":true}" | jq '{logged_in: (.sid != null), version: .["api-server-version"], message}'
```

### 3.2 Connect SOAR [SOAR host]

```bash
api PUT /secrets/checkpoint_api_key -d "{\"value\":\"$CP_KEY\",\"scope\":\"checkpoint\"}" | jq '{name, scope}'
unset CP_KEY
CID=$(api POST /connections -d '{
  "connector_id": "checkpoint", "name": "checkpoint", "auth_type": "api_key",
  "secret_refs": {"api_key": "checkpoint_api_key"},
  "config": {"base_url": "https://<mgmt>", "verify_tls": false,
             "layer": "Network", "policy_package": "Standard", "install_targets": ["<gateway>"],
             "never_block": ["<your public range>/24"]}
}' | jq -r .id); echo $CID
api POST /connections/$CID/test | jq '{ok, error, output}'
```

Password login instead of an API key: `"username": "soar"` in `config` and
`"secret_refs": {"password": "<secret name>"}`. Multi-Domain: `"domain": "<domain name>"`.
Smart-1 Cloud: `"web_api_path": "/<context>/web_api"`.

## 4. The workflows

| File | Steps |
|---|---|
| `examples/workflows/checkpoint_block_iocs.yaml` | `block` (ensure group + rules, add IOCs, publish) then `install` (install policy, wait); `install` is skipped when nothing changed |
| `examples/workflows/fortigate_block_iocs.yaml` | `block` (ensure groups + policies, add IOCs) |

Both start on alerts of severity 4 or higher that carry an `ip` observable with role `source` (Wazuh `srcip`) and
block those addresses; set the input `block_domains` to `true` to also block `domain` observables. Adjust the
trigger `match` before publishing: automatic blocking is only as good as the alerts that trigger it.

```bash
for f in checkpoint_block_iocs fortigate_block_iocs; do
runner/python/.venv/bin/python - examples/workflows/$f.yaml $f > /tmp/wf.json <<'EOF'
import json, sys, yaml
print(json.dumps({"name": sys.argv[2].replace("_", "-"), "definition": yaml.safe_load(open(sys.argv[1]))}))
EOF
WF=$(api POST /workflows --data-binary @/tmp/wf.json | jq -r .id)
api POST /workflows/$WF/publish | jq -r .status
done
```

Import only the one for the firewall you have: a workflow whose connector has no connection fails at its first step.

## 5. Check and operate

Run these from *Workflows > Test run* in a scratch workflow, or with `POST /workflows/{id}/run`:

| Action | Use |
|---|---|
| `<fw>.blocklist.status` | is everything there: groups, rules / policies (FortiGate: position), member count |
| `<fw>.blocklist.setup` | create what is missing now (Check Point: publishes, does not install) |
| `<fw>.blocklist.block` | `{"iocs": ["1.2.3.4", {"type": "domain", "value": "evil.example"}]}`; dry run reports what it would do with no writes |
| `<fw>.blocklist.unblock` | the same `iocs`; Check Point: run `checkpoint.policy.install` after it |
| `<fw>.blocklist.list` | the blocked objects with their comments (`SOAR <time> <reason>`) |
| `checkpoint.policy.install` | install the package (`policy_package`, `targets` override the connection) |

Errors you may see:

| Code | Meaning |
|---|---|
| `auth` | wrong token / key, the admin profile lacks a permission, or the SOAR host is not a trusted host |
| `not_ready` | `ensure: false` and the group or rules are missing |
| `locked` (Check Point) | another session holds the group or layer; retried |
| `busy` (Check Point) | another publish or install is running; retried |
| `install_failed` | the gateway refused the policy; SmartConsole *Tasks* has the details |
| `fortigate_error` | FortiOS refused a value (error code in the message) |

## 6. Verify against your build

Built and tested against fake FortiOS and Management API servers (`runner/python/tests/test_firewalls.py`), not a
live firewall. Before relying on it, check on yours:

* FortiOS: the address-group member sub-table (`POST /api/v2/cmdb/firewall/addrgrp/<group>/member`); on a 404/405
  the connector rewrites the member list instead, which is not safe against two runs at the same moment.
* FortiOS: a deny policy with `srcintf`/`dstintf` `any` is accepted on your model; otherwise set the interfaces.
* Check Point: `dns-domain` objects as group members on your version, and the `rule_position` you want (the very
  top of the layer may sit above rules you want first; use `{"top": "<section name>"}`).
