# OneCompliance Add-on for OpenNebula

## Description

OneCompliance is a community add-on for continuous security compliance in
[OpenNebula](https://opennebula.io). It collects security evidence from the
OpenNebula cloud each time a resource changes, and sends it to an external
compliance engine.

The first integration is [Confirmate](https://github.com/confirmate/confirmate),
the compliance engine of Fraunhofer AISEC. Confirmate checks the evidence
against EUCS and CIS metrics.

How it works:

1. A VM, NIC, security group of a NIC, image, network, user or datastore changes in OpenNebula.
2. An OpenNebula hook runs the add-on on the Front-end.
3. The add-on converts the resource to evidence and removes passwords, tokens and 2FA secrets.
4. The add-on sends the evidence to the Confirmate Evidence Store, with an OAuth2 token.

Refer to [How It Works](docs/how-it-works.md) for the diagram and the code modules.

## Development

To contribute bug patches or new features, you can use the GitHub Pull Request
model. It is assumed that code and documentation are contributed under the
Apache License 2.0.

Run the tests before you open a pull request:

```bash
ruby tests/test_ontology_mapper.rb
ruby tests/test_token_manager.rb
ruby tests/test_confirmate_client.rb
ruby tests/smoke.rb   # end-to-end POST, skipped if no Confirmate is reachable
```

## Authors

* Pablo del Arco, [OpenNebula Systems](https://opennebula.io)

## Compatibility

* Tested with OpenNebula 7.4.

## Requirements

### OpenNebula Front-end

* Ruby from the OpenNebula packages. The add-on uses only the Ruby standard library.
* Network access to the Confirmate Evidence Store and to the OAuth2 token endpoint.

### Confirmate

* The URL of a Confirmate Evidence Store.
* An OAuth2 client for it, for example a Keycloak service client.
* The ID of a Target of Evaluation (ToE) in Confirmate.

To test without a real deployment, start a local Confirmate first with
[docs/local-confirmate.md](docs/local-confirmate.md).

## Features

| OpenNebula event | Evidence sent |
|---|---|
| VM enters RUNNING or POWEROFF, or is terminated | VirtualMachine, one NetworkInterface per NIC, one BlockStorage per disk |
| NIC attached or detached, or a security group attached to or detached from a NIC | One NetworkInterface per NIC, and the VirtualMachine again |
| Image becomes READY | VMImage |
| Virtual network created | VirtualNetwork |
| User created or updated | Identity |
| Datastore created, updated or permissions changed | ObjectStorage |

The evidence covers disk encryption, public IPs, SSH and RDP exposure in
security groups, backups, log retention, MFA for administrators and public
access to images and datastores.
[docs/mapping.md](docs/mapping.md) lists every field and the controls it
supports.

## Limitations

* Hooks react to changes. A resource that exists before the installation is sent
  only when it changes state for the first time.
* The add-on doesn't keep a queue. If the Evidence Store doesn't answer after
  3 attempts, the evidence of that event is lost and the error is in the log.

## Support Status

| Item | Status |
|---|---|
| Type | Community add-on |
| OpenNebula versions | Tested with OpenNebula 7.4 |
| Compliance engines | Confirmate only, in this version |
| Support | Best effort, from the community |
| Bugs and requests | [GitHub issues](https://github.com/OpenNebula/addon-compliance/issues) |
| Known limits | Refer to [Limitations](#limitations) |

## Installation

```bash
git clone https://github.com/OpenNebula/addon-compliance
cd addon-compliance
sudo ./install.sh
```

The installer copies the scripts to `/var/lib/one/remotes/hooks/`, the
configuration to `/etc/one/confirmate-evidence.conf`, and registers 14 hooks.

`sudo ./uninstall.sh` removes the hooks and scripts and asks before it deletes
the configuration.

## Configuration

Edit `/etc/one/confirmate-evidence.conf`. Ask the operator of the Confirmate
deployment for an OAuth2 service client.

```yaml
confirmate:
  endpoint: "https://<evidence-store-host>"
  auth:
    enabled: true
    token_url: "https://<keycloak-host>/realms/<realm>/protocol/openid-connect/token"
    client_id: "<service-client-id>"
    client_secret: "<service-client-secret>"

evidence:
  target_of_evaluation_id: "<ToE UUID from Confirmate>"
```

```bash
sudo chown oneadmin:oneadmin /etc/one/confirmate-evidence.conf
sudo chmod 640 /etc/one/confirmate-evidence.conf
```

| Parameter | Description | Default |
|---|---|---|
| `confirmate.endpoint` | Evidence Store URL | `http://localhost:8080` |
| `confirmate.auth.enabled` | Send a bearer token | `false` |
| `confirmate.auth.token_url` | OAuth2 token endpoint | `http://localhost:8080/v1/auth/token` |
| `confirmate.auth.client_id`, `client_secret` | OAuth2 client | `confirmate`, `confirmate` |
| `confirmate.tls.ca_file` | Extra CA bundle, added to the system roots | empty |
| `evidence.target_of_evaluation_id` | ToE UUID (required) | all-zeros placeholder |
| `evidence.additional_target_of_evaluation_ids` | Other ToEs that receive a copy of every evidence | empty |
| `evidence.tool_id` | Tool name sent with every evidence | `opennebula-addon-confirmate-evidence` |
| `evidence.default_region` | Region label | `eu-south-1` |
| `evidence.logrotate_path` | Logrotate file used to report log retention | `/etc/logrotate.d/opennebula` |
| `logging.level`, `logging.file` | Add-on log | `info`, `/var/log/one/confirmate-evidence.log` |

The add-on doesn't start if `target_of_evaluation_id` is missing or is not a
UUID.

## Usage

Check that the 14 hooks are registered and follow the log:

```bash
sudo -u oneadmin onehook list | grep -c hook-confirmate   # expect 14
sudo tail -f /var/log/one/confirmate-evidence.log
```

Create or change any resource, for example a test Virtual Network. The log
shows `Evidence ... stored successfully (HTTP 200)` when the evidence reaches
Confirmate.

### Troubleshooting

| Symptom | Cause and fix |
|---|---|
| `HTTP 401` in the add-on log | Wrong `client_id` or `client_secret`, or `auth.enabled` doesn't match the server |
| `HTTP 400` with a validation message | `target_of_evaluation_id` is not a real ToE. Copy it from Confirmate |
| Fewer than 14 hooks registered | Register the templates by hand, as shown in [docs/troubleshooting.md](docs/troubleshooting.md) |

[docs/troubleshooting.md](docs/troubleshooting.md) covers the other cases.

## Acknowledgments

<img src="https://upload.wikimedia.org/wikipedia/commons/b/b7/Flag_of_Europe.svg" alt="EU Flag" width="50" align="left" style="margin-right: 10px;">

This project has received funding from the European Union's Horizon
Europe research and innovation programme under grant agreement No.
**101120688** ([EMERALD](https://emerald-he.eu)).

**Partners:** [Fraunhofer AISEC](https://www.aisec.fraunhofer.de/) (Confirmate) · [OpenNebula Systems](https://opennebula.io) (OpenNebula and this add-on) · [CaixaBank](https://www.caixabank.com) (Pilot 4 validation)

## License

Apache License 2.0. See [LICENSE](LICENSE).
