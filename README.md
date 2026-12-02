# OneCompliance Add-on

## Description

OneCompliance sends security evidence from an [OpenNebula](https://opennebula.io)
cloud to a compliance engine, so that the compliance status of the cloud is
checked each time a resource changes.

The first supported engine is [Confirmate](https://github.com/confirmate/confirmate)
from Fraunhofer AISEC, which checks the evidence against EUCS and CIS metrics.

The add-on runs as a set of OpenNebula hooks on the Front-end. It has no
service or daemon. A generic part reads the OpenNebula resources, and an
exporter sends the evidence to the engine. Refer to
[How It Works](docs/how-it-works.md) for the architecture.

## Development

To contribute bug patches or new features, you can use the GitHub Pull Request
model. It is assumed that code and documentation are contributed under the
Apache License 2.0.

Run the tests before you open a pull request:

```bash
for t in tests/test_*.rb; do ruby "$t"; done
```

More info:

* Support: best effort, from the [OpenNebula Community Forum](https://forum.opennebula.io)
* Issues Tracking: [GitHub issues](https://github.com/OpenNebula/addon-compliance/issues)

## Authors

* Pablo del Arco, [OpenNebula Systems](https://opennebula.io)

## Compatibility

* Tested with OpenNebula 7.4.
* Supported compliance engine: Confirmate.

## Requirements

* OpenNebula Front-end with the Ruby from the OpenNebula packages. The add-on
  uses only the Ruby standard library.
* A Confirmate Evidence Store, reachable from the Front-end.
* An OAuth2 client for the Evidence Store, for example a Keycloak service client.
* The ID of a Target of Evaluation (ToE) in Confirmate.

## Features

| OpenNebula resource | Evidence sent when |
|---|---|
| Virtual Machine, with its NICs and disks | The VM enters RUNNING or POWEROFF, or is terminated |
| NIC | A NIC or a security group is attached or detached |
| Image | The image becomes READY |
| Virtual Network | The network is created |
| User | The user is created or updated |
| Datastore | The datastore is created, updated or its permissions change |

The evidence covers disk encryption, public IPs, SSH and RDP exposure, backups,
log retention, MFA for administrators and public access to images and
datastores. Passwords, tokens and 2FA secrets are removed before the evidence
is sent. Refer to [Evidence Mapping](docs/mapping.md) for each field and control.

## Limitations

* Resources that exist before the installation are sent only after their next
  change.
* The add-on has no queue. If the Evidence Store doesn't answer after 3
  attempts, the evidence of that event is lost and the error is logged.

## Installation

Run these commands on the OpenNebula Front-end:

```bash
git clone https://github.com/OpenNebula/addon-compliance
cd addon-compliance
sudo ./install.sh
```

The installer copies the hook scripts to `/var/lib/one/remotes/hooks/`, the
configuration file to `/etc/one/confirmate-evidence.conf`, and registers
14 hooks. To remove the add-on, run `sudo ./uninstall.sh`.

## Configuration

Edit `/etc/one/confirmate-evidence.conf` with the values of your Confirmate
deployment:

```yaml
confirmate:
  endpoint: "https://<evidence-store-host>"
  auth:
    enabled: true
    token_url: "https://<keycloak-host>/realms/<realm>/protocol/openid-connect/token"
    client_id: "<client-id>"
    client_secret: "<client-secret>"

evidence:
  target_of_evaluation_id: "<toe-uuid>"
```

Then restrict access to the file, because it contains the client secret:

```bash
sudo chown oneadmin:oneadmin /etc/one/confirmate-evidence.conf
sudo chmod 640 /etc/one/confirmate-evidence.conf
```

Optional parameters:

| Parameter | Description |
|---|---|
| `engine` | Compliance engine (default `confirmate`, the only engine in this version) |
| `confirmate.tls.ca_file` | Extra CA bundle, added to the system CAs |
| `evidence.additional_target_of_evaluation_ids` | Other ToEs that receive a copy of all evidence |
| `evidence.default_region` | Region label of the resources (default `eu-south-1`) |
| `logging.level` | `debug`, `info`, `warn` or `error` (default `info`) |

## Usage

Check that the hooks are registered, then follow the log:

```bash
sudo -u oneadmin onehook list | grep -c hook-confirmate
sudo tail -f /var/log/one/confirmate-evidence.log
```

The first command returns `14`. When you create or change a resource, the log
shows `stored successfully (HTTP 200)`.

To test without a Confirmate deployment, refer to
[Local Confirmate](docs/local-confirmate.md). For errors, refer to
[Troubleshooting](docs/troubleshooting.md).

## Acknowledgments

<img src="https://upload.wikimedia.org/wikipedia/commons/b/b7/Flag_of_Europe.svg" alt="EU Flag" width="50" align="left" style="margin-right: 10px;">

This add-on has received funding from the European Union's Horizon Europe
research and innovation programme under grant agreement No. 101120688
([EMERALD](https://emerald-he.eu)).

## License

Apache License 2.0. Refer to [LICENSE](LICENSE).
