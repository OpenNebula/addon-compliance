# How It Works

The OneCompliance add-on runs on the OpenNebula Front-end. It has no service or
daemon. OpenNebula runs one hook script for each resource change, and the
script ends after it sends the evidence.

```text
┌──────────────────────────────────────────────────────────────────────┐
│  OpenNebula Front-end                                                │
│                                                                      │
│  ┌───────────────────┐    ┌───────────────────────────────────────┐  │
│  │ VMs, NICs, images │    │ OneCompliance add-on                  │  │
│  │ networks, users,  │    │                                       │  │
│  │ datastores        │    │ Generic part                          │  │
│  │                   │──> │   hooks/  one script per resource     │  │
│  │ a change fires an │    │   HookCommon, OpenNebulaReader        │  │
│  │ OpenNebula hook   │    │                 │                     │  │
│  │                   │    │                 ▼                     │  │
│  │                   │    │ Confirmate exporter                   │  │
│  │                   │    │   ConfirmateExporter, OntologyMapper  │  │
│  │                   │    │   ConfirmateClient, TokenManager      │  │
│  └───────────────────┘    └───────────────────────────────────────┘  │
└──────────────────────────────────────────────────────────────────────┘
                                   │
                                   │  POST /v1/evidence_store/evidence
                                   │  HTTPS + OAuth2 token (for example Keycloak)
                                   ▼
┌──────────────────────────────────────────────────────────────────────┐
│  Confirmate (Fraunhofer AISEC)                                       │
│                                                                      │
│  ┌──────────────┐     ┌──────────────────┐     ┌──────────────────┐  │
│  │  Evidence    │     │  Assessment      │     │  Orchestrator    │  │
│  │  Store       │ ──> │  (Rego metrics)  │ ──> │  (results)       │  │
│  └──────────────┘     └──────────────────┘     └──────────────────┘  │
└──────────────────────────────────────────────────────────────────────┘
                                   │
                                   │  assessment results
                                   ▼
                       ┌────────────────────────┐
                       │  Confirmate UI         │
                       │  compliance dashboard  │
                       └────────────────────────┘
```

## Code Modules

The add-on has two parts. The generic part reads OpenNebula and doesn't know
any compliance engine. The exporter builds and sends the evidence in the format
of one engine. Confirmate is the only exporter in this version.

| **Part** | **File** | **What it does** |
|---|---|---|
| Generic | `hooks/confirmate_*_evidence.rb` | One script per resource type. OpenNebula runs it when the resource changes, and it passes the resource XML to the exporter |
| Generic | `lib/hook_common.rb` | Reads the configuration, decodes the hook payload, sets up the log and creates the exporter set in `engine:` |
| Generic | `lib/opennebula_reader.rb` | Reads security facts from the OpenNebula XML: public IPs, disk encryption, backups, log retention, security group rules. Removes passwords, tokens and 2FA secrets from the raw XML |
| Confirmate | `lib/confirmate_exporter.rb` | One method per event (`vm`, `nic`, `image`, `network`, `user`, `datastore`) that builds and sends the evidence |
| Confirmate | `lib/ontology_mapper.rb` | Builds the Confirmate ontology resource and the evidence envelope (ToE, tool, evidence id) |
| Confirmate | `lib/confirmate_client.rb` | Sends `POST /v1/evidence_store/evidence`, gets a new token on HTTP 401 and tries 3 times on other temporary errors |
| Confirmate | `lib/token_manager.rb` | Gets an OAuth2 token with the client credentials flow |
| Generic | `templates/hook-*.tmpl` | The 14 hook definitions that `install.sh` registers with `onehook create` |

## Add a Compliance Engine

1. Write `lib/<engine>_exporter.rb` with the same six methods as
   `ConfirmateExporter`. Use `OpenNebulaReader` to read the facts.
2. Add the engine to `HookCommon.create_exporter`.
3. Set `engine: "<engine>"` in `/etc/one/confirmate-evidence.conf`.

The hooks don't change. The hook script names start with `confirmate_` because
the registered hooks point to them, so the names stay.

Refer to [Evidence Mapping](mapping.md) for every field the add-on sends and the
controls it supports.
