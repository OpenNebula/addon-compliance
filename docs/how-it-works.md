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
│  │ datastores        │    │  hooks/   one script per resource     │  │
│  │                   │──> │  lib/     HookCommon (shared steps)   │  │
│  │ a change fires an │    │           OntologyMapper              │  │
│  │ OpenNebula hook   │    │           (redacts secrets)           │  │
│  │                   │    │           ConfirmateClient            │  │
│  │                   │    │           TokenManager (OAuth2)       │  │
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

| **File** | **What it does** |
|---|---|
| `hooks/confirmate_*_evidence.rb` | One script per resource type. OpenNebula runs it when the resource changes |
| `lib/hook_common.rb` | Reads the configuration, decodes the resource XML from the hook and sets up the log |
| `lib/ontology_mapper.rb` | Converts the XML to a Confirmate ontology resource and removes passwords, tokens and 2FA secrets |
| `lib/token_manager.rb` | Gets an OAuth2 token with the client credentials flow |
| `lib/confirmate_client.rb` | Sends `POST /v1/evidence_store/evidence`, gets a new token on HTTP 401 and tries 3 times on other temporary errors |
| `templates/hook-*.tmpl` | The 14 hook definitions that `install.sh` registers with `onehook create` |

Refer to [Evidence Mapping](mapping.md) for every field the add-on sends and the
controls it supports.
