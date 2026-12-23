# AAuth with ZeroID

[AAuth](https://aauth.dev) is an open standard for agents: who an agent is,
whom it acts for, and what that person allowed it to do. ZeroID plays two
AAuth roles, and each has an example you can run on your machine in a few
minutes.

| Example | ZeroID's role | What you'll see |
| --- | --- | --- |
| [**Agent Provider**](agent-provider/README.md) | Gives agents an identity | A workload with no secret proves who it is to an AAuth API and to an OAuth-only MCP server. A stolen platform token is useless. |
| [**Person Server**](person-server/README.md) | Asks the person, and vouches for them | In a console, you are alice: approve or deny what agents ask to do for you, and watch every call and token as a trace or a ladder diagram. |

Start with the Agent Provider to see secretless agent identity, then the
Person Server to see agents act for a person with their consent. Both run the
same ZeroID, configured as in [`compose.infra.yml`](compose.infra.yml).

## Verify against the AAuth reference implementation

If you have Go 1.27 and Docker, you can run the interop tests. They point
[aauth-go](https://github.com/aauth-dev/aauth-go)'s own clients, resources and
Agent Provider at ZeroID, in one process:

```bash
cd examples/aauth
GOWORK=off go test ./interop -v
```
