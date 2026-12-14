# Agents that act for a person, with their consent

An agent booking your meetings, updating your CRM or reading your inbox acts
**for you**. The API on the other end needs to know two things: which person
the agent acts for, and that the person agreed to exactly this. Today that
usually means handing the agent your password, a broad OAuth grant, or an
API key with far more reach than the task needs.

ZeroID's **AAuth Person Server** gives every API a better answer. When an API
needs the person, ZeroID asks them, in your product, about exactly what the
API asked for. It then vouches for them to that one API, for that one
permission, bound to that one agent's key.

This example runs it all on your machine. You play **alice**, a person with
agents working for her. A console shows the requests waiting on her beside a
live trace and a ladder diagram of every call and token.

## Why it matters

- **A person in the loop, by design.** An agent acts for alice only after she
  says yes, and only at the API she said yes to.
- **Least privilege, enforced.** The API names the permission it needs
  (`crm:read`), and alice grants exactly that. The agent can't use it for
  anything else, and can't edit its token to claim more.
- **No consent fatigue.** alice's answers are remembered, yes and no alike,
  so she isn't asked again for what she has already decided.
- **Privacy across APIs.** Each API sees alice by an identifier only it
  gets, so two services can't match their records of her.
- **Stolen tokens are useless.** Every token is bound to the agent's key. A
  copy, on its own, gets an attacker nothing.
- **One switch to stop an agent.** Revoking an agent revokes everything it
  was issued, wherever it went.
- **Agents from anywhere.** Agents from other trusted AAuth providers get the
  same consent flow, with no per-vendor integration.
- **Built on an open standard.** [AAuth](https://aauth.dev). The agents in
  this demo use [aauth-go](https://github.com/aauth-dev/aauth-go), the AAuth
  reference implementation, so ZeroID is exercised by independent code.

## How it works

```text
   agent                     API                       ZeroID                    alice
     │   call                 │                      Person Server              (your product)
     │──────────────────────▶ │                          │                          │
     │   401: who do you act  │                          │                          │
     │   for? (or: I need     │                          │                          │
     │   crm:read, signed)    │                          │                          │
     │◀────────────────────── │                          │                          │
     │   ask for a token ─────────────────────────────▶  │   "planner wants         │
     │                        │                          │    crm:read at the CRM"  │
     │                        │                          │─────────────────────────▶│
     │                        │                          │   approve ◀──────────────│
     │   person token or auth token (for that API, that scope, this agent's key)  │
     │◀────────────────────────────────────────────────  │                          │
     │   call again, with it  │                          │                          │
     │──────────────────────▶ │  verifies it itself      │                          │
```

There are two kinds of token:

- A **person token** says who the agent acts for, at one API. The API gets
  alice's identifier there, nothing more.
- An **auth token** grants a permission the API asked for, such as
  `crm:read`. The API names the permission in a request it signs, so the
  agent can't ask for more than the API needs, and alice sees exactly what
  she grants.

ZeroID never shows a consent page itself. Your product does, after signing
alice in through your own identity provider, and tells ZeroID her decision.
The console in this demo stands in for your product.

## Try it in two minutes

You need Docker. Then:

```bash
git clone https://github.com/highflame-ai/zeroid
cd zeroid/examples/aauth/person-server
docker compose up --build -d console
```

Open **http://localhost:8090**.

On the left, under **Use cases**, pick one to see what it shows and why it
matters, then press **Run**. When an agent needs alice, a request appears
under **alice's approvals**: approve or deny it as she would. The right side
shows what happens, as a **Trace** of every call and token, or as a
**Ladder** diagram of who talks to whom. **New session** starts over with
fresh agents and nothing remembered.

## The use cases

### Who the agent is

**1. Secretless agent identity.** The agent, planner, starts with only what
its Kubernetes cluster gives it. ZeroID's Agent Provider turns that into an
AAuth identity bound to a key that never leaves the pod. An AAuth API trusts
it with no API key, and an OAuth-only MCP server accepts it through ZeroID's
bridge. (The [Agent Provider example](../agent-provider/README.md) goes deeper.)

### Who it acts for

**2. Acting for alice, with her consent.** An API asks whom planner acts for.
ZeroID asks alice, showing what the API asked for apart from the agent's own
explanation. Once she approves, planner gets a person token for that API
alone, and the API sees alice by an identifier only it gets.
*Your part: approve.*

**3. Least privilege, enforced.** The CRM asks for `crm:read`. alice approves
that scope alone, and planner reads her contacts. Then planner tries to write
with that token, and the CRM refuses. It edits its own token to claim
`crm:write`, and the CRM refuses again, because ZeroID's signature no longer
matches. *Your part: approve `crm:read`.*

**4. alice stays in control.** planner asks for `crm:write`. alice says no,
and planner is refused. It asks again, and is refused at once: her answer is
remembered, and she isn't bothered twice. *Your part: deny.*

### Security

**5. Stolen tokens are useless.** An attacker copies planner's token and
replays it with their own key. The API refuses: the token is bound to
planner's key.

**6. One switch to cut an agent off.** The deployer revokes planner. Every
token issued under it is revoked with it, the MCP server refuses it at once,
and ZeroID issues it nothing more.

### Ecosystem

**7. Agents from other providers.** helper comes from a partner's Agent
Provider, which alice's organization trusts. ZeroID verifies it like any
agent and adopts it on its first call, owned by alice, as the trust
configuration says. It asks alice like any agent, and once she approves, the
API sees the same alice as before. *Your part: approve.*

## What's running

| Service | Role |
| --- | --- |
| `zeroid` | ZeroID, as the AAuth Agent Provider and Person Server, at `https://auth.zeroid.test` |
| `console` | The demo console at `http://localhost:8090`: alice's product, both agents, and the partner's Agent Provider |
| `demo-resource` | The APIs at `https://resource.zeroid.test`: a profile API that needs the person, a CRM (`crm:read`, `crm:write`) and an OAuth-only MCP tool |
| `demo-setup` | Configures ZeroID once through its admin API |
| `mockidp` | Stands in for the Kubernetes cluster that vouches for planner |
| `caddy` | TLS for the demo hosts |
| `postgres` | ZeroID's database |

## Taking it further

In your own deployment:

- **Your product shows the requests.** It signs the person in through your
  identity provider, looks the request up (by the code the agent shows them,
  or as soon as ZeroID tells it through the consent notifier), and posts
  their decision to ZeroID's decision API.
- **Policies set the defaults.** A credential policy decides which agents may
  ask a person at all, how long an approval is remembered, and which scopes
  are granted with no prompt.
- **Keep the admin API private.** The demo console calls it directly from
  your machine; your product would call it from its backend.

The [Person Server reference](../../../docs/aauth/person-server.md) covers the
configuration, the decision API and every token in detail.
