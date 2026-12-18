# AAuth in ZeroID

ZeroID plays two [AAuth](https://aauth.dev) roles. Each is off by default and turned on by itself.

- [Agent Provider](agent-provider.md) (`aauth.agent_provider`): turns a workload's platform identity token into an AAuth agent token bound to a key the workload holds, and bridges it to OAuth for OAuth-only resources.
- [Person Server](person-server.md) (`aauth.person_server`): acts for people toward agents. It issues person tokens once an agent's person approves, through your product's consent page or notifier, for agents of the co-hosted Agent Provider and of remote ones a tenant trusts. Auth tokens are still to come.

The two roles can share one host. They are told apart by their metadata documents, and each signs with its own key.

For hands-on walkthroughs, see the [Agent Provider example](../../examples/aauth/agent-provider/README.md) and the [Person Server example](../../examples/aauth/person-server/README.md).
