# AAuth in ZeroID

ZeroID plays two [AAuth](https://aauth.dev) roles. Each is off by default and turned on by itself.

- [Agent Provider](agent-provider.md) (`aauth.agent_provider`): turns a workload's platform identity token into an AAuth agent token bound to a key the workload holds, and bridges it to OAuth for OAuth-only resources.
- [Person Server](person-server.md) (`aauth.person_server`): acts for people toward agents. It isn't finished: today it publishes its metadata and keys and authenticates agents, and issues no tokens yet.

The two roles can share one host. They are told apart by their metadata documents, and each signs with its own key.

For a hands-on walkthrough, see [`examples/aauth`](../../examples/aauth/README.md).
