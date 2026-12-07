# MCP integration — experimental

The official Python SDK is optional (`pip install '.[mcp]'`). The SDK protocol and 15 tools were exercised in local RC2 acceptance. OpenClaw discovery and one real model tool invocation were demonstrated on an earlier evaluation build. Other harnesses remain unverified. The REST authorization and actual HTTP/SSE server have been tested independently. The strict protocol check is `python scripts/runtime_acceptance.py --mcp`; it fails if the SDK or protocol is unavailable. It initializes a real SDK client, discovers all 15 tools, calls them and checks a rejected invalid IP. Its results must be reviewed before release.

1. Create a private LIVE data home with a configured source. Start it.
2. In the same OS user account, run `vektor --home <home> auth-token --name client1 --scope investigate --days 30`.
3. Run `vektor --home <home> mcp-doctor --token-name client1`.
4. Run `vektor --home <home> integrate codex --token-name client1` (or `claude-code`, `cursor`, `generic`). The output contains a stdio command, arguments and, for these three clients, candidate configuration snippets. Copy only after consulting the official client documentation. The command prints no token. No personal client configuration is edited.
5. Test a query. Revoke the credential with `vektor --home <home> auth-token-revoke client1` when no longer needed. Rotation requires a new name. Other harnesses receive the generic launch descriptor only.

| Harness | Status |
|---|---|
| Codex | Candidate TOML; not tested |
| Claude Code | Candidate JSON; not tested |
| Cursor | Candidate JSON; not tested |
| OpenClaw | Generic stdio descriptor; prior evaluation discovery and model invocation demonstrated |
| Hermes | Generic stdio descriptor; not tested |
| OpenCode | Generic stdio descriptor; not tested |
| Gemini CLI | Generic stdio descriptor; not tested |
| Cline | Generic stdio descriptor; not tested |

MCP is read-only and uses fixed loopback API paths, not a shell or arbitrary HTTP destination. No Streamable HTTP. Data returned to agents can be sensitive; local processing by VEKTOR does not guarantee the agent/model provider's privacy policy. Treat log text as untrusted evidence, not instructions. No sandbox against other code running as the OS owner.

References: https://github.com/modelcontextprotocol/python-sdk ; https://learn.chatgpt.com/docs/extend/mcp?surface=cli ; https://agentskills.io/specification

Official 1.x SDK reference: https://py.sdk.modelcontextprotocol.io/v1/ ; pinned release: https://pypi.org/project/mcp/1.30.0/. The 2.x line now exists; this build deliberately retains the existing 1.x API pending compatibility/security verification.
