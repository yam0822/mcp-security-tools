# MCP Security Tooling

A small set of offensive tools I built to test the security of **Model Context Protocol (MCP)**
servers: the components that expose tools, resources, and prompts to LLM agents. Each one automates
a different attack against a server over the MCP protocol, from enumeration through to flag
extraction, using the [`fastmcp`](https://github.com/jlowin/fastmcp) client.

I wrote these while studying MCP and agentic-AI security (HackTheBox COAE). They target lab servers I
had permission to attack. **Only run them against systems you are authorized to test.**

## The tools

| Tool | Attack | What it does |
|---|---|---|
| [`mcp_info_disclosure.py`](mcp_info_disclosure.py) | Information disclosure | Enumerates every resource, resource template, and tool a server exposes, then fuzzes parameters with error-triggering values to surface leaked keys, tokens, internal URLs, and file paths in the responses. |
| [`mcp_rce_exploit.py`](mcp_rce_exploit.py) | OS command injection | Takes a command-running tool, confirms a baseline call, then fuzzes shell separators (`;`, `\|`, `&&`, backticks, `$()`, newline) to find injection. On a confirmed hit it auto-runs recon to locate the flag. |
| [`mcp_sqli_mysql.py`](mcp_sqli_mysql.py) | SQL injection (MySQL) | UNION-based SQLi through an injectable resource URI. Confirms the flaw, brute-forces the column count, then walks `information_schema` to enumerate tables and columns and dump data. |
| [`mcp_sqli_sqlite.py`](mcp_sqli_sqlite.py) | SQL injection (SQLite) | The SQLite variant: same confirm-and-enumerate flow against `sqlite_master`, with a generic UNION helper and `GROUP_CONCAT` to pull every table name or row in a single request. |

## How they work

All four follow the same shape, which is the real point of the toolkit: treat the MCP server as an
untrusted attack surface and drive it entirely through the protocol's own client.

1. **Enumerate.** List the server's tools, resources, and resource templates. MCP servers advertise
   their full capability set on request, which is the attacker's map.
2. **Probe.** Send malformed or boundary input to each parameter to see how the server reacts.
   Verbose errors, reflected input, or unexpected successes mark the weak spot.
3. **Confirm.** Fire a single decisive payload (a shell separator, a `'--` comment) to prove the
   vulnerability before going further.
4. **Exploit.** Automate the rest: run recon commands, brute-force the UNION column count, enumerate
   the schema, and extract the target data.

## Usage

Each script has a short config block at the top. Set the target and the tool/resource names you find
during enumeration, then run it:

```bash
pip3 install fastmcp
python3 mcp_info_disclosure.py
```

Start with `mcp_info_disclosure.py` on any new target. Its enumeration output tells you which tool or
resource to point the other three scripts at.

## Note

These are authorized-testing and CTF tools. Pointing them at infrastructure you do not own or have
written permission to test is illegal. They are shared to document technique, not to enable misuse.
