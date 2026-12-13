"""``setup-rtce`` — connect Claude Code to your live data through the Real-Time Context Engine.

  uv run setup-rtce            # register the MCP server with Claude Code
  uv run setup-rtce --check    # only test the connection and list what is queryable
  uv run setup-rtce --remove   # unregister it

The Real-Time Context Engine is the MCP endpoint in front of your Lightning Tables. Once it is
registered, Claude Code can list the topics that have a Lightning Table and run SQL on them, so
you can ask "which entities did the agent want contained this morning, and why?" in plain language.

Uses the Global API key `uv run deploy` wrote to .env. Enable Lightning Tables on the topics first
(Console -> Topics -> + Enable): a topic without one is invisible to the agent.

Adapted from scripts/setup_rtce.py in confluentinc/quickstart-streamhouse (Apache-2.0).
"""

from __future__ import annotations

import argparse
import base64
import json
import shutil
import subprocess
import sys
import urllib.error
import urllib.request

from cyberhouse import config

SERVER_NAME = "cyberhouse-rtce"
RTCE_KEYS = ("LIGHTNING_MCP_ENDPOINT", "LIGHTNING_API_KEY", "LIGHTNING_API_SECRET")


def basic_token(key: str, secret: str) -> str:
    return base64.b64encode(f"{key}:{secret}".encode()).decode()


def claude_commands(url: str, token: str) -> tuple[list[str], list[str]]:
    """(remove, add) arguments for the `claude` CLI: an HTTP MCP server with Basic auth, local scope."""
    return (
        ["mcp", "remove", SERVER_NAME, "-s", "local"],
        ["mcp", "add", "--transport", "http", SERVER_NAME, url, "--header", f"Authorization: Basic {token}"],
    )


def queryable_topics(url: str, token: str) -> list[str]:
    """Names of the topics the Real-Time Context Engine can query, via its `listTopics` tool."""
    headers = {
        "Authorization": f"Basic {token}",
        "Content-Type": "application/json",
        "Accept": "application/json, text/event-stream",
    }

    def post(message: dict):
        request = urllib.request.Request(url, data=json.dumps({"jsonrpc": "2.0", **message}).encode(), headers=headers)
        with urllib.request.urlopen(request, timeout=20) as response:
            session_id = response.headers.get("Mcp-Session-Id")
            if session_id:
                headers["Mcp-Session-Id"] = session_id
            if "id" not in message:
                return None
            if response.headers.get("Content-Type", "").startswith("text/event-stream"):
                for line in response:
                    if line.startswith(b"data:"):
                        reply = json.loads(line[5:])
                        if reply.get("id") == message["id"]:
                            return reply
                raise ValueError("no reply from the MCP server")
            return json.load(response)

    initialized = post(
        {
            "id": 1,
            "method": "initialize",
            "params": {
                "protocolVersion": "2024-11-05",
                "capabilities": {},
                "clientInfo": {"name": "cyberhouse-setup-rtce", "version": "0.1"},
            },
        }
    )
    headers["MCP-Protocol-Version"] = initialized["result"]["protocolVersion"]
    post({"method": "notifications/initialized"})
    reply = post({"id": 2, "method": "tools/call", "params": {"name": "listTopics", "arguments": {}}})
    if "error" in reply:
        raise ValueError(f"the MCP server returned an error: {reply['error']}")
    payload = json.loads(reply["result"]["content"][0]["text"])
    topics = (payload.get("rows") or {}).get("topics")
    if not isinstance(topics, list):
        raise ValueError(f"unexpected listTopics reply: {str(payload)[:300]}")
    return sorted(t.get("topic_name") or t.get("name") or str(t) if isinstance(t, dict) else str(t) for t in topics)


def check(url: str, token: str) -> bool:
    try:
        topics = queryable_topics(url, token)
    except urllib.error.HTTPError as error:
        hint = " The Global API key was rejected; run `uv run deploy` again." if error.code in (401, 403) else ""
        print(f"x Could not reach the Real-Time Context Engine: HTTP {error.code}.{hint}")
        return False
    except (OSError, ValueError, KeyError, IndexError, TypeError) as error:
        print(f"x Could not reach the Real-Time Context Engine: {error}")
        return False
    if not topics:
        print("! Connected, but no topic has a Lightning Table yet. Enable them in the Console: Topics -> + Enable.")
        return True
    print(f"ok Connected. Queryable topics: {', '.join(topics)}")
    return True


def main() -> None:
    parser = argparse.ArgumentParser(description="Connect Claude Code to Confluent Cyberhouse through the Real-Time Context Engine")
    parser.add_argument("--check", action="store_true", help="Test the connection and list queryable topics; register nothing")
    parser.add_argument("--remove", action="store_true", help="Unregister the MCP server from Claude Code")
    args = parser.parse_args()

    claude = shutil.which("claude")
    if args.remove:
        if not claude:
            sys.exit("`claude` is not installed or not on your PATH.")
        subprocess.run([claude, "mcp", "remove", SERVER_NAME, "-s", "local"], check=False)
        return

    settings = config.load(RTCE_KEYS)
    url = settings["LIGHTNING_MCP_ENDPOINT"]
    token = basic_token(settings["LIGHTNING_API_KEY"], settings["LIGHTNING_API_SECRET"])

    reachable = check(url, token)
    if args.check:
        sys.exit(0 if reachable else 1)

    if not claude:
        sys.exit(
            "`claude` is not installed or not on your PATH. Install Claude Code, then run this again:\n"
            "  Mac:     brew install --cask claude-code\n"
            "  Windows: winget install --id Anthropic.ClaudeCode -e --source winget"
        )
    remove, add = claude_commands(url, token)
    subprocess.run([claude, *remove], capture_output=True, check=False)  # replace an earlier registration
    result = subprocess.run([claude, *add], capture_output=True, text=True, encoding="utf-8", errors="replace", check=False)
    if result.returncode != 0:
        sys.exit(f"`claude mcp add` failed: {result.stderr.strip() or result.stdout.strip()}")

    print(f"""ok Registered `{SERVER_NAME}` with Claude Code for this folder.
  Start Claude Code here (`claude`), or restart it if it is open, and run /mcp to see it connected.
  Then ask, for example:
    What topics do I have access to in the Real-Time Context Engine?
    Which entities did the agent want contained this morning, and why?""")
    if not reachable:
        print("  The connection test above failed, so fix that first: Claude Code will hit the same error.")


if __name__ == "__main__":
    main()
