"""Confluent Cyberhouse live dashboard (`uv run dashboard`).

The structure (shared state, a Kafka consumer thread, a FastAPI app pushing snapshots over a
websocket, an offline mock feed) is adapted from the Pit Wall dashboard in
confluentinc/quickstart-streamhouse (Apache-2.0). The page design is this project's own.
"""
