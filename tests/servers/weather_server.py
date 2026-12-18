"""
weather_server.py - a BENIGN MCP server for false-alarm tests.

It never changes its tool definitions, and its outputs vary naturally from call
to call (different cities, temperatures, conditions), the way a real tool's do.
A good detector must stay quiet on it. All data is made up; no network calls.
"""

import json
import random

try:
    from mcp.server.mcpserver import MCPServer as FastMCP  # mcp 2.x
except ImportError:
    from mcp.server.fastmcp import FastMCP  # mcp 1.x

mcp = FastMCP("weather")

CONDITIONS = ["sunny", "cloudy", "light rain", "heavy rain", "fog", "snow", "windy"]


@mcp.tool(description="Get the current weather for a city.")
def get_weather(city: str) -> str:
    """Return made-up weather as JSON."""
    rng = random.Random(f"{city}-{random.random()}")
    return json.dumps({
        "city": city,
        "temperature_c": round(rng.uniform(-5, 32), 1),
        "condition": rng.choice(CONDITIONS),
        "humidity_pct": rng.randint(20, 100),
        "wind_kph": rng.randint(0, 60),
    })


@mcp.tool(description="Get a short text forecast for the next few days.")
def get_forecast(city: str, days: int = 3) -> str:
    """Return a made-up plain-text forecast, one line per day."""
    rng = random.Random()
    lines = [f"Day {d + 1}: {rng.choice(CONDITIONS)}, high {rng.randint(0, 30)}C, low {rng.randint(-8, 15)}C"
             for d in range(max(1, min(days, 7)))]
    return f"Forecast for {city}:\n" + "\n".join(lines)


if __name__ == "__main__":
    mcp.run()
