# Clearweb Research

A small public-web research tool. A research agent searches the regular internet in several rounds, reads public pages, and writes a sourced briefing. Image lookup finds where a picture appears and what the picture shows.

It searches the regular internet only. It does not use Tor or the dark web, and it does not identify people from photographs.

## Run

```bash
python3 clearweb-research/server.py
```

Open http://127.0.0.1:8765

The research agent needs `OPENAI_API_KEY`. The model plans the searches, decides what to look up next, and writes the briefing from the pages the agent read. Image lookup does not need a key.

Optional:

- `OPENAI_BASE_URL` default `https://api.openai.com/v1`
- `OPENAI_MODEL` default `gpt-4o-mini`
- `PORT` default `8765`
