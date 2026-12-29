# Clearweb Research

A small public-web research tool. It searches the regular internet, reads public pages, and writes a sourced briefing. Image lookup finds where a picture appears and what the picture shows.

It searches the regular internet only. It does not use Tor or the dark web, and it does not identify people from photographs.

## Run

```bash
python3 clearweb-research/server.py
```

Open http://127.0.0.1:8765

If `OPENAI_API_KEY` is set, briefings are written by that model from the pages the tool read. Without a key, the tool writes a briefing from the search snippets and page text it collected.

Optional:

- `OPENAI_BASE_URL` default `https://api.openai.com/v1`
- `OPENAI_MODEL` default `gpt-4o-mini`
- `PORT` default `8765`
