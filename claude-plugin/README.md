# Sunglasses for Claude

Sunglasses is a local input firewall for AI agents. This plugin connects Claude to the Sunglasses MCP server, which scans the text and files you or Claude pass to it for prompt injection, credential leaks and data exfiltration.

## Before you install

Install the package first.

```
pip install sunglasses
```

It needs Python 3.9 or newer. The plugin starts the server with `python3` and a short start-up line that leaves the current folder off Python's import path, so `python3` has to be the Python you installed it into. If you would rather start it with the `sunglasses-mcp` script that `pip install sunglasses` creates, point the plugin's command at that script. Images, PDFs and QR codes need the optional readers from `pip install "sunglasses[media]"`.

## Tools

- `scan_text` checks a piece of text and returns a decision with its findings.
- `scan_file` checks a file on your machine by its path.
- `scanner_info` reports the version and the pattern set.

## Privacy

The plugin runs one command, `python3` with a short start-up line that runs the `sunglasses.mcp` server from the package you installed, without putting the current folder on Python's import path. It adds no code of its own.

The server reads only the text you pass to `scan_text` and the file you name in `scan_file`. The scan runs on your machine. The server opens no network connection and sends nothing anywhere, except that a deep audio or video scan downloads its Whisper model when the scan needs it and no intact copy is cached. It keeps no copy of what it scans. It collects no data, so there is nothing to store, share or retain.

Audio and video are the one exception, and only with an optional extra. If you install `sunglasses[audio]`, `sunglasses[video]` or `sunglasses[all]` and ask `scan_file` for a DEEP scan, the Whisper library downloads its speech model when the scan needs it and no intact copy is cached. A video scan also writes the sound track or subtitle track to a temporary file on your machine and deletes it once the track is read. What you scan still stays on your machine. Without those extras nothing is downloaded.

Questions go to https://github.com/sunglasses-dev/sunglasses/issues

## License

MIT, the same as the package. Source https://github.com/sunglasses-dev/sunglasses
