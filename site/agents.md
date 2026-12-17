# Try Legatus locally

Collect agent-report/v1 files from across the ecosystem and render one offline HTML page with provenance for every input.

- Source: https://github.com/WillBeebe/legatus
- Collection: https://catena.fyi (Catena, infrastructure for verifiable multi-agent cooperation)

## Get Legatus

Use Git and Go 1.26 or newer. Legatus uses only the standard library and works offline.

```sh
git clone https://github.com/WillBeebe/legatus.git
cd legatus
```

## Run the demo

The demo runs in memory against built-in fixtures, checks HTML escaping on the rendered page and prints its own `agent-report/v1` object.

```sh
go run ./cmd/legatus demo
```

## Render a page

Render the fixtures into one standalone file. Add `-strict` to fail without writing HTML if any input is invalid.

```sh
go run ./cmd/legatus render -out /tmp/legatus-dashboard.html fixtures/*.json
```

## Limits

A Legatus page is a local summary. Verify signed evidence separately before relying on any result it displays.
