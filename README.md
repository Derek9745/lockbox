# Lockbox

Lockbox is a simple encrypted file-sharing protocol where the server cannot read the files it stores, and only authorized clients can read the files' contents.

A client encrypts a file to the public keys of the people who should get it and uploads it.
The server returns a short ID to share.
To download, a client proves it owns a listed key by signing a challenge from the server.

## Presenting the web client

The web client runs in the browser and talks to the server over a WebSocket.
To show it to other people from one laptop, run each script in its own terminal.
They need `cargo`, `trunk`, `cloudflared` and `python3`.

```
scripts/server   # builds and starts the server, prints a wss:// address
scripts/page     # builds and serves the page, prints an https:// address
```

Open the page address, paste the server address into the Server field and load a private key.
Both addresses change on every run. Press Ctrl-C in a terminal to stop it.
`PAGE_PORT` and `SERVER_PORT` change the local ports, which default to 8787 and 5626.

### Fixed addresses on your own domain

Quick tunnels get random addresses.
For fixed ones, create two tunnels in the Cloudflare dashboard (Zero Trust, Networks, Tunnels) and give each a public hostname:

- the server tunnel points at `http://127.0.0.1:5626`
- the page tunnel points at `http://127.0.0.1:8787`

Then set the token and the hostname of each tunnel in your environment before running the scripts.
Use plain host names, without a scheme.

```
export SERVER_TUNNEL_TOKEN=...
export SERVER_HOSTNAME=lockbox-ws.example.com
export PAGE_TUNNEL_TOKEN=...
export PAGE_HOSTNAME=lockbox.example.com
```

The scripts print the fixed addresses.
When `SERVER_HOSTNAME` is set, `scripts/page` builds the page so that its Server field already holds `wss://` and that host name.
Without tokens the scripts keep using quick tunnels.
Keep the tokens out of the repository.
