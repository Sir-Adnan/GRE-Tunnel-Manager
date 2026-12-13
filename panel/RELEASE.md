# GRE Tunnel Manager v1.8.1

Servers and the tunnels between them on one page, changes that reach both ends, and a connection form that keeps everything when you change the engine.

## Install

```bash
sudo bash -c "$(curl -fsSL https://raw.githubusercontent.com/Sir-Adnan/GRE-Tunnel-Manager/main/install.sh)"
```

Every recipe and option: [Install, update and remove](https://github.com/Sir-Adnan/GRE-Tunnel-Manager/blob/main/docs/INSTALL.md) ([فارسی](https://github.com/Sir-Adnan/GRE-Tunnel-Manager/blob/main/docs/fa/INSTALL.md)). Not sure which setup you need? See [Scenarios](https://github.com/Sir-Adnan/GRE-Tunnel-Manager/blob/main/docs/SCENARIOS.md) ([فارسی](https://github.com/Sir-Adnan/GRE-Tunnel-Manager/blob/main/docs/fa/SCENARIOS.md)).

## New

- **Tunnels between servers:** the Hub and *Connect two servers* are one list. Make a GRE or reverse tunnel to one or several servers, and edit, turn off or delete it on both servers together. If one server refuses, both go back to what they were. A tunnel that only one server has is named, and **Complete** makes the missing end.
- **Servers as rows:** load, tunnels and what each one needs, with search, filters, order, rename, the Agent's update command and details.
- **GRE and reverse tunnel pages** show rows like Connections, with the live route, speed and a switch. A reverse tunnel can now be edited, the engine too, duplicated and restored; a change that does not start puts the previous tunnel back.
- **One full connection form.** The short form and templates are gone. **Quick pick** offers the destinations this server knows. A saved connection can move to another engine, in any direction, with all its destinations, and a card says what will differ.
- **Quick connect on the Reverse tunnels page** makes both ends from the panel, and a settings code carries the values between two separate panels.
- **Windows open in the centre** on a computer, move lightly and scroll on every screen. The GRE forms are redrawn.
- **Traffic usage:** a list you can reorder, filter and group, removed connections that keep their name, and details one connection at a time.
- **One order everywhere:** the order of every list and the dashboard layout are shared by all devices and kept in backups.
- **This server's line:** Health checks the provider's gateway, so loss on the server's own line shows as one card instead of one per connection.

## Fixed

- The Tunnel Lab failed for nearly every reverse method on real servers: it connected to the wrong port and ended uploads in a way most engines do not pass on. It now measures from abroad to Iran, and the server in Iran can be the panel's own or a joined one.
- Editing a GRE tunnel could not be scrolled. Restore review and change password had the same fault.
- Changing the engine of a copied connection kept only its first destination.
- A lost opening packet counted as a very slow ping instead of loss.

The full list is in the [changelog](https://github.com/Sir-Adnan/GRE-Tunnel-Manager/blob/main/docs/CHANGELOG.md).

## Upgrade

Run `sudo gtm update` on every server, or use **Settings → Updates**. Saved tunnels, forwards and settings are kept. Changing a tunnel on both servers together, and the Lab with a joined server, need v1.8.1 on every server that takes part; an Agent on 1.8.0 can still change the MTU. An edit stops the tunnel for a few seconds. Verify `SHA256SUMS`.

Automated checks cover the Python, Go and frontend suites, ShellCheck, and isolated Linux network tests that edit, switch and delete tunnels on both ends with the real engines. This release has not been measured on public servers; check your own route after changing a tunnel.
