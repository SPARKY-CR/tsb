// Test-only stand-in for cloudflare:sockets over node:net, so the
// real edgeport SSH client can run against a local throwaway server.
import net from "node:net";
import { Duplex } from "node:stream";

export function connect(address) {
  const tcp = net.connect(address.port, address.hostname);
  const web = Duplex.toWeb(tcp);
  const opened = new Promise((resolve, reject) => {
    tcp.once("connect", resolve);
    tcp.once("error", reject);
  });
  const closed = new Promise((resolve) => tcp.once("close", resolve));
  return {
    readable: web.readable,
    writable: web.writable,
    opened,
    closed,
    close: async () => { tcp.destroy(); },
  };
}
