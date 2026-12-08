import { createServer, type Socket } from "node:net";
import type { AddressInfo } from "node:net";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { createUpstream } from "../src/upstream.ts";

// A provider stand-in speaking raw HTTP/1.1 like the real one: `Connection: keep-alive` but no `Keep-Alive: timeout`
// hint (Node's own HTTP server would add one, which hides the client-side 4 s default this test is about).
const served: number[] = []; // connection id per request
const open = new Set<Socket>();
let nextId = 0;
const server = createServer((socket) => {
  const id = nextId++;
  open.add(socket);
  socket.on("close", () => open.delete(socket));
  let buffer = "";
  socket.on("data", (chunk) => {
    buffer += chunk.toString("latin1");
    for (;;) {
      const end = buffer.indexOf("\r\n\r\n");
      if (end < 0) return;
      const length = Number(/content-length:\s*(\d+)/i.exec(buffer.slice(0, end))?.[1] ?? 0);
      if (buffer.length < end + 4 + length) return;
      buffer = buffer.slice(end + 4 + length);
      served.push(id);
      const body = '{"ok":true}';
      socket.write(`HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: ${body.length}\r\nConnection: keep-alive\r\n\r\n${body}`);
    }
  });
});
let url = "";

beforeAll(async () => {
  await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
  url = `http://127.0.0.1:${(server.address() as AddressInfo).port}/v1/translate`;
});
afterAll(async () => {
  for (const socket of open) socket.destroy();
  await new Promise<void>((resolve) => server.close(() => resolve()));
});

describe("provider connections", () => {
  it("are reused after an idle gap longer than Node's default 4 s keep-alive", async () => {
    const upstream = createUpstream("test-key", () => {});
    await upstream.json(url, { body: { text: "one" } });
    await new Promise((resolve) => setTimeout(resolve, 5000));
    await upstream.json(url, { body: { text: "two" } });
    expect(served).toHaveLength(2);
    expect(served[1]).toBe(served[0]); // same connection: no new TCP + TLS handshake to the provider
  }, 15_000);
});
