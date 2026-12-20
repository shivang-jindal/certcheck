#!/usr/bin/env node
import { writeFileSync } from "node:fs";
import { main } from "./main.ts";
import { inspectTls } from "./tls.ts";

process.stdout.on("error", (error) => {
  if ((error as NodeJS.ErrnoException).code === "EPIPE") process.exit(0);
  throw error;
});

process.exitCode = await main(process.argv.slice(2), {
  connect: (host, port) => inspectTls(host, port),
  writeFile: (path, content) => writeFileSync(path, content),
  stdout: (text) => {
    process.stdout.write(text);
  },
  stderr: (text) => {
    process.stderr.write(text);
  },
  now: () => new Date(),
});
