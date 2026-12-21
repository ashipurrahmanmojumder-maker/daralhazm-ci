#!/usr/bin/env bash
set -euo pipefail

source_dir=${1:?Provide the clean reviewed checkout}
test "$(git -C "$source_dir" rev-parse HEAD)" = 4dcf1023cdfd3c7783277762d8f48cb8bc746d51
test -z "$(git -C "$source_dir" status --porcelain --untracked-files=all)"
context=$(mktemp -d)
image=daralhazm-preview-smoke
name=daralhazm-preview-smoke-$$
trap 'docker rm -f "$name" >/dev/null 2>&1 || true; rm -rf -- "$context"' EXIT
git -C "$source_dir" archive HEAD | tar -x -C "$context"
docker build --target builder --build-arg NEXT_PUBLIC_URL=https://daralhazm-protected-preview.onrender.com -t daralhazm-logout-qa-builder "$context"
docker run --rm --network none --mount "type=bind,source=$context/tests,target=/builder/tests,readonly" daralhazm-logout-qa-builder sh -ec '
  test "$(node -p process.versions.node)" = 24.24.0
  # Unit tests set their own deployment fixtures; do not inherit build-only settings.
  unset APP_DEPLOYMENT_ENV VERCEL_ENV VERCEL APP_DOCKER_BUILD
  export NODE_ENV=test
  pnpm exec jest --runInBand --modulePathIgnorePatterns=/.next/standalone/ --runTestsByPath tests/security/logout-flow.test.js tests/security/csrf-session.test.js tests/security/cart-quantity.test.js tests/security/preview-connectivity-readiness.test.js tests/security/preview-readiness.test.js tests/security/preview-valkey.test.js
  node --experimental-strip-types --test tests/unit/product-experience.test.mjs
  pnpm exec tsc --noEmit
'
docker build --build-arg NEXT_PUBLIC_URL=https://daralhazm-protected-preview.onrender.com -t "$image" "$context"

# Synthetic credentials only. Runtime isolation is enforced by Docker, including DNS and egress.
flags=(--network none --memory 512m --memory-swap 512m
  -e APP_DEPLOYMENT_ENV=preview -e APP_URL=https://daralhazm-protected-preview.onrender.com
  -e CSRF_COOKIE_SECRET=synthetic-csrf-value-only-for-container-smoke
  -e PILOT_INGRESS_TOKEN=synthetic-preview-ingress-token-0123456789abcdef
  -e PREVIEW_DATABASE_URL=postgresql://synthetic:synthetic@ep-delicate-bird-bbixyhs1-pooler.c-15.us-east-1.aws.neon.tech/neondb?sslmode=require
  -e PREVIEW_VALKEY_URL=rediss://synthetic:synthetic@synthetic.aivencloud.com:12345
  -e PREVIEW_VALKEY_ENDPOINT=synthetic.aivencloud.com:12345
  -e STRIPE_SECRET_KEY=sk_test_syntheticPreview0123456789
  -e STRIPE_WEBHOOK_SECRET=whsec_syntheticPreview0123456789)

reject() {
  local status=0
  timeout 15 docker run --rm "${flags[@]}" "$@" "$image" >"$context/rejected.log" 2>&1 || status=$?
  test "$status" = 1
  grep -Fxq 'Protected Preview startup rejected by configuration validation' "$context/rejected.log"
}

reject -e APP_DEPLOYMENT_ENV=
reject -e VERCEL_ENV=production
reject -e DATABASE_URL=postgresql://synthetic@localhost/neondb
reject -e PREVIEW_DATABASE_URL=
reject -e PREVIEW_DATABASE_URL=postgresql://synthetic:synthetic@localhost/neondb?sslmode=require
reject -e PREVIEW_VALKEY_ENDPOINT=other.aivencloud.com:12345
reject -e PILOT_INGRESS_TOKEN=
echo 'Environment isolation and fail-closed startup PASS'

started=$(date +%s%3N)
docker run -d --name "$name" "${flags[@]}" "$image" >/dev/null
docker inspect --format '{{.HostConfig.Memory}} {{.HostConfig.MemorySwap}} {{.HostConfig.NetworkMode}}' "$name" |
  grep -Fx '536870912 536870912 none'
docker exec "$name" node -e '
  if (process.getuid() === 0 || process.versions.node !== "24.24.0") process.exit(1);
  console.log("Node", process.version, "UID", process.getuid());
'
measure() {
  docker exec "$name" sh -ec 'printf "current_bytes="; cat /sys/fs/cgroup/memory.current; printf "peak_bytes="; cat /sys/fs/cgroup/memory.peak'
}
measure
timeout 60 docker exec "$name" node -e '
  const delay = ms => new Promise(resolve => setTimeout(resolve, ms));
  (async () => {
    for (;;) {
      const r = await fetch("http://127.0.0.1:3000/healthz").catch(() => null);
      if (r?.status === 204) {
        if (await r.text() || r.headers.get("x-robots-tag") !== "noindex, nofollow") process.exit(1);
        return;
      }
      await delay(200);
    }
  })().catch(() => process.exit(1));
'
echo "startup_to_health_ms=$(( $(date +%s%3N) - started ))"
sleep 5
echo 'Idle memory'
measure

docker exec "$name" node -e '
  const assert = require("node:assert/strict");
  const fs = require("node:fs");
  (async () => {
    const listeners = fs.readFileSync("/proc/net/tcp", "utf8").split("\n")
      .map(line => line.trim().split(/\s+/)).filter(fields => fields[3] === "0A");
    assert.deepEqual(listeners.filter(fields => fields[1].endsWith(":0C1C")).map(fields => fields[1]), ["0100007F:0C1C"]);
    assert.ok(!fs.readFileSync("/proc/net/tcp6", "utf8").split("\n")
      .some(line => /:0C1C\s+\S+\s+0A\s/.test(line)));
    const request = async (path, options, status) => {
      const r = await fetch("http://127.0.0.1:3000" + path, options);
      assert.equal(r.status, status, path);
      assert.equal(r.headers.get("x-robots-tag"), "noindex, nofollow", path);
      return r.text();
    };
    for (const path of ["/", "/ar", "/api/graphql", "/account", "/dashboard", "/healthz/unexpected", "/api/preview/connectivity-readiness"]) {
      await request(path, {}, 401);
    }
    await request("/api/webhook", { method: "POST", body: "{}" }, 403);
    const authorization = "Basic " + Buffer.from("preview:" + process.env.PILOT_INGRESS_TOKEN).toString("base64");
    await request("/api/auth/logout", { method: "POST", headers: { authorization } }, 403);
    console.log("Logout without CSRF rejected PASS");
    for (let i = 0; i < 5; i++) {
      const robots = await request("/robots.txt", { headers: { authorization } }, 200);
      assert.match(robots, /Disallow:\s*\//);
      assert.doesNotMatch(robots, /^Sitemap:/im);
    }
    const diagnostic = JSON.parse(await request("/api/preview/connectivity-readiness", { headers: { authorization }, signal: AbortSignal.timeout(25000) }, 503));
    assert.deepEqual(diagnostic, { status: "unavailable", postgresql: "unavailable", valkey: "unavailable", authConfiguration: "unavailable" });
    console.log("Diagnostic ingress and isolated dependency failure PASS");
    const js = fs.readdirSync("/app/.next/static/chunks").find(file => file.endsWith(".js"));
    assert.ok(js);
    assert.ok((await request("/_next/static/chunks/" + js, { headers: { authorization } }, 200)).length > 0);
    console.log("Loopback-only Next.js, protected routes, unsigned webhook rejection and noindex PASS");
  })().catch(error => { console.error(error.message); process.exit(1); });
'
echo 'Representative ingress, robots and static asset request memory'
measure
docker inspect --format '{{.State.Running}} {{.State.OOMKilled}}' "$name" | grep -Fx 'true false'
docker exec "$name" sh -ec 'grep -Eq "^oom_kill 0$" /sys/fs/cgroup/memory.events'
