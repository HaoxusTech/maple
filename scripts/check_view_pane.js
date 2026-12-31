import { createRequire } from "node:module";
const { chromium } = createRequire(
  new URL("../plugins/maple-view/package.json", import.meta.url),
)("playwright");
import { readFileSync } from "node:fs";
import { basename } from "node:path";
import { spawn } from "node:child_process";
import { createInterface } from "node:readline";
import assert from "node:assert/strict";
const out = process.env.MAPLE_VIEW_EVIDENCE;
if (!out) throw Error("Provide an evidence directory outside the checkout");
const cmd = [
  "docker",
  "run",
  "--rm",
  "-i",
  "--pull=never",
  "-p",
  "127.0.0.1:4197:4197",
  "--read-only",
  "--tmpfs",
  "/tmp:mode=1777",
  "--cap-drop",
  "ALL",
  "--user",
  "10001:10001",
  "-v",
  (process.env.MAPLE_LINUX_ROOT || process.cwd()) + ":/candidate:ro",
  "-w",
  "/candidate",
  "-e",
  "PYTHONPATH=/candidate:/candidate/tests",
  "--entrypoint",
  "python3",
  process.env.MAPLE_VIEW_IMAGE,
  "-B",
  "scripts/demo_view_pane.py",
];
const proc =
  process.platform === "win32"
    ? spawn("wsl.exe", ["-e", ...cmd], { stdio: ["pipe", "pipe", "inherit"] })
    : spawn(cmd[0], cmd.slice(1), { stdio: ["pipe", "pipe", "inherit"] });
const lines = createInterface({ input: proc.stdout })[Symbol.asyncIterator]();
async function rpc(op) {
  if (op) proc.stdin.write(op + "\n");
  const next = await lines.next();
  if (next.done) throw Error("Fixture stopped");
  return JSON.parse(next.value);
}
// Both layers must contribute pixels in the actual composite. Empty, hidden
// or fully covered canvases must fail even if they report a successful draw.
async function checkLayers(page, pane) {
  const background = pane.locator("canvas#landscape");
  const foreground = pane.locator("#chart iframe[data-state='drawn']");
  await pane.frameLocator("#chart iframe").locator("canvas[data-ready]").waitFor();
  await foreground.waitFor();
  await background.waitFor();
  const snap = () => page.screenshot({animations: "disabled"});
  // An offscreen draw can report ready before its pixels reach the compositor.
  let full = await snap();
  const deadline = Date.now() + 3000;
  while (true) {
    const next = await snap();
    if (full.equals(next)) break;
    assert.ok(Date.now() < deadline, "Board never settled");
    full = next;
  }
  for (const [name, layer] of Object.entries({background, foreground})) {
    const hide = await layer.evaluateHandle(el => {
      const saved = el.style.visibility;
      el.style.visibility = "hidden";
      return () => { el.style.visibility = saved; };
    });
    const without = await snap();
    await hide.evaluate(restore => restore());
    assert.ok(full.equals(await snap()), "Unstable frame during " + name + " check");
    assert.ok(!full.equals(without), name + " made no visible contribution");
  }
}
const browser = await chromium.launch();
try {
  const { ready } = await rpc();
  const page = async (width) => {
    const p = await browser.newPage({
      ignoreHTTPSErrors: true,
      hasTouch: true,
      viewport: { width, height: 634 },
    });
    p.setDefaultTimeout(15000);
    p.on("pageerror", (e) => console.error(e.name));

    assert.equal(ready, "https://127.0.0.1:4197/fixture");
    await p.goto(ready);
    return p;
  };
  const show = async (p, url) => {
    await p.locator("iframe").evaluate((e, v) => (e.src = v), url);
    const pane = p.frameLocator("iframe");
    await pane.getByRole("heading").or(pane.getByRole("list")).first().waitFor();
    return pane;
  };
  // Inspect exact published reports separately from the component fixtures.
  const reports = process.argv.slice(2);
  if (reports.length === 2 && process.env.MAPLE_VIEW_LABEL) {
    // Replay real drawing payloads in one open pane. This is a component check.
    const [before, after] = reports.map(file => JSON.parse(readFileSync(file,"utf8")));
    await rpc(JSON.stringify({report:before}));
    const p = await page(482);
    await p.emulateMedia({reducedMotion:"reduce"});
    const pane = await show(p, (await rpc("open")).url);
    await checkLayers(p,pane);
    await p.screenshot({path:out+"/before.png"});
    const label = process.env.MAPLE_VIEW_LABEL;
    await rpc(JSON.stringify({label}));
    await pane.getByText(label,{exact:true}).waitFor({timeout:1000});
    await p.screenshot({path:out+"/during.png"});
    const reopened = await page(320);
    await reopened.emulateMedia({reducedMotion:"reduce"});
    const nextPane = await show(reopened, (await rpc("open")).url);
    await nextPane.getByText(label,{exact:true}).waitFor();
    await checkLayers(reopened,nextPane);
    await reopened.screenshot({path:out+"/reopened.png"});
    await rpc(JSON.stringify({report:after}));
    await rpc("finished");
    await pane.getByRole("heading",{name:after.title,exact:true}).waitFor();
    await pane.locator("#progress").waitFor({state:"hidden"});
    await checkLayers(p,pane);
    await p.screenshot({path:out+"/after.png"});
    await nextPane.getByRole("heading",{name:after.title,exact:true}).waitFor();
    await nextPane.locator("#progress").waitFor({state:"hidden"});
    await checkLayers(reopened,nextPane);
    await reopened.screenshot({path:out+"/reopened-after.png"});
    await reopened.close();
    await p.close();
    console.log("Both drawings visible in sequence without reopening");
  } else if (reports.length) {
    for (const file of reports) {
      const report = JSON.parse(readFileSync(file, "utf8"));
      const label = basename(file, ".json");
      if (report.type !== "canvas" || !report.program?.trim()) {
        console.error(label, "FAIL: missing generated foreground", report.type);
        process.exitCode = 1;
        continue;
      }
      await rpc(JSON.stringify({report}));
      for (const width of [320, 482]) {
        const p = await page(width);
        try {
          await p.emulateMedia({reducedMotion:"reduce"});
          const pane = await show(p, (await rpc("open")).url);
          await checkLayers(p, pane);
          console.log(label, width, "both layers visible");
        } catch (error) {
          process.exitCode = 1;
          console.error(label, width, error.message);
        } finally {
          await p.screenshot({path: out + "/" + label + "-" + width + ".png"});
          await p.close();
        }
      }
    }
  } else await runFixtures(page, show);
} finally {
  proc.stdin.end();
  await browser.close();
}

async function runFixtures(page, show) {
  const a = await page(482),
    copy = await page(390);
  const { url } = await rpc("open");
  const gate = await show(a, url);
  await gate.getByText("$44.20 gain in one session").waitFor();
  await a.screenshot({ path: out + "/session.png" });
  const t = await a.frames()[1].evaluate(() => performance.timeOrigin);
  const stage = gate.frameLocator("iframe");
  const worker = a.waitForEvent("worker", {timeout: 15000});
  await rpc("isolation");
  const isolated = await worker;
  await stage.locator("canvas[data-ready]").waitFor();
  const boundary = await isolated.evaluate(async () => {
    const blocked = await fetch("https://127.0.0.1:4197/isolation-check", {mode:"no-cors"})
      .then(() => false, () => true);
    return [blocked, self.origin, typeof document, typeof window, typeof localStorage, typeof Worker];
  });
  console.log("Worker boundary", boundary);
  assert.deepEqual(boundary, [true, "null", "undefined", "undefined", "undefined", "undefined"]);
  assert.equal((await rpc("attempts")).count, 0);
  await rpc("stuck");
  await gate.getByText(/Showing the previous chart/).waitFor({timeout:15000});
  await gate.getByRole("heading", {name:"isolation", exact:true}).waitFor();
  await stage.locator("canvas[data-ready]").waitFor();
  console.log("Failed replacement retained the original foreground");
  await rpc("later");
  await gate.getByRole("heading", {name:"later", exact:true}).waitFor();
  await gate.getByText(/The chart didn/).waitFor({timeout:18000});
  await gate.locator("#chart .summary").filter({hasText:"Summary stays visible."}).waitFor();
  const summary = gate.locator("#chart .summary");
  const background = await summary.evaluate(s=>getComputedStyle(s).backgroundImage);
  assert.ok(background.includes("rgb(17, 48, 51)") && background.includes("rgb(7, 18, 31)"));
  await a.screenshot({path:out+"/late-failure.png"});
  console.log("Late worker hang terminated with readable summary");
  await a.emulateMedia({reducedMotion:"reduce"});
  await rpc("drawing");
  await gate.getByRole("heading", {name:"The two paths meet"}).waitFor();
  const frame = stage;
  await frame.locator("canvas[data-ready]").waitFor();
  assert.equal(await frame.locator("body").evaluate(() => self.origin), "null");
  await gate.locator("#chart iframe[data-state='drawn']").waitFor();
  assert.equal(await gate.locator("#chart .summary").isVisible(), false);
  const detail = gate.locator("#context");
  assert.equal(await detail.isVisible(), false);
  await gate.getByRole("button", {name:"Chart details"}).tap();
  await detail.getByText("Both routes lead to the same stop.").waitFor();
  await detail.getByText("Example", {exact:true}).waitFor();
  await a.keyboard.press("Escape");
  await detail.waitFor({state:"hidden"});
  await gate.getByRole("heading").tap();
  await checkLayers(a, gate);
  await a.screenshot({path: out + "/drawing.png"});
  await a.setViewportSize({width: 320, height: 634});
  await frame.locator("canvas").evaluate(canvas => {
    if (canvas.offsetWidth > innerWidth) throw Error("Canvas overflow");
  });
  await checkLayers(a, gate);
  await a.screenshot({path: out + "/drawing-mobile.png"});
  await a.setViewportSize({width: 482, height: 634});
  const began = Date.now();
  await rpc(JSON.stringify({label:"Comparing the two routes"}));
  await gate.locator("#progress").waitFor({timeout:1000});
  console.log("Status visible in fixture", Date.now()-began, "ms");
  await gate.getByText("Comparing the two routes").waitFor();
  for (const width of [482,320]) {
    await a.setViewportSize({width,height:634});
    await a.screenshot({path:out+"/progress-"+width+".png"});
  }
  await a.setViewportSize({width:482,height:634});
  await rpc("finished");
  await gate.locator("#progress").waitFor({state:"hidden"});
  await rpc("update");
  await gate.getByText("$134.50 loss in 20 sessions").waitFor();
  assert.equal(await gate.locator("iframe").count(), 0);
  assert.equal(t, await a.frames()[1].evaluate(() => performance.timeOrigin));
  await a.waitForTimeout(330);
  await a.screenshot({ path: out + "/period.png" });
  assert.equal(await gate.getByRole("listitem").count(), 3);
  assert.equal(await gate.getByText("Costco", { exact: true }).count(), 1);
  await a.setViewportSize({ width: 320, height: 634 });
  assert.ok(
    await a
      .frames()[1]
      .evaluate(() => document.documentElement.scrollWidth <= innerWidth),
  );
  await a.screenshot({ path: out + "/narrow.png" });
  console.log("Updated in place with one row per holding at narrow width");
  await rpc("allocation");
  await gate.getByText("$82,603.66").waitFor();
  const info = gate.getByRole("button", { name: "Chart details" });
  const source = gate.getByText("Supplied figures · USD");
  assert.equal(await gate.getByRole("button").count(), 1);
  assert.equal(await gate.getByRole("heading").count(), 0);
  assert.equal(await source.isVisible(), false);
  assert.equal(await gate.getByRole("listitem").count(), 6);
  assert.ok(await a.frames()[1].evaluate(() => document.documentElement.scrollWidth <= innerWidth));
  await a.screenshot({ path: out + "/allocation.png" });
  await info.hover();
  await source.waitFor();
  await gate.getByText("Brokerage account").waitFor();
  await a.screenshot({ path: out + "/details.png" });
  await gate.getByText("Costco").hover();
  await source.waitFor({state: "hidden"});
  await a.keyboard.press("Tab");
  await source.waitFor();
  await a.keyboard.press("Escape");
  await source.waitFor({state: "hidden"});
  await info.tap();
  await source.waitFor();
  await gate.getByText("Costco").tap();
  await source.waitFor({state: "hidden"});
  await a.setViewportSize({ width: 660, height: 520 });
  await a.screenshot({ path: out + "/wide.png" });
  await gate.getByText("39.56%").waitFor();
  await rpc("withdrawal");
  await gate.getByText("40.05%").waitFor();
  assert.equal(await gate.getByText("$4,720.00").count(), 0);
  assert.equal(await gate.getByText("$81,603.66").count(), 1);
  assert.equal(t, await a.frames()[1].evaluate(() => performance.timeOrigin));
  await a.screenshot({ path: out + "/withdrawal.png" });
  await rpc("warnings");
  await gate.getByText("Fixed-unit estimate · Synthetic replay", {exact: true}).waitFor();
  assert.equal(await source.count(), 0);
  assert.equal(await info.getAttribute("aria-expanded"), "false");
  await a.screenshot({ path: out + "/warnings.png" });
  await copy.reload();
  const replay = await show(copy, url);
  await replay.getByText("Open this chart from Slack").waitFor();
  console.log("Replay rejected");
  await info.hover();
  const dated = gate.getByText(/Syrup · Dec 24/);
  await dated.waitFor();
  await rpc("revoke");
  await gate.getByText("Access ended").waitFor();
  assert.equal(await gate.getByText("Costco").count(), 0);
  assert.equal(await dated.count(), 0);
  assert.equal(await info.isVisible(), false);
  await a.screenshot({ path: out + "/revoked.png" });
  console.log("Active pane cleared on revoke");
}
