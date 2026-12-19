import AxeBuilder from "@axe-core/playwright";
import { expect, test } from "@playwright/test";

/**
 * Automated accessibility checks with axe-core: missing labels, low colour
 * contrast, broken ARIA and similar problems. Fails on serious or critical
 * findings. (Automated checks catch part of the problems; they don't replace
 * trying the screens with a keyboard and a screen reader.)
 */
const PAGES = ["/", "/alerts", "/incidents/2001", "/investigations/1", "/approvals", "/threats", "/system"];

for (const path of PAGES) {
  test(`no serious accessibility problems on ${path}`, async ({ page }) => {
    await page.goto(path);
    await page.locator("main").waitFor();
    await page.waitForLoadState("networkidle");
    const results = await new AxeBuilder({ page }).withTags(["wcag2a", "wcag2aa"]).analyze();
    const serious = results.violations.filter((v) => v.impact === "serious" || v.impact === "critical");
    expect(
      serious.map((v) => `${v.id}: ${v.help} (${v.nodes.length}) e.g. ${v.nodes[0]?.target.join(" ")}`),
    ).toEqual([]);
  });
}
